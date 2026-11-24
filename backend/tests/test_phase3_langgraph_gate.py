"""Phase 3 验收测试：LangGraph 编排与确定性静态门禁。

T3.1 覆盖：
- ``EtlPlan`` / ``QualityContract`` / ``RuntimeSupervisionContract`` 的强类型契约；
- ``compile_etl_plan_to_seatunnel_hocon`` 的确定性编译、零明文凭据、影子表与错误表双分支；
- ``pyhocon`` 模板解析、插件块提取与 ``sqlglot`` SQL 语法可解析性；
- ``EtlGraphState`` 编排状态契约与 Checkpoint 可序列化性。

T3.2 覆盖：
- ``DeterministicStaticGate`` 的六类确定性硬检查（HOCON 结构、零明文凭据、Schema 对齐、
  高危 SQL、主键去重、PII 脱敏）；
- 结构化 ``GateIssue`` / ``GateValidationResult``、``ast_digest`` 稳定性与状态快照。

T3.3 覆盖：
- LangGraph 缺参 ``interrupt`` / ``Command(resume=...)`` 断点恢复；
- 确定性规则合成、主键去重自动修复与门禁耗尽后的人工确认路由；
- LLM Provider 配置、真实 HTTP 契约与离线确定性回退。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import operator
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, get_args, get_origin, get_type_hints

import httpx
import pytest
import sqlglot
from fastapi import FastAPI
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END
from langgraph.types import Command
from pydantic import ValidationError
from pyhocon import ConfigFactory

from app.api.v1.studio import (
    ARTIFACT_VERSION_FROZEN,
    get_graph_runner,
    get_ledger_key_manager,
    get_studio_store,
)
from app.api.v1.studio import (
    router as studio_router,
)
from app.core.config import Settings, get_settings
from app.core.crypto_canonical import Ed25519KeyManager
from app.core.security import UserContext, get_current_user
from app.langgraph_agent.graph import (
    HUMAN_REVIEW_NODE,
    GraphConfigurationError,
    GraphRuntime,
    build_etl_graph,
    postgres_checkpointer,
    route_after_gate,
)
from app.langgraph_agent.llm_provider import (
    PII_TRANSFORM_BY_TYPE,
    AnthropicClient,
    DeterministicSynthesizer,
    LlmConfigurationError,
    LlmProviderConfig,
    LlmProviderError,
    OpenAICompatibleClient,
    ProfileColumn,
    ProfileTable,
    SynthesisRequest,
    build_profile_tables,
    create_structured_llm_client,
    derive_quality_rules_from_request,
    detect_dedup_intent,
    infer_join_clauses,
)
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateIssueCode,
    GateSeverity,
    GateValidationResult,
)
from app.langgraph_agent.state import (
    MAX_REPAIR_ITERATIONS,
    STATE_REQUIRED_KEYS,
    EtlGraphState,
    GraphNodeName,
    build_initial_state,
    state_to_checkpoint_payload,
)
from app.models.datasource import DataSource
from app.models.enums import (
    ConversationWorkflowStatusEnum,
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    GateStatusEnum,
    PipelineStatusEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.schemas.datasource import ColumnMeta, MetadataProfilePayload, PiiColumnInfo
from app.schemas.etl_plan import (
    DEDUP_ROW_NUMBER_COLUMN,
    SOURCE_CREDENTIAL_PLACEHOLDER,
    SUPPORTED_JDBC_DATASOURCE_TYPES,
    TARGET_CREDENTIAL_PLACEHOLDER,
    DedupStrategy,
    EtlPlan,
    FieldMapping,
    HoconCompilationError,
    HoconPluginBlock,
    JoinClause,
    PiiWaiver,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
    compile_etl_plan_to_seatunnel_hocon,
    iter_hocon_plugin_blocks,
    parse_hocon_template,
)

#: 明文凭据金丝雀：任何 HOCON 文本中出现都视为红线泄露。
SECRET_CANARY = "S3cr3t-Canary-Must-Never-Leak-0x9f"

_PLACEHOLDER_PATTERN = re.compile(r"\$\{[A-Za-z0-9_]+\}")
_FORBIDDEN_SQL_KEYWORDS = ("DROP", "TRUNCATE", "GRANT", "ALTER", "DELETE", "UPDATE")


# ===========================================================================
# 夹具与构造器
# ===========================================================================
@pytest.fixture()
def credential_env(monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    """模拟 Worker 在执行瞬间注入的 SeaTunnel 变量。

    pyhocon 的 ``${VAR}`` 解析会回落到进程环境变量，因此该夹具既能证明占位符名称
    与 Worker 注入的变量名完全一致，又能让严格模式（``resolve=True``）零错误解析。
    """
    source_secret = "materialized-source-secret-for-test"
    target_secret = "materialized-target-secret-for-test"
    monkeypatch.setenv("SECRET_SOURCE_PASSWORD", source_secret)
    monkeypatch.setenv("SECRET_TARGET_PASSWORD", target_secret)
    return source_secret, target_secret


def _datasource(
    ds_type: DataSourceTypeEnum,
    *,
    database_name: str,
    port: int,
    username: str,
    host: str = "db.internal",
    extra_params: dict[str, Any] | None = None,
) -> DataSource:
    now = datetime.now(UTC)
    datasource = DataSource(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        name=f"{database_name}_datasource",
        ds_type=ds_type,
        environment=EnvironmentEnum.PROD,
        host=host,
        port=port,
        database_name=database_name,
        username=username,
        secret_ref_id=uuid.uuid4(),
        extra_params=dict(extra_params or {}),
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
        status=DataSourceStatusEnum.ACTIVE,
    )
    datasource.created_at = now
    datasource.updated_at = now
    return datasource


def _source_datasource() -> DataSource:
    # extra_params 中故意放入明文金丝雀，验证编译器绝不读取/输出任意凭据字段。
    return _datasource(
        DataSourceTypeEnum.MYSQL,
        database_name="shop_oltp",
        port=3306,
        username="etl_reader",
        extra_params={"password": SECRET_CANARY, "connectTimeout": "3000"},
    )


def _target_datasource() -> DataSource:
    return _datasource(
        DataSourceTypeEnum.POSTGRESQL,
        database_name="dw_olap",
        port=5433,
        username="dw_writer",
    )


def _plan_kwargs() -> dict[str, Any]:
    """场景 1 的完整契约：订单 + 用户宽表，含去重、PII 脱敏、显式 CAST 与质量规则列。"""
    return {
        "source_tables": ["shop.orders", "shop.users"],
        "join_conditions": [
            JoinClause(
                left_table="shop.orders",
                left_column="user_id",
                right_table="shop.users",
                right_column="id",
                join_type="INNER",
            )
        ],
        "dedup_strategy": DedupStrategy(
            partition_keys=["order_id"],
            order_by_column="updated_at",
            order_direction="DESC",
        ),
        "field_mappings": [
            FieldMapping(
                source_table="shop.orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="user_id",
                target_column="user_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.users",
                source_column="full_name",
                target_column="user_name",
                pii_transform="MASK_NAME",
            ),
            FieldMapping(
                source_table="shop.users",
                source_column="phone",
                target_column="phone",
                pii_transform="MASK_PHONE",
            ),
            FieldMapping(
                source_table="shop.users",
                source_column="email",
                target_column="email",
                pii_transform="MASK_EMAIL",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_amount",
                target_column="order_amount",
                cast_to="DECIMAL(18,2)",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_status",
                target_column="order_status",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_source",
                target_column="order_source",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="updated_at",
                target_column="updated_at",
                cast_to="TIMESTAMPTZ",
            ),
        ],
        "target_table": "dw.user_orders_wide",
        "shadow_table": "dw.user_orders_wide__shadow",
        "error_table": "dw.user_orders_wide_err",
        "primary_keys": ["order_id"],
        "write_mode": "SHADOW_ATOMIC_SWAP",
        "pii_waivers": [
            PiiWaiver(
                source_table="shop.users",
                column="email",
                justification="邮箱已按 MASK_EMAIL 脱敏后写入宽表，此处仅声明审计基线。",
                declared_by_role="SECURITY_APPROVER",
            )
        ],
    }


def _quality_kwargs() -> dict[str, Any]:
    return {
        "rules": [
            QualityRule(
                rule_id="NEGATIVE_AMOUNT",
                column="order_amount",
                sql_predicate="order_amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="订单金额不得为负数",
            ),
            QualityRule(
                rule_id="STATUS_PRESENT",
                column="order_status",
                sql_predicate="order_status IS NOT NULL AND order_status <> ''",
                error_code="ERR_EMPTY_STATUS",
                description="订单状态不得为空",
            ),
        ],
        "max_rejection_rate": 0.20,
    }


def _make_plan(**overrides: Any) -> EtlPlan:
    return EtlPlan(**{**_plan_kwargs(), **overrides})


def _make_quality(**overrides: Any) -> QualityContract:
    return QualityContract(**{**_quality_kwargs(), **overrides})


def _block_config(block: HoconPluginBlock):
    """把单个插件块包装成独立文档后严格解析（变量已在 ``credential_env`` 中物化）。"""
    parsed = ConfigFactory.parse_string(f"{block.plugin} {{ {block.body} }}")
    return parsed[block.plugin]


def _transform_sql(hocon: str) -> dict[str, str]:
    """按 ``plugin_output`` 汇总三路 transform 视图 SQL。"""
    queries: dict[str, str] = {}
    for block in iter_hocon_plugin_blocks(hocon, "transform"):
        node = _block_config(block)
        queries[str(node["plugin_output"])] = str(node["query"]).strip()
    return queries


# ===========================================================================
# T3.1 主验收：EtlPlan → SeaTunnel HOCON
# ===========================================================================
def test_etl_plan_to_hocon_compiler(credential_env: tuple[str, str]) -> None:
    source_secret, target_secret = credential_env
    plan = _make_plan()
    quality = _make_quality()

    hocon = compile_etl_plan_to_seatunnel_hocon(
        plan,
        quality,
        _source_datasource(),
        _target_datasource(),
    )

    # ------------------------------------------------------------------
    # 1) 零明文凭据：只允许两个占位符，且占位符数量与插件数量严格一致
    # ------------------------------------------------------------------
    assert isinstance(hocon, str)
    assert hocon.endswith("\n")
    assert "\r" not in hocon
    assert hocon.count(SOURCE_CREDENTIAL_PLACEHOLDER) == 2  # 两张源表
    assert hocon.count(TARGET_CREDENTIAL_PLACEHOLDER) == 2  # 有效数据 + 错误分流
    assert _PLACEHOLDER_PATTERN.findall(hocon) == [
        SOURCE_CREDENTIAL_PLACEHOLDER,
        SOURCE_CREDENTIAL_PLACEHOLDER,
        TARGET_CREDENTIAL_PLACEHOLDER,
        TARGET_CREDENTIAL_PLACEHOLDER,
    ]
    assert 'password = "' not in hocon
    assert SECRET_CANARY not in hocon
    assert "secret://" not in hocon
    assert "etl_reader" in hocon
    assert "dw_writer" in hocon

    # ------------------------------------------------------------------
    # 2) 插件块结构：source ×2 / transform ×3 / sink ×2
    # ------------------------------------------------------------------
    all_blocks = iter_hocon_plugin_blocks(hocon)
    assert [block.section for block in all_blocks] == [
        "source",
        "source",
        "transform",
        "transform",
        "transform",
        "sink",
        "sink",
    ]
    assert [block.plugin for block in all_blocks] == [
        "Jdbc",
        "Jdbc",
        "Sql",
        "Sql",
        "Sql",
        "Jdbc",
        "Jdbc",
    ]
    assert all(block.body for block in all_blocks)
    with pytest.raises(ValueError):
        iter_hocon_plugin_blocks(hocon, "not-a-section")

    # ------------------------------------------------------------------
    # 3) pyhocon 模板解析（resolve=False，占位符原样保留）
    # ------------------------------------------------------------------
    template = parse_hocon_template(hocon)
    assert template["env.job.mode"] == "BATCH"
    assert template["env.parallelism"] == 1
    job_name = template["env.job.name"]
    assert re.fullmatch(r"etl-agent-[a-z0-9_]{1,40}-[0-9a-f]{10}", job_name)
    assert job_name.startswith("etl-agent-dw_user_orders_wide-")

    # 严格模式（Worker 已注入变量）同样必须零错误解析
    strict = ConfigFactory.parse_string(hocon)
    assert strict["env.job.name"] == job_name
    assert strict["source.Jdbc.password"] == source_secret
    assert strict["sink.Jdbc.password"] == target_secret

    # ------------------------------------------------------------------
    # 4) source：只选取依赖列，连接信息来自数据源元数据而非凭据
    # ------------------------------------------------------------------
    source_blocks = iter_hocon_plugin_blocks(hocon, "source")
    orders_source = _block_config(source_blocks[0])
    users_source = _block_config(source_blocks[1])
    assert orders_source["plugin_output"] == "src_0"
    assert users_source["plugin_output"] == "src_1"
    for source_node in (orders_source, users_source):
        assert source_node["driver"] == "com.mysql.cj.jdbc.Driver"
        assert source_node["url"].startswith("jdbc:mysql://db.internal:3306/shop_oltp?")
        assert source_node["user"] == "etl_reader"
        assert source_node["password"] == source_secret
        assert "connection_check_timeout_sec" in source_node
    orders_query = str(orders_source["query"])
    users_query = str(users_source["query"])
    assert "FROM shop.orders" in orders_query
    assert "FROM shop.users" in users_query
    assert "order_amount" in orders_query and "updated_at" in orders_query
    assert "phone" in users_query and "email" in users_query
    assert "id" in users_query.split("FROM")[0]  # Join 键必须被读取
    assert "SELECT *" not in hocon

    # ------------------------------------------------------------------
    # 5) transform：Join + 主键去重、质量分流、PII 脱敏与显式 CAST
    # ------------------------------------------------------------------
    queries = _transform_sql(hocon)
    assert set(queries) == {"joined_records_view", "valid_records_view", "error_records_view"}

    joined_sql = queries["joined_records_view"]
    assert "FROM src_0" in joined_sql
    assert "INNER JOIN src_1 ON src_0.user_id = src_1.id" in joined_sql
    assert (
        f"ROW_NUMBER() OVER (PARTITION BY src_0.order_id "
        f"ORDER BY CAST(src_0.updated_at AS TIMESTAMP_TZ) DESC) AS {DEDUP_ROW_NUMBER_COLUMN}"
    ) in joined_sql
    assert "order_amount AS order_amount" in joined_sql  # 类型 CAST 下沉到 valid 视图
    # 手机号 13812345678 -> 138****5678 的确定性脱敏表达式
    assert (
        "CONCAT(SUBSTRING(src_1.phone, 1, 3), '****', "
        "SUBSTRING(src_1.phone, LENGTH(src_1.phone) - 3, 4))"
    ) in joined_sql
    assert "POSITION('@' IN src_1.email)" in joined_sql
    assert "****" in joined_sql and "***" in joined_sql

    valid_sql = queries["valid_records_view"]
    assert valid_sql.startswith("SELECT")
    assert "FROM joined_records_view" in valid_sql
    assert "WHERE __etl_dedup_row_number = 1" in valid_sql
    assert "(order_amount >= 0)" in valid_sql
    assert "(order_status IS NOT NULL AND order_status <> '')" in valid_sql
    assert "OR " not in valid_sql  # 有效分支必须全部规则同时满足
    assert "src_0" not in valid_sql and "src_1" not in valid_sql

    error_sql = queries["error_records_view"]
    assert "FROM joined_records_view" in error_sql
    assert "WHEN order_amount < 0 THEN 'ERR_NEGATIVE_AMOUNT'" in (error_sql)
    assert "END AS error_code" in error_sql
    assert "END AS rule_expr" in error_sql
    assert "CURRENT_TIMESTAMP AS captured_at" in error_sql
    assert "CONCAT(" in error_sql and "AS raw_record_json" in error_sql
    assert "CHR(92)" in error_sql and "CHR(34)" in error_sql  # JSON 转义不依赖反斜杠字面量
    assert '"order_id":' in error_sql and '"phone":' in error_sql
    assert "CAST(phone AS STRING)" in error_sql  # 错误样本复用已脱敏视图
    assert "src_1.phone" not in error_sql
    assert error_sql.count("WHEN ") >= 4  # 两条规则 × (error_code + rule_expr) 两个 CASE
    assert " OR " in error_sql.split("WHERE", 1)[1]

    for name, sql in queries.items():
        parsed = sqlglot.parse_one(sql)
        assert parsed.key == "select", name
        upper = sql.upper()
        for keyword in _FORBIDDEN_SQL_KEYWORDS:
            assert not re.search(rf"\b{keyword}\b", upper), (name, keyword)
        assert ";" not in sql

    # ------------------------------------------------------------------
    # 6) sink：影子表 + 错误表双分支，且禁止 Worker 执行 DDL
    # ------------------------------------------------------------------
    sink_blocks = iter_hocon_plugin_blocks(hocon, "sink")
    valid_sink = _block_config(sink_blocks[0])
    error_sink = _block_config(sink_blocks[1])

    assert valid_sink["plugin_input"] == "valid_records_view"
    assert valid_sink["table"] == "dw.user_orders_wide__shadow"
    assert valid_sink["database"] == "dw_olap"
    assert valid_sink["data_save_mode"] == "DROP_DATA"
    assert valid_sink["schema_save_mode"] == "ERROR_WHEN_SCHEMA_NOT_EXIST"
    assert valid_sink["generate_sink_sql"] is True
    assert list(valid_sink["primary_keys"]) == ["order_id"]
    assert valid_sink["password"] == target_secret
    assert valid_sink["driver"] == "org.postgresql.Driver"
    assert valid_sink["url"].startswith("jdbc:postgresql://db.internal:5433/dw_olap?")

    assert error_sink["plugin_input"] == "error_records_view"
    assert error_sink["table"] == "dw.user_orders_wide_err"
    assert error_sink["data_save_mode"] == "APPEND_DATA"
    assert error_sink["schema_save_mode"] == "ERROR_WHEN_SCHEMA_NOT_EXIST"
    assert "primary_keys" not in error_sink
    assert error_sink["password"] == target_secret

    # 目标表名（正式表）不得出现在影子表写入分支中
    assert valid_sink["table"] != plan.target_table

    # ------------------------------------------------------------------
    # 7) 编译器的公共解析工具行为
    # ------------------------------------------------------------------
    with pytest.raises(HoconCompilationError) as empty_error:
        parse_hocon_template("   ")
    assert empty_error.value.code == "EMPTY_HOCON_DOCUMENT"
    with pytest.raises(TypeError):
        iter_hocon_plugin_blocks(None)  # type: ignore[arg-type]


# ===========================================================================
# T3.1 确定性、写模式与 job 命名
# ===========================================================================
def test_etl_plan_to_hocon_compiler_is_deterministic_and_honours_write_mode(
    credential_env: tuple[str, str],
) -> None:
    plan = _make_plan()
    quality = _make_quality()
    source_ds = _source_datasource()
    target_ds = _target_datasource()

    first = compile_etl_plan_to_seatunnel_hocon(plan, quality, source_ds, target_ds)
    second = compile_etl_plan_to_seatunnel_hocon(plan, quality, source_ds, target_ds)
    assert first == second, "相同输入必须得到逐字节相同的 HOCON（可被 SHA256 冻结）"

    # 质量规则变化 -> job.name 与文本同时变化，避免作业名碰撞
    variant = compile_etl_plan_to_seatunnel_hocon(
        plan,
        _make_quality(rules=_quality_kwargs()["rules"][:1]),
        source_ds,
        target_ds,
    )
    assert variant != first
    assert (
        parse_hocon_template(variant)["env.job.name"]
        != (parse_hocon_template(first)["env.job.name"])
    )

    # APPEND 模式：有效数据直接追加到正式表，且不再出现影子表
    append_plan = _make_plan(write_mode="APPEND")
    append_hocon = compile_etl_plan_to_seatunnel_hocon(
        append_plan,
        quality,
        source_ds,
        target_ds,
    )
    append_sink = _block_config(iter_hocon_plugin_blocks(append_hocon, "sink")[0])
    assert append_sink["table"] == "dw.user_orders_wide"
    assert append_sink["data_save_mode"] == "APPEND_DATA"
    assert "dw.user_orders_wide__shadow" not in append_hocon
    assert (
        parse_hocon_template(append_hocon)["env.job.name"]
        != (parse_hocon_template(first)["env.job.name"])
    )

    # 编译产物始终是合法 HOCON（模板模式 + 严格模式双验证）
    for document in (first, variant, append_hocon):
        assert parse_hocon_template(document)["env.job.mode"] == "BATCH"
        ConfigFactory.parse_string(document)


# ===========================================================================
# T3.1 编译期拒绝：安全边界与不支持的数据源
# ===========================================================================
def test_etl_plan_to_hocon_compiler_rejects_unsafe_or_unsupported_inputs() -> None:
    plan = _make_plan()
    quality = _make_quality()

    # 1) 质量规则引用了未映射的目标列
    bad_quality = _make_quality(
        rules=[
            QualityRule(
                rule_id="PHONE_RULE",
                column="not_mapped_column",
                sql_predicate="not_mapped_column IS NOT NULL",
                error_code="ERR_UNMAPPED",
                description="引用不存在的目标列",
            )
        ]
    )
    with pytest.raises(HoconCompilationError) as rule_error:
        compile_etl_plan_to_seatunnel_hocon(
            plan,
            bad_quality,
            _source_datasource(),
            _target_datasource(),
        )
    assert rule_error.value.code == "QUALITY_RULE_COLUMN_NOT_MAPPED"
    assert "not_mapped_column" in str(rule_error.value)

    # 2) 源端/目标端不支持 JDBC 编译（文件类数据源必须走专用连接器）
    for ds_type, expected_code in (
        (DataSourceTypeEnum.CSV, "UNSUPPORTED_SOURCE_DATASOURCE_TYPE"),
        (DataSourceTypeEnum.REST_API, "UNSUPPORTED_SOURCE_DATASOURCE_TYPE"),
    ):
        unsupported_source = _datasource(
            ds_type,
            database_name="shop_export",
            port=0,
            username="file_reader",
        )
        with pytest.raises(HoconCompilationError) as unsupported_error:
            compile_etl_plan_to_seatunnel_hocon(
                plan,
                quality,
                unsupported_source,
                _target_datasource(),
            )
        assert unsupported_error.value.code == expected_code

    unsupported_target = _datasource(
        DataSourceTypeEnum.S3,
        database_name="datalake",
        port=443,
        username="s3_writer",
    )
    with pytest.raises(HoconCompilationError) as target_error:
        compile_etl_plan_to_seatunnel_hocon(
            plan,
            quality,
            _source_datasource(),
            unsupported_target,
        )
    assert target_error.value.code == "UNSUPPORTED_TARGET_DATASOURCE_TYPE"

    # 3) 数据源元数据缺失/非法
    broken_host = _source_datasource()
    broken_host.host = "   "
    with pytest.raises(HoconCompilationError) as host_error:
        compile_etl_plan_to_seatunnel_hocon(
            plan,
            quality,
            broken_host,
            _target_datasource(),
        )
    assert host_error.value.code == "MISSING_DATASOURCE_ATTRIBUTE"

    broken_port = _source_datasource()
    broken_port.port = 0
    with pytest.raises(HoconCompilationError) as port_error:
        compile_etl_plan_to_seatunnel_hocon(
            plan,
            quality,
            broken_port,
            _target_datasource(),
        )
    assert port_error.value.code == "INVALID_DATASOURCE_PORT"

    broken_type = _source_datasource()
    broken_type.ds_type = "MONGO"  # type: ignore[assignment]
    with pytest.raises(HoconCompilationError) as type_error:
        compile_etl_plan_to_seatunnel_hocon(
            plan,
            quality,
            broken_type,
            _target_datasource(),
        )
    assert type_error.value.code == "INVALID_DATASOURCE_TYPE"

    # 4) 自由表达式包含三引号会破坏 HOCON 多行字符串边界
    hostile_mapping = FieldMapping(
        source_table="shop.orders",
        source_column="order_status",
        target_column="order_status",
        expression='CONCAT("""x""", order_status)',
    )
    hostile_plan = _make_plan(
        field_mappings=[
            FieldMapping(
                source_table="shop.orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            hostile_mapping,
        ],
        dedup_strategy=None,
        join_conditions=[],
        source_tables=["shop.orders"],
        primary_keys=["order_id"],
        pii_waivers=[],
    )
    with pytest.raises(HoconCompilationError) as literal_error:
        compile_etl_plan_to_seatunnel_hocon(
            hostile_plan,
            QualityContract(),
            _source_datasource(),
            _target_datasource(),
        )
    assert literal_error.value.code == "UNSAFE_HOCON_LITERAL"

    # 5) 参数类型守卫
    with pytest.raises(TypeError):
        compile_etl_plan_to_seatunnel_hocon(  # type: ignore[arg-type]
            {"source_tables": ["shop.orders"]},
            quality,
            _source_datasource(),
            _target_datasource(),
        )
    with pytest.raises(TypeError):
        compile_etl_plan_to_seatunnel_hocon(  # type: ignore[arg-type]
            plan,
            {"rules": []},
            _source_datasource(),
            _target_datasource(),
        )


# ===========================================================================
# T3.1 强类型契约与默认值
# ===========================================================================
def test_etl_plan_schema_and_contract_validation() -> None:
    plan = _make_plan()
    quality = _make_quality()

    # ---- 正向：默认值与序列化 ----
    supervision = RuntimeSupervisionContract(
        max_read_rows=1_000_000,
        max_write_bytes=536_870_912,
        max_execution_seconds=600,
    )
    assert supervision.max_amplification_ratio == 1.2
    assert supervision.max_rejection_rate == 0.20
    assert QualityContract().max_rejection_rate == 0.20
    assert QualityContract().rules == []
    assert (
        EtlPlan.model_validate(_make_plan(write_mode="APPEND").model_dump(mode="json")).write_mode
        == "APPEND"
    )
    assert plan.target_columns == (
        "order_id",
        "user_id",
        "user_name",
        "phone",
        "email",
        "order_amount",
        "order_status",
        "order_source",
        "updated_at",
    )
    assert plan.mapping_for_target("phone").pii_transform == "MASK_PHONE"  # type: ignore[union-attr]
    assert plan.mapping_for_target("missing") is None
    assert (
        FieldMapping(
            source_table="shop.orders",
            source_column="order_id",
            target_column="order_id",
        ).json_value_kind
        == "STRING"
    )
    assert SUPPORTED_JDBC_DATASOURCE_TYPES == frozenset(
        {
            DataSourceTypeEnum.MYSQL,
            DataSourceTypeEnum.POSTGRESQL,
            DataSourceTypeEnum.DORIS,
            DataSourceTypeEnum.CLICKHOUSE,
            DataSourceTypeEnum.ORACLE,
        }
    )
    assert QualityContract.model_validate(quality.model_dump(mode="json")) == quality

    # ---- 反向：质量契约 ----
    with pytest.raises(ValidationError):
        QualityContract(max_rejection_rate=1.5)
    with pytest.raises(ValidationError):
        QualityContract(max_rejection_rate=-0.1)
    with pytest.raises(ValidationError):
        QualityContract(rules=[_quality_kwargs()["rules"][0], _quality_kwargs()["rules"][0]])
    with pytest.raises(ValidationError):
        QualityRule(
            rule_id="bad-rule-id!",
            column="order_amount",
            sql_predicate="order_amount >= 0",
            error_code="ERR_X",
            description="非法 rule_id",
        )
    with pytest.raises(ValidationError):
        QualityRule(
            rule_id="RULE_OK",
            column="order_amount",
            sql_predicate="order_amount >= 0",
            error_code="err-lowercase",
            description="非法 error_code",
        )
    with pytest.raises(ValidationError):
        QualityRule(
            rule_id="RULE_OK",
            column="order_amount",
            sql_predicate="   ",
            error_code="ERR_X",
            description="空谓词",
        )

    # ---- 反向：监督契约 ----
    with pytest.raises(ValidationError):
        RuntimeSupervisionContract(
            max_read_rows=0,
            max_write_bytes=1,
            max_execution_seconds=1,
        )
    with pytest.raises(ValidationError):
        RuntimeSupervisionContract(
            max_read_rows=1,
            max_write_bytes=1,
            max_execution_seconds=1,
            max_amplification_ratio=0,
        )
    with pytest.raises(ValidationError):
        RuntimeSupervisionContract(
            max_read_rows=1,
            max_write_bytes=1,
            max_execution_seconds=1,
            max_rejection_rate=2,
        )

    # ---- 反向：EtlPlan 结构一致性 ----
    with pytest.raises(ValidationError):
        _make_plan(source_tables=[])
    with pytest.raises(ValidationError):
        _make_plan(field_mappings=[])
    with pytest.raises(ValidationError):
        _make_plan(source_tables=["shop.orders"])
    with pytest.raises(ValidationError):
        _make_plan(primary_keys=["missing_column"])
    with pytest.raises(ValidationError):
        _make_plan(
            dedup_strategy=DedupStrategy(
                partition_keys=["missing_key"], order_by_column="updated_at"
            )
        )
    with pytest.raises(ValidationError):
        _make_plan(
            dedup_strategy=DedupStrategy(
                partition_keys=["order_id"],
                order_by_column="missing_order_by",
            )
        )
    with pytest.raises(ValidationError):
        _make_plan(shadow_table="dw.other_shadow")
    with pytest.raises(ValidationError):
        _make_plan(error_table="dw.other_err")
    with pytest.raises(ValidationError):
        _make_plan(join_conditions=[])
    with pytest.raises(ValidationError):
        _make_plan(
            join_conditions=[
                JoinClause(
                    left_table="shop.users",
                    left_column="id",
                    right_table="shop.orders",
                    right_column="user_id",
                )
            ]
        )
    with pytest.raises(ValidationError):
        _make_plan(
            join_conditions=[
                JoinClause(
                    left_table="shop.orders",
                    left_column="user_id",
                    right_table="shop.orders",
                    right_column="id",
                )
            ]
        )
    with pytest.raises(ValidationError):
        _make_plan(
            field_mappings=[
                FieldMapping(
                    source_table="shop.orders",
                    source_column="order_id",
                    target_column="order_id",
                ),
                FieldMapping(
                    source_table="shop.orders",
                    source_column="user_id",
                    target_column="order_id",
                ),
            ],
            dedup_strategy=None,
            primary_keys=[],
        )
    with pytest.raises(ValidationError):
        _make_plan(
            field_mappings=[
                FieldMapping(
                    source_table="shop.unknown",
                    source_column="order_id",
                    target_column="order_id",
                )
            ],
            join_conditions=[],
            dedup_strategy=None,
            source_tables=["shop.orders"],
            primary_keys=[],
        )
    with pytest.raises(ValidationError):
        _make_plan(
            field_mappings=[
                FieldMapping(
                    source_table="shop.orders",
                    source_column="order_id; DROP TABLE dw.x",
                    target_column="order_id",
                )
            ],
            join_conditions=[],
            dedup_strategy=None,
            source_tables=["shop.orders"],
            primary_keys=[],
        )
    with pytest.raises(ValidationError):
        _make_plan(
            field_mappings=[
                FieldMapping(
                    source_table="shop.orders",
                    source_column="order_id",
                    target_column="order_id",
                    cast_to="DECIMAL(18,2); DROP TABLE dw.x",
                )
            ],
            join_conditions=[],
            dedup_strategy=None,
            source_tables=["shop.orders"],
            primary_keys=[],
        )
    with pytest.raises(ValidationError):
        _make_plan(
            pii_waivers=[
                PiiWaiver(
                    source_table="shop.users",
                    column="email",
                    justification="重复豁免声明，必须被拒绝。",
                ),
                PiiWaiver(
                    source_table="shop.users",
                    column="email",
                    justification="重复豁免声明，必须被拒绝。",
                ),
            ]
        )
    with pytest.raises(ValidationError):
        _make_plan(
            pii_waivers=[
                PiiWaiver(
                    source_table="shop.users",
                    column="not_mapped",
                    justification="豁免未映射列没有任何意义。",
                )
            ]
        )
    with pytest.raises(ValidationError):
        _make_plan(unexpected_field=True)  # type: ignore[call-arg]


# ===========================================================================
# T3.1 LangGraph 状态契约
# ===========================================================================
def test_etl_graph_state_contract() -> None:
    annotations = EtlGraphState.__annotations__
    assert set(STATE_REQUIRED_KEYS) <= set(annotations)
    assert MAX_REPAIR_ITERATIONS == 3
    assert [node.value for node in GraphNodeName] == [
        "intent_recall",
        "intent_parser",
        "plan_generator",
        "deterministic_gate",
        "auto_repair",
    ]

    hints = get_type_hints(EtlGraphState, include_extras=True)
    for field_name in ("messages", "repair_history"):
        hint = hints[field_name]
        assert get_origin(hint) is not None
        assert operator.add in get_args(hint)[1:], f"{field_name} 缺少 operator.add reducer"

    state = build_initial_state(
        thread_id=str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="把 MySQL 的订单与用户同步到数仓宽表，按 order_id 去重",
        source_datasource_id=str(uuid.uuid4()),
        target_datasource_id=str(uuid.uuid4()),
        source_profile_snapshot=[{"table_name": "shop.orders", "columns": []}],
        target_profile_snapshot={"table_name": "dw.user_orders_wide"},
        source_tables=["shop.orders", "shop.users"],
        intent_summary="  订单宽表同步  ",
    )

    assert set(STATE_REQUIRED_KEYS) <= set(state)
    # Checkpoint 只允许 JSON/msgpack 可往返的字符串值，不得写入自定义 Enum 实例。
    assert state["workflow_status"] == ConversationWorkflowStatusEnum.RUNNING.value
    assert state["intent_summary"] == "订单宽表同步"
    assert state["missing_slots"] == []
    assert state["clarification_questions"] == []
    assert state["clarification_request"] is None
    assert state["candidate_etl_plan"] is None
    assert state["candidate_hocon"] == ""
    assert state["gate_passed"] is False
    assert state["gate_validation_errors"] == []
    assert state["gate_validation_warnings"] == []
    assert state["repair_iteration_count"] == 0
    assert state["last_error"] is None
    assert state["source_profile_snapshot"] == [{"table_name": "shop.orders", "columns": []}]
    assert state["target_profile_snapshot"] == {"table_name": "dw.user_orders_wide"}

    # 可变容器必须彼此独立，禁止跨会话共享引用
    other = build_initial_state(
        thread_id=str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="第二条互不影响的会话",
        source_datasource_id=str(uuid.uuid4()),
        target_datasource_id=str(uuid.uuid4()),
    )
    state["messages"].append({"role": "user", "content": "hello"})
    assert other["messages"] == []
    assert state["source_tables"] is not other["source_tables"]

    payload = state_to_checkpoint_payload(state)
    assert payload == state
    assert payload["messages"] == [{"role": "user", "content": "hello"}]
    payload["messages"].append({"role": "assistant", "content": "hi"})
    assert len(state["messages"]) == 1  # 深拷贝，不反向污染状态

    with pytest.raises(ValueError):
        build_initial_state(
            thread_id="  ",
            pipeline_id=str(uuid.uuid4()),
            tenant_id=str(uuid.uuid4()),
            maker_id=str(uuid.uuid4()),
            user_request="x",
            source_datasource_id=str(uuid.uuid4()),
            target_datasource_id=str(uuid.uuid4()),
        )
    with pytest.raises(TypeError):
        build_initial_state(
            thread_id=uuid.uuid4(),  # type: ignore[arg-type]
            pipeline_id=str(uuid.uuid4()),
            tenant_id=str(uuid.uuid4()),
            maker_id=str(uuid.uuid4()),
            user_request="x",
            source_datasource_id=str(uuid.uuid4()),
            target_datasource_id=str(uuid.uuid4()),
        )


def test_etl_graph_state_checkpoint_payload_rejects_non_json_values() -> None:
    state = build_initial_state(
        thread_id=str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="状态必须只包含纯 JSON 值",
        source_datasource_id=str(uuid.uuid4()),
        target_datasource_id=str(uuid.uuid4()),
    )
    # JSON 安全状态可直接落 Checkpoint
    assert json.loads(json.dumps(state)) == state_to_checkpoint_payload(state)

    # UUID 对象必须由节点显式转字符串，否则立即失败（禁止 Checkpoint 静默丢字段）
    state["candidate_etl_plan"] = {"pipeline_version_id": uuid.uuid4()}
    with pytest.raises(TypeError):
        state_to_checkpoint_payload(state)

    state["candidate_etl_plan"] = {"pipeline_version_id": str(uuid.uuid4())}
    assert isinstance(state_to_checkpoint_payload(state), dict)

    with pytest.raises(TypeError):
        state_to_checkpoint_payload([])  # type: ignore[arg-type]


# ===========================================================================
# T3.2 门禁夹具：只读元数据快照与门禁调用
# ===========================================================================
def _orders_profile() -> MetadataProfilePayload:
    return MetadataProfilePayload(
        table_name="shop.orders",
        columns=[
            ColumnMeta(
                name="order_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
                ordinal_position=1,
            ),
            ColumnMeta(name="user_id", data_type="BIGINT", nullable=False, ordinal_position=2),
            ColumnMeta(
                name="order_amount",
                data_type="DECIMAL(18,2)",
                nullable=False,
                ordinal_position=3,
            ),
            ColumnMeta(
                name="order_status",
                data_type="VARCHAR(32)",
                nullable=False,
                ordinal_position=4,
            ),
            ColumnMeta(name="order_source", data_type="VARCHAR(32)", ordinal_position=5),
            ColumnMeta(
                name="updated_at",
                data_type="DATETIME(6)",
                nullable=False,
                ordinal_position=6,
            ),
        ],
        primary_keys=["order_id"],
        approx_row_count=200,
        inferred_sensitivity=SensitivityLevelEnum.L2_INTERNAL,
    )


def _users_profile() -> MetadataProfilePayload:
    return MetadataProfilePayload(
        table_name="shop.users",
        columns=[
            ColumnMeta(
                name="id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
                ordinal_position=1,
            ),
            ColumnMeta(name="full_name", data_type="VARCHAR(64)", ordinal_position=2),
            ColumnMeta(name="phone", data_type="VARCHAR(20)", ordinal_position=3),
            ColumnMeta(name="email", data_type="VARCHAR(128)", ordinal_position=4),
        ],
        primary_keys=["id"],
        detected_pii_columns=[
            PiiColumnInfo(
                column_name="full_name",
                pii_type="PERSON_NAME",
                detection_method="BOTH",
                sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
            ),
            PiiColumnInfo(
                column_name="phone",
                pii_type="PHONE",
                detection_method="BOTH",
                sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
            ),
            PiiColumnInfo(
                column_name="email",
                pii_type="EMAIL",
                detection_method="BOTH",
                sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
            ),
        ],
        approx_row_count=100,
        inferred_sensitivity=SensitivityLevelEnum.L3_CONFIDENTIAL,
    )


def _target_profile() -> MetadataProfilePayload:
    return MetadataProfilePayload(
        table_name="dw.user_orders_wide",
        columns=[
            ColumnMeta(
                name="order_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
                ordinal_position=1,
            ),
            ColumnMeta(name="user_id", data_type="BIGINT", nullable=False, ordinal_position=2),
            ColumnMeta(
                name="user_name", data_type="VARCHAR(64)", nullable=False, ordinal_position=3
            ),
            ColumnMeta(name="phone", data_type="VARCHAR(20)", ordinal_position=4),
            ColumnMeta(name="email", data_type="VARCHAR(128)", ordinal_position=5),
            ColumnMeta(
                name="order_amount",
                data_type="NUMERIC(18,2)",
                nullable=False,
                ordinal_position=6,
            ),
            ColumnMeta(
                name="order_status",
                data_type="VARCHAR(32)",
                nullable=False,
                ordinal_position=7,
            ),
            ColumnMeta(name="order_source", data_type="VARCHAR(32)", ordinal_position=8),
            ColumnMeta(
                name="updated_at",
                data_type="TIMESTAMPTZ",
                nullable=False,
                ordinal_position=9,
            ),
        ],
        primary_keys=["order_id"],
        inferred_sensitivity=SensitivityLevelEnum.L3_CONFIDENTIAL,
    )


def _single_target_profile() -> MetadataProfilePayload:
    return MetadataProfilePayload(
        table_name="dw.single_target",
        columns=[
            ColumnMeta(
                name="order_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
                ordinal_position=1,
            ),
            ColumnMeta(
                name="order_amount",
                data_type="DECIMAL(18,2)",
                nullable=False,
                ordinal_position=2,
            ),
        ],
        primary_keys=["order_id"],
        inferred_sensitivity=SensitivityLevelEnum.L2_INTERNAL,
    )


def _source_profiles() -> list[MetadataProfilePayload]:
    return [_orders_profile(), _users_profile()]


def _compile_for(plan: EtlPlan, quality: QualityContract) -> str:
    return compile_etl_plan_to_seatunnel_hocon(
        plan,
        quality,
        _source_datasource(),
        _target_datasource(),
    )


def _gate_inputs() -> tuple[EtlPlan, QualityContract, str]:
    plan = _make_plan()
    quality = _make_quality()
    return plan, quality, _compile_for(plan, quality)


def _run_gate(
    plan: EtlPlan,
    hocon: str,
    quality: QualityContract,
    *,
    source_profiles: list[Any] | None = None,
    target_profile: Any = None,
    intent_text: str | None = None,
) -> GateValidationResult:
    return DeterministicStaticGate.validate(
        plan,
        hocon,
        _source_profiles() if source_profiles is None else source_profiles,
        _target_profile() if target_profile is None else target_profile,
        quality,
        intent_text=intent_text,
    )


def _error_codes(result: GateValidationResult) -> set[str]:
    return {issue.code.value for issue in result.errors}


def _warning_codes(result: GateValidationResult) -> set[str]:
    return {issue.code.value for issue in result.warnings}


def _single_table_plan(
    *,
    cast_to: str | None = None,
    expression: str | None = None,
) -> EtlPlan:
    """单表计划：``shop.orders.order_status`` 写入 ``dw.single_target.order_amount``。"""
    return EtlPlan(
        source_tables=["shop.orders"],
        field_mappings=[
            FieldMapping(
                source_table="shop.orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_status",
                target_column="order_amount",
                cast_to=cast_to,
                expression=expression,
                json_value_kind="NUMBER",
            ),
        ],
        dedup_strategy=None,
        target_table="dw.single_target",
        shadow_table="dw.single_target__shadow",
        error_table="dw.single_target_err",
        primary_keys=["order_id"],
    )


def _run_single_table_gate(
    plan: EtlPlan,
    quality: QualityContract,
    *,
    intent_text: str | None = None,
) -> GateValidationResult:
    return DeterministicStaticGate.validate(
        plan,
        _compile_for(plan, quality),
        [_orders_profile()],
        _single_target_profile(),
        quality,
        intent_text=intent_text,
    )


# ===========================================================================
# T3.2 正向验收：六类硬检查全部通过
# ===========================================================================
def test_deterministic_static_gate() -> None:
    plan, quality, hocon = _gate_inputs()

    result = _run_gate(plan, hocon, quality)

    assert isinstance(result, GateValidationResult)
    assert result.passed is True
    assert result.errors == []
    assert result.warnings == []
    assert result.can_auto_repair is False
    assert result.p0_blocked is False
    assert result.gate_status is GateStatusEnum.PASSED
    assert re.fullmatch(r"[0-9a-f]{64}", result.ast_digest)
    assert result.to_state_snapshot() == {
        "gate_passed": True,
        "gate_ast_digest": result.ast_digest,
        "gate_validation_errors": [],
        "gate_validation_warnings": [],
    }

    # 同一制品重复门禁必须得到同一 ast_digest（可被冻结/账本绑定）
    assert _run_gate(plan, hocon, quality).ast_digest == result.ast_digest

    # 纯缩进/空行变化不改变 AST 指纹，内容变化必须改变指纹
    reindented = "  " + hocon.replace("\n", "\n  ") + "\n\n"
    assert _run_gate(plan, reindented, quality).ast_digest == result.ast_digest
    changed = hocon.replace('job.mode = "BATCH"', 'job.mode = "STREAMING"')
    assert _run_gate(plan, changed, quality).ast_digest != result.ast_digest

    # 支持 EtlGraphState 中的 dict 快照（list[dict] / dict）作为门禁输入
    dict_profiles = [profile.model_dump(mode="json") for profile in _source_profiles()]
    dict_result = _run_gate(
        plan,
        hocon,
        quality,
        source_profiles=dict_profiles,
        target_profile=_target_profile().model_dump(mode="json"),
    )
    assert dict_result.passed is True
    assert dict_result.ast_digest == result.ast_digest


# ===========================================================================
# T3.2 高危 SQL / 越权 DDL 拦截（P0）
# ===========================================================================
def test_deterministic_static_gate_blocks_high_risk_sql() -> None:
    plan, quality, hocon = _gate_inputs()

    tampered = hocon.replace(
        "FROM src_0\n",
        "FROM src_0; DROP TABLE dw.user_orders_wide\n",
        1,
    )
    result = _run_gate(plan, tampered, quality)
    assert result.passed is False
    assert result.p0_blocked is True
    assert result.can_auto_repair is False
    assert GateIssueCode.ERR_P0_MULTI_STATEMENT.value in _error_codes(result)
    p0_issue = next(
        issue for issue in result.errors if issue.code is GateIssueCode.ERR_P0_MULTI_STATEMENT
    )
    assert p0_issue.severity is GateSeverity.P0_BLOCKED
    assert p0_issue.to_snapshot()["severity"] == "P0_BLOCKED"

    malicious_quality = _make_quality(
        rules=[
            QualityRule(
                rule_id="INJECT_DELETE",
                column="order_amount",
                sql_predicate=("order_amount >= 0; DELETE FROM dw.user_orders_wide WHERE 1 = 1"),
                error_code="ERR_INJECT",
                description="多语句注入测试",
            )
        ]
    )
    malicious_hocon = _compile_for(plan, malicious_quality)
    result = _run_gate(plan, malicious_hocon, malicious_quality)
    assert result.passed is False
    assert result.p0_blocked is True
    assert GateIssueCode.ERR_P0_MULTI_STATEMENT.value in _error_codes(result)

    hostile_plan = _single_table_plan(
        expression="1 FROM __gate_probe; DELETE FROM dw.single_target"
    )
    hostile_quality = QualityContract()
    result = _run_single_table_gate(hostile_plan, hostile_quality)
    assert result.passed is False
    assert result.p0_blocked is True
    assert GateIssueCode.ERR_P0_MULTI_STATEMENT.value in _error_codes(result)


# ===========================================================================
# T3.2 零明文凭据检查
# ===========================================================================
def test_deterministic_static_gate_detects_plaintext_credentials() -> None:
    plan, quality, hocon = _gate_inputs()
    leaked = "Sup3rS3cret!23"

    tampered = hocon.replace(SOURCE_CREDENTIAL_PLACEHOLDER, f'"{leaked}"')
    result = _run_gate(plan, tampered, quality)
    assert result.passed is False
    assert result.p0_blocked is True
    assert result.can_auto_repair is False
    assert GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value in _error_codes(result)
    assert leaked not in result.model_dump_json()
    assert leaked not in " ".join(issue.message for issue in result.errors)

    mismatched = hocon.replace(SOURCE_CREDENTIAL_PLACEHOLDER, TARGET_CREDENTIAL_PLACEHOLDER, 1)
    result = _run_gate(plan, mismatched, quality)
    assert result.passed is False
    assert result.p0_blocked is True
    assert GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH.value in _error_codes(result)

    url_leak = hocon.replace(
        "jdbc:mysql://db.internal:3306/shop_oltp?",
        "jdbc:mysql://db.internal:3306/shop_oltp?password=url-leak&",
        1,
    )
    result = _run_gate(plan, url_leak, quality)
    assert result.passed is False
    assert GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value in _error_codes(result)
    assert "url-leak" not in result.model_dump_json()

    tainted_plan = _make_plan(
        pii_waivers=[
            PiiWaiver(
                source_table="shop.users",
                column="email",
                justification="password = hunter2 为审计测试注入的明文凭据片段",
                declared_by_role="SECURITY_APPROVER",
            )
        ]
    )
    tainted_hocon = _compile_for(tainted_plan, quality)
    result = _run_gate(tainted_plan, tainted_hocon, quality)
    assert result.passed is False
    assert result.p0_blocked is True
    assert GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value in _error_codes(result)
    assert "hunter2" not in result.model_dump_json()


# ===========================================================================
# T3.2 HOCON 结构与视图串联
# ===========================================================================
def test_deterministic_static_gate_validates_hocon_structure() -> None:
    plan, quality, hocon = _gate_inputs()

    missing_transform = hocon.replace("transform {", "transformed {", 1)
    result = _run_gate(plan, missing_transform, quality)
    codes = _error_codes(result)
    assert result.passed is False
    assert result.p0_blocked is False
    assert GateIssueCode.ERR_HOCON_SECTION_MISSING.value in codes
    assert GateIssueCode.ERR_HOCON_TRANSFORM_VIEWS_MISSING.value in codes

    broken = hocon + "\nbroken {\n"
    result = _run_gate(plan, broken, quality)
    assert GateIssueCode.ERR_HOCON_PARSE_ERROR.value in _error_codes(result)

    wrong_sink_table = hocon.replace(
        'table = "dw.user_orders_wide__shadow"',
        'table = "dw.user_orders_wide_other"',
    )
    result = _run_gate(plan, wrong_sink_table, quality)
    assert GateIssueCode.ERR_HOCON_SINK_TARGET_MISMATCH.value in _error_codes(result)

    wrong_sink_input = hocon.replace(
        'plugin_input = "error_records_view"',
        'plugin_input = "valid_records_view"',
    )
    result = _run_gate(plan, wrong_sink_input, quality)
    assert GateIssueCode.ERR_HOCON_VIEW_WIRING.value in _error_codes(result)

    dropped_column = hocon.replace(
        "        order_status,\n        order_source,\n"
        "        CAST(updated_at AS TIMESTAMP_TZ) AS updated_at",
        "        order_status,\n"
        "        CAST(updated_at AS TIMESTAMP_TZ) AS updated_at",
        1,
    )
    replaced = 1 if dropped_column != hocon else 0
    assert replaced == 1
    result = _run_gate(plan, dropped_column, quality)
    assert GateIssueCode.ERR_VALID_VIEW_COLUMNS_MISMATCH.value in _error_codes(result)

    removed_rule = hocon.replace("'ERR_NEGATIVE_AMOUNT'", "'ERR_REWRITTEN'")
    result = _run_gate(plan, removed_rule, quality)
    assert GateIssueCode.ERR_QUALITY_RULE_MISSING_IN_HOCON.value in _error_codes(result)


# ===========================================================================
# T3.2 Schema 对齐与显式 CAST
# ===========================================================================
def test_deterministic_static_gate_schema_alignment_and_casts() -> None:
    plan, quality, hocon = _gate_inputs()

    orders_without_amount = _orders_profile().model_copy(
        update={
            "columns": [
                column for column in _orders_profile().columns if column.name != "order_amount"
            ],
            "primary_keys": ["order_id"],
        }
    )
    result = _run_gate(
        plan,
        hocon,
        quality,
        source_profiles=[orders_without_amount, _users_profile()],
    )
    assert result.passed is False
    assert GateIssueCode.ERR_SOURCE_COLUMN_MISSING.value in _error_codes(result)

    target_without_source = _target_profile().model_copy(
        update={
            "columns": [
                column for column in _target_profile().columns if column.name != "order_source"
            ]
        }
    )
    result = _run_gate(plan, hocon, quality, target_profile=target_without_source)
    assert result.passed is False
    assert GateIssueCode.ERR_TARGET_COLUMN_MISSING.value in _error_codes(result)

    wrong_target = MetadataProfilePayload(
        table_name="dw.other_table",
        columns=[
            ColumnMeta(
                name="order_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
            )
        ],
        primary_keys=["order_id"],
    )
    result = _run_gate(plan, hocon, quality, target_profile=wrong_target)
    assert result.passed is False
    assert GateIssueCode.ERR_TARGET_PROFILE_MISMATCH.value in _error_codes(result)

    unmapped_pk_target = _target_profile().model_copy(update={"primary_keys": ["etl_loaded_at"]})
    result = _run_gate(plan, hocon, quality, target_profile=unmapped_pk_target)
    assert GateIssueCode.ERR_TARGET_PRIMARY_KEY_NOT_MAPPED.value in _error_codes(result)

    missing_source_result = DeterministicStaticGate.validate(
        plan,
        hocon,
        [],
        _target_profile(),
        quality,
    )
    assert GateIssueCode.ERR_SOURCE_PROFILE_MISSING.value in _error_codes(missing_source_result)
    missing_target_result = DeterministicStaticGate.validate(
        plan,
        hocon,
        _source_profiles(),
        None,
        quality,
    )
    assert GateIssueCode.ERR_TARGET_PROFILE_MISSING.value in _error_codes(missing_target_result)

    # VARCHAR -> DECIMAL 未显式 CAST：阻断但可自动修复
    empty_quality = QualityContract()
    plan_without_cast = _single_table_plan()
    result = _run_single_table_gate(plan_without_cast, empty_quality)
    assert result.passed is False
    assert GateIssueCode.ERR_TYPE_MISMATCH.value in _error_codes(result)
    assert result.can_auto_repair is True
    assert GateIssueCode.ERR_TYPE_MISMATCH in {issue.code for issue in result.errors}

    plan_with_cast = _single_table_plan(cast_to="DECIMAL(18,2)")
    result = _run_single_table_gate(plan_with_cast, empty_quality)
    assert result.passed is True
    assert result.errors == []

    plan_with_bad_cast = _single_table_plan(cast_to="VARCHAR(32)")
    result = _run_single_table_gate(plan_with_bad_cast, empty_quality)
    assert result.passed is False
    assert GateIssueCode.ERR_CAST_TYPE_INCOMPATIBLE.value in _error_codes(result)


# ===========================================================================
# T3.2 主键去重完整性
# ===========================================================================
def test_deterministic_static_gate_primary_key_dedup() -> None:
    plan, quality, hocon = _gate_inputs()

    no_dedup_plan = _make_plan(dedup_strategy=None)
    no_dedup_hocon = _compile_for(no_dedup_plan, quality)
    result = _run_gate(no_dedup_plan, no_dedup_hocon, quality)
    assert result.passed is False
    assert GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP.value in _error_codes(result)
    assert result.can_auto_repair is True

    partial_plan = _make_plan(
        dedup_strategy=DedupStrategy(
            partition_keys=["user_id"],
            order_by_column="updated_at",
        )
    )
    partial_hocon = _compile_for(partial_plan, quality)
    result = _run_gate(partial_plan, partial_hocon, quality)
    assert result.passed is False
    assert GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP.value in _error_codes(result)

    tampered_partition = hocon.replace(
        "PARTITION BY src_0.order_id",
        "PARTITION BY src_0.user_id",
    )
    result = _run_gate(plan, tampered_partition, quality)
    assert result.passed is False
    assert GateIssueCode.ERR_DEDUP_SQL_MISMATCH.value in _error_codes(result)

    unfiltered = re.sub(
        r"WHERE __etl_dedup_row_number = 1\s*\n\s*AND",
        "WHERE",
        hocon,
        count=1,
    )
    result = _run_gate(plan, unfiltered, quality)
    assert result.passed is False
    assert GateIssueCode.ERR_DEDUP_FILTER_MISSING.value in _error_codes(result)

    # 单表且目标主键已知：无需 ROW_NUMBER 去重
    single_quality = QualityContract()
    single_plan = _single_table_plan(cast_to="DECIMAL(18,2)")
    result = _run_single_table_gate(single_plan, single_quality)
    assert result.passed is True

    # 计划未声明去重，但 HOCON 中残留 ROW_NUMBER 窗口：视为制品篡改
    result = _run_gate(no_dedup_plan, hocon, quality)
    assert GateIssueCode.ERR_UNEXPECTED_DEDUP_SQL.value in _error_codes(result)

    # 目标端主键未知：只给安全警示，不阻断门禁
    no_keys_plan = _make_plan(primary_keys=[], dedup_strategy=None)
    no_keys_target = _target_profile().model_copy(update={"primary_keys": []})
    no_keys_hocon = _compile_for(no_keys_plan, quality)
    result = _run_gate(
        no_keys_plan,
        no_keys_hocon,
        quality,
        target_profile=no_keys_target,
    )
    assert result.passed is True
    assert GateIssueCode.WARN_TARGET_PRIMARY_KEY_UNKNOWN.value in _warning_codes(result)


# ===========================================================================
# T3.2 PII 脱敏 / 安全豁免
# ===========================================================================
def test_deduplicate_intent_paraphrases_are_detected_and_enforced() -> None:
    """T3.2/T3.3 补强：去重语义的改写必须被识别，且单表也必须有门禁兜底。"""
    # 1) 常见中文/英文改写
    assert detect_dedup_intent("把重复的 log_id 只保留最后一条")
    assert detect_dedup_intent("同一个订单只保留最后修改的那条")
    assert detect_dedup_intent("keep the latest record per order_id")
    assert detect_dedup_intent("按 order_id 去重")
    # 2) 过滤语义绝不能误判为去重
    assert not detect_dedup_intent("只保留 response_latency_ms 合法的记录")
    assert not detect_dedup_intent("清洗 raw_access_logs 写入 clean_access_logs")
    assert not detect_dedup_intent("")

    # 3) 单表 + 目标主键 + 需求明确要求去重：缺 dedup_strategy 必须被拦截
    quality = QualityContract()
    plan = _single_table_plan(cast_to="DECIMAL(18,2)")
    assert _run_single_table_gate(plan, quality).passed is True
    blocked = _run_single_table_gate(
        plan,
        quality,
        intent_text="把重复的 order_id 只保留最后一条",
    )
    assert blocked.passed is False
    assert GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP.value in _error_codes(blocked)

    # 4) 单表 + 已声明去重但分区键未覆盖主键：同样拦截
    partial = _single_table_plan(cast_to="DECIMAL(18,2)").model_copy(
        update={
            "dedup_strategy": DedupStrategy(
                partition_keys=["order_amount"],
                order_by_column="order_amount",
            )
        }
    )
    partial_result = _run_single_table_gate(
        partial,
        quality,
        intent_text="重复的 order_id 只保留最后一条",
    )
    assert partial_result.passed is False
    assert GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP.value in _error_codes(partial_result)


def test_quality_rules_derived_from_explicit_natural_language() -> None:
    """B 修复：需求里点名的过滤/非负/非空谓词必须确定性落成 QualityRule。"""
    target = ProfileTable(
        table_name="clean_access_logs",
        columns=(
            ProfileColumn(
                name="log_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
            ),
            ProfileColumn(name="response_latency_ms", data_type="VARCHAR", nullable=True),
            ProfileColumn(name="http_status", data_type="INTEGER", nullable=True),
        ),
        primary_keys=("log_id",),
        pii_columns={},
    )
    mappings = [
        {
            "source_table": "raw_access_logs",
            "source_column": "log_id",
            "target_column": "log_id",
        },
        {
            "source_table": "raw_access_logs",
            "source_column": "response_latency_ms",
            "target_column": "response_latency_ms",
        },
        {
            "source_table": "raw_access_logs",
            "source_column": "http_status",
            "target_column": "http_status",
        },
    ]

    forbidden = derive_quality_rules_from_request(
        "把 raw_access_logs 清洗后写入 clean_access_logs，"
        "过滤 response_latency_ms 为 'TIMEOUT_CORRUPTED' 的记录",
        mappings,
        target,
    )
    assert [(rule["column"], rule["sql_predicate"]) for rule in forbidden] == [
        ("response_latency_ms", "response_latency_ms <> 'TIMEOUT_CORRUPTED'")
    ]
    assert forbidden[0]["error_code"].startswith("ERR_RESPONSE_LATENCY_MS_")

    required = derive_quality_rules_from_request(
        "只保留 http_status 为 200 的记录", mappings, target
    )
    assert required[0]["sql_predicate"] == "http_status = 200"

    negative = derive_quality_rules_from_request("http_status 不能为负", mappings, target)
    assert negative[0]["sql_predicate"] == "http_status >= 0"

    not_null = derive_quality_rules_from_request("log_id 不能为空", mappings, target)
    assert not_null[0]["sql_predicate"] == "log_id IS NOT NULL"

    # 语义模糊不清：绝不猜测具体谓词
    assert derive_quality_rules_from_request(
        "只保留 response_latency_ms 合法的记录", mappings, target
    ) == []
    # 未映射的列：绝不凭空生成规则
    assert derive_quality_rules_from_request(
        "过滤 nonexistent_col 为 'X' 的记录", mappings, target
    ) == []
    # 同一份需求重复出现同一谓词：去重后只保留一条
    duplicated = derive_quality_rules_from_request(
        "过滤 http_status 为 500 的记录；再次过滤 http_status 为 500 的记录",
        mappings,
        target,
    )
    assert len(duplicated) == 1


def test_synthesizer_merges_derived_quality_rules_into_contract() -> None:
    """合成的 QualityContract 必须优先包含 NL 推导规则，并保留 Schema 兜底规则。"""
    source = ProfileTable(
        table_name="clean_access_logs",
        columns=(
            ProfileColumn(
                name="log_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
            ),
            ProfileColumn(name="response_latency_ms", data_type="VARCHAR", nullable=True),
        ),
        primary_keys=("log_id",),
        pii_columns={},
    )
    target = ProfileTable(
        table_name="clean_access_logs",
        columns=(
            ProfileColumn(
                name="log_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
            ),
            ProfileColumn(name="response_latency_ms", data_type="VARCHAR", nullable=True),
        ),
        primary_keys=("log_id",),
        pii_columns={},
    )
    synthesizer = DeterministicSynthesizer()
    result = synthesizer.synthesize(
        SynthesisRequest(
            user_request=(
                "把 raw_access_logs 清洗后写入 clean_access_logs，"
                "过滤 response_latency_ms 为 TIMEOUT_CORRUPTED 的记录"
            ),
            slots={
                "source_tables": ["clean_access_logs"],
                "write_mode": "SHADOW_ATOMIC_SWAP",
            },
            source_profiles=(source,),
            target_profile=target,
        )
    )
    predicates = [rule["sql_predicate"] for rule in result.quality_contract["rules"]]
    assert "response_latency_ms <> 'TIMEOUT_CORRUPTED'" in predicates


def test_hocon_jdbc_host_override_for_containerized_data_plane() -> None:
    """控制面宿主机地址与 Zeta 容器网络地址不同时，extra_params 可显式覆盖 JDBC 地址。"""
    source = _datasource(
        DataSourceTypeEnum.MYSQL,
        database_name="shop_oltp",
        port=3306,
        username="etl_reader",
        host="127.0.0.1",
        extra_params={"jdbc_host": "source-mysql", "jdbc_port": 3306},
    )
    target = _datasource(
        DataSourceTypeEnum.POSTGRESQL,
        database_name="dw_olap",
        port=5433,
        username="dw_user",
        host="127.0.0.1",
        extra_params={"jdbc_host": "target-dw-pg", "jdbc_port": 5432},
    )
    plan = _make_plan()
    quality = _make_quality()
    hocon = compile_etl_plan_to_seatunnel_hocon(plan, quality, source, target)
    assert "jdbc:mysql://source-mysql:3306/shop_oltp" in hocon
    assert "jdbc:postgresql://target-dw-pg:5432/dw_olap" in hocon


def test_deterministic_static_gate_pii_masking_and_waiver() -> None:
    plan, quality, _ = _gate_inputs()

    mappings = [
        mapping.model_copy(update={"pii_transform": "NONE"})
        if mapping.target_column == "phone"
        else mapping
        for mapping in plan.field_mappings
    ]
    unmasked_plan = _make_plan(field_mappings=mappings)
    unmasked_hocon = _compile_for(unmasked_plan, quality)
    result = _run_gate(unmasked_plan, unmasked_hocon, quality)
    assert result.passed is True
    assert result.can_auto_repair is False
    assert GateIssueCode.WARN_PII_COLUMN_NOT_MASKED.value in _warning_codes(result)
    warning = next(
        issue for issue in result.warnings if issue.code is GateIssueCode.WARN_PII_COLUMN_NOT_MASKED
    )
    assert warning.severity is GateSeverity.WARNING
    assert "phone" in warning.message
    assert warning.location == "field_mappings.phone"

    waived_plan = _make_plan(
        field_mappings=mappings,
        pii_waivers=[
            *plan.pii_waivers,
            PiiWaiver(
                source_table="shop.users",
                column="phone",
                justification="手机号将在下游统一加密存储，允许原样落地。",
                declared_by_role="SECURITY_APPROVER",
            ),
        ],
    )
    waived_hocon = _compile_for(waived_plan, quality)
    result = _run_gate(waived_plan, waived_hocon, quality)
    assert result.passed is True
    assert _warning_codes(result) == set()


# ===========================================================================
# T3.2 参数与结果对象契约
# ===========================================================================
def test_deterministic_static_gate_rejects_invalid_arguments() -> None:
    plan, quality, hocon = _gate_inputs()

    with pytest.raises(TypeError):
        DeterministicStaticGate.validate(  # type: ignore[arg-type]
            {"source_tables": ["shop.orders"]},
            hocon,
            _source_profiles(),
            _target_profile(),
            quality,
        )
    with pytest.raises(TypeError):
        DeterministicStaticGate.validate(  # type: ignore[arg-type]
            plan,
            None,
            _source_profiles(),
            _target_profile(),
            quality,
        )
    with pytest.raises(TypeError):
        DeterministicStaticGate.validate(  # type: ignore[arg-type]
            plan,
            hocon,
            _source_profiles(),
            _target_profile(),
            {"rules": []},
        )
    with pytest.raises(TypeError):
        DeterministicStaticGate.validate(
            plan,
            hocon,
            "not-a-profile-sequence",  # type: ignore[arg-type]
            _target_profile(),
            quality,
        )


# ===========================================================================
# T3.3 LangGraph 编排夹具
# ===========================================================================
LANDING_REQUEST = "把 shop.orders 和 shop.users 同步到订单宽表，按 order_id 去重"
COMPLETE_REQUEST = (
    "把 shop.orders 和 shop.users 同步到订单宽表，按 order_id 去重，按 updated_at 取最新"
)


def _landing_orders_profile() -> MetadataProfilePayload:
    """落地层订单金额为字符串：必须由门禁识别并触发 CAST 自动修复。"""
    base = _orders_profile()
    columns = [
        ColumnMeta(
            name=column.name,
            data_type="VARCHAR(32)" if column.name == "order_amount" else column.data_type,
            nullable=column.nullable,
            is_primary_key=column.is_primary_key,
            ordinal_position=column.ordinal_position,
        )
        for column in base.columns
    ]
    return base.model_copy(update={"columns": columns})


def _landing_source_profiles() -> list[MetadataProfilePayload]:
    return [_landing_orders_profile(), _users_profile()]


def _profile_snapshots(profiles: list[MetadataProfilePayload]) -> list[dict[str, Any]]:
    return [profile.model_dump(mode="json") for profile in profiles]


def _make_graph_state(
    profiles: list[MetadataProfilePayload],
    *,
    request: str = LANDING_REQUEST,
    thread_id: str | None = None,
) -> tuple[EtlGraphState, DataSource, DataSource]:
    source_datasource = _source_datasource()
    target_datasource = _target_datasource()
    state = build_initial_state(
        thread_id=thread_id or str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request=request,
        source_datasource_id=str(source_datasource.id),
        target_datasource_id=str(target_datasource.id),
        source_profile_snapshot=_profile_snapshots(profiles),
        target_profile_snapshot=_target_profile().model_dump(mode="json"),
        source_tables=["shop.orders", "shop.users"],
    )
    return state, source_datasource, target_datasource


def _make_runtime(
    source_datasource: DataSource,
    target_datasource: DataSource,
    *,
    llm_client: Any = None,
    max_repair_iterations: int = MAX_REPAIR_ITERATIONS,
) -> GraphRuntime:
    datasources = {
        str(source_datasource.id): source_datasource,
        str(target_datasource.id): target_datasource,
    }
    return GraphRuntime(
        datasource_resolver=lambda datasource_id: datasources.get(datasource_id),
        llm_client=llm_client,
        max_repair_iterations=max_repair_iterations,
    )


def _graph_config(state: EtlGraphState) -> dict[str, Any]:
    return {"configurable": {"thread_id": state["thread_id"]}}


def _interrupt_payloads(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    for item in result.get("__interrupt__") or []:
        value = getattr(item, "value", item)
        payloads.append(value if isinstance(value, dict) else {"value": value})
    return payloads


# ===========================================================================
# T3.3 主验收：缺参中断 -> 恢复 -> 自动修复 -> 门禁通过
# ===========================================================================
async def test_langgraph_interrupt_resume_and_repair() -> None:
    state, source_datasource, target_datasource = _make_graph_state(_landing_source_profiles())
    graph = build_etl_graph(_make_runtime(source_datasource, target_datasource))
    config = _graph_config(state)

    first = await graph.ainvoke(state, config)
    payloads = _interrupt_payloads(first)
    assert payloads, "多表去重缺少排序键时必须 interrupt 澄清"
    clarification = payloads[0]
    assert clarification["reason"] == "MISSING_SLOTS"
    assert clarification["request_id"].startswith("clarify-")
    question = next(
        item for item in clarification["questions"] if item["slot"] == "dedup_order_by_column"
    )
    assert question["kind"] == "SINGLE_SELECT"
    assert "updated_at" in question["options"]
    assert question["required"] is True
    assert first.get("gate_passed") in {None, False}

    resumed = await graph.ainvoke(
        Command(
            resume={
                "dedup_partition_keys": ["order_id"],
                "dedup_order_by_column": "updated_at",
                "dedup_order_direction": "DESC",
            }
        ),
        config,
    )

    assert resumed["gate_passed"] is True
    assert resumed["gate_validation_errors"] == []
    assert resumed["gate_validation_warnings"] == []
    assert resumed["workflow_status"] == ConversationWorkflowStatusEnum.COMPLETED.value
    assert resumed["repair_iteration_count"] == 1
    history = resumed["repair_history"]
    assert len(history) == 1
    assert history[0]["applied"] is True
    assert "ERR_TYPE_MISMATCH" in history[0]["gate_error_codes"]

    plan = resumed["candidate_etl_plan"]
    amount_mapping = next(
        mapping for mapping in plan["field_mappings"] if mapping["target_column"] == "order_amount"
    )
    assert amount_mapping["cast_to"] == "NUMERIC(18,2)"
    hocon = resumed["candidate_hocon"]
    # SeaTunnel CastFunction 只接受 DECIMAL 族名，编译器在 HOCON 中规范化为 DECIMAL。
    assert "CAST(order_amount AS DECIMAL(18,2))" in hocon
    assert SECRET_CANARY not in hocon
    assert set(_PLACEHOLDER_PATTERN.findall(hocon)) == {
        SOURCE_CREDENTIAL_PLACEHOLDER,
        TARGET_CREDENTIAL_PLACEHOLDER,
    }

    snapshot = await graph.aget_state(config)
    assert snapshot.values["gate_passed"] is True
    assert snapshot.next == ()


async def test_langgraph_clean_intent_resume_without_repair() -> None:
    state, source_datasource, target_datasource = _make_graph_state(
        _source_profiles(),
        request=COMPLETE_REQUEST,
    )
    graph = build_etl_graph(_make_runtime(source_datasource, target_datasource))

    result = await graph.ainvoke(state, _graph_config(state))

    assert _interrupt_payloads(result) == []
    assert result["gate_passed"] is True
    assert result["repair_iteration_count"] == 0
    assert result["repair_history"] == []
    plan = result["candidate_etl_plan"]
    assert plan["dedup_strategy"]["partition_keys"] == ["order_id"]
    assert plan["dedup_strategy"]["order_by_column"] == "updated_at"
    assert plan["dedup_strategy"]["order_direction"] == "DESC"
    transforms = {
        mapping["pii_transform"]
        for mapping in plan["field_mappings"]
        if mapping["target_column"] in {"phone", "email", "user_name"}
    }
    assert transforms == {"MASK_PHONE", "MASK_EMAIL", "MASK_NAME"}
    assert result["workflow_status"] == ConversationWorkflowStatusEnum.COMPLETED.value


async def test_langgraph_gate_exhausted_human_review_abort() -> None:
    state, source_datasource, target_datasource = _make_graph_state(_landing_source_profiles())
    graph = build_etl_graph(
        _make_runtime(
            source_datasource,
            target_datasource,
            max_repair_iterations=0,
        )
    )
    config = _graph_config(state)

    first = await graph.ainvoke(state, config)
    assert _interrupt_payloads(first)

    second = await graph.ainvoke(
        Command(
            resume={
                "dedup_partition_keys": ["order_id"],
                "dedup_order_by_column": "updated_at",
            }
        ),
        config,
    )
    payloads = _interrupt_payloads(second)
    assert payloads
    review = payloads[0]
    assert review["reason"] == "GATE_REPAIR_EXHAUSTED"
    assert review["questions"][0]["options"] == ["RETRY_PLAN_GENERATION", "ABORT"]
    assert review["gate_errors"], "人工确认必须附带可解释的门禁错误"

    final = await graph.ainvoke(Command(resume={"action": "ABORT"}), config)
    assert final["workflow_status"] == ConversationWorkflowStatusEnum.GATE_FAILED.value
    assert final["gate_passed"] is False
    assert final["last_error"] == "GATE_REPAIR_EXHAUSTED"


async def test_langgraph_plan_generator_llm_fallback() -> None:
    class _FailingLlmClient:
        async def complete_json(self, **kwargs: Any) -> dict[str, Any]:
            raise LlmProviderError(
                "LLM_HTTP_ERROR",
                "provider returned HTTP 503",
                status_code=503,
            )

        async def aclose(self) -> None:
            return None

    state, source_datasource, target_datasource = _make_graph_state(
        _source_profiles(),
        request=COMPLETE_REQUEST,
    )
    graph = build_etl_graph(
        _make_runtime(
            source_datasource,
            target_datasource,
            llm_client=_FailingLlmClient(),
        )
    )

    result = await graph.ainvoke(state, _graph_config(state))

    assert result["gate_passed"] is True
    assert result["generation_provider"] == "DETERMINISTIC"
    fallback_note = result["generation_fallback_note"]
    assert isinstance(fallback_note, str) and "回退确定性合成" in fallback_note
    contents = " ".join(str(message.get("content")) for message in result["messages"])
    assert "回退确定性合成" in contents
    assert "LLM_HTTP_ERROR" not in contents


async def test_langgraph_plan_generator_uses_injected_llm_client() -> None:
    """注入真实客户端后，候选制品必须来自模型路径，并由门禁照常校验。"""

    class _CapturingLlmClient:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload
            self.prompts: list[tuple[str, str]] = []

        async def complete_json(
            self,
            *,
            system_prompt: str,
            user_prompt: str,
            schema: Mapping[str, Any],
        ) -> dict[str, Any]:
            self.prompts.append((system_prompt, user_prompt))
            return json.loads(json.dumps(self._payload))

        async def aclose(self) -> None:
            return None

    # 先用确定性引擎生成一份合法载荷，作为假模型的返回内容。
    baseline_state, baseline_source, baseline_target = _make_graph_state(
        _source_profiles(),
        request=COMPLETE_REQUEST,
    )
    baseline = await build_etl_graph(
        _make_runtime(baseline_source, baseline_target)
    ).ainvoke(baseline_state, _graph_config(baseline_state))
    assert baseline["gate_passed"] is True
    payload = {
        "etl_plan": baseline["candidate_etl_plan"],
        "quality_contract": baseline["candidate_quality_contract"],
        "runtime_supervision_contract": baseline["candidate_supervision_contract"],
    }

    state, source_datasource, target_datasource = _make_graph_state(
        _source_profiles(),
        request=COMPLETE_REQUEST,
    )
    fake_client = _CapturingLlmClient(payload)
    graph = build_etl_graph(
        _make_runtime(
            source_datasource,
            target_datasource,
            llm_client=fake_client,
        )
    )
    result = await graph.ainvoke(state, _graph_config(state))

    assert result["gate_passed"] is True
    assert result["generation_provider"] == "_CapturingLlmClient"
    assert result["generation_fallback_note"] is None
    assert result["candidate_etl_plan"] == payload["etl_plan"]

    # Prompt 必须只含 Schema/槽位：不得携带样本、凭据或 secret_uri。
    assert fake_client.prompts
    _, user_prompt = fake_client.prompts[0]
    assert "masked_samples" not in user_prompt
    assert "secret_uri" not in user_prompt
    assert "password" not in user_prompt.lower()


def test_langgraph_route_after_gate_rules() -> None:
    assert route_after_gate({"gate_passed": True}) == END
    repairable: EtlGraphState = {
        "gate_validation_errors": [{"severity": "ERROR", "repairable": True}],
        "repair_iteration_count": 0,
    }
    assert route_after_gate(repairable) == GraphNodeName.AUTO_REPAIR.value
    assert (
        route_after_gate({**repairable, "repair_iteration_count": MAX_REPAIR_ITERATIONS})
        == HUMAN_REVIEW_NODE
    )
    assert (
        route_after_gate(
            {
                **repairable,
                "gate_validation_errors": [
                    {"severity": GateSeverity.P0_BLOCKED.value, "repairable": False}
                ],
            }
        )
        == HUMAN_REVIEW_NODE
    )
    assert (
        route_after_gate({"gate_validation_errors": [], "gate_passed": False}) == HUMAN_REVIEW_NODE
    )
    assert (
        route_after_gate(
            {
                **repairable,
                "last_error": "AUTO_REPAIR_NO_PROGRESS",
            }
        )
        == HUMAN_REVIEW_NODE
    )


async def test_langgraph_configuration_guards() -> None:
    with pytest.raises(GraphConfigurationError):
        GraphRuntime(datasource_resolver=None)  # type: ignore[arg-type]
    with pytest.raises(GraphConfigurationError):
        GraphRuntime(datasource_resolver=lambda _: None, max_repair_iterations=-1)
    with pytest.raises(TypeError):
        build_etl_graph({"datasource_resolver": lambda _: None})  # type: ignore[arg-type]
    with pytest.raises(GraphConfigurationError):
        async with postgres_checkpointer(""):
            pass


# ===========================================================================
# T3.3 LLM Provider 与确定性合成引擎
# ===========================================================================
def _openai_transport(captured: dict[str, Any]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        captured["request"] = request
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '```json\n{"ok": true}\n```'}},
                ]
            },
        )

    return httpx.MockTransport(handler)


async def test_llm_provider_config_and_openai_contract() -> None:
    config = LlmProviderConfig()
    assert config.provider == "DETERMINISTIC"
    assert create_structured_llm_client(config) is None

    with pytest.raises(LlmConfigurationError) as missing_key:
        LlmProviderConfig(
            provider="OPENAI",
            api_key="",
            base_url="https://api.openai.com/v1",
            model="gpt",
        )
    assert missing_key.value.code == "LLM_API_KEY_MISSING"

    secret = "sk-test-should-never-leak"
    captured: dict[str, Any] = {}
    async with httpx.AsyncClient(transport=_openai_transport(captured)) as http_client:
        client = OpenAICompatibleClient(
            api_key=secret,
            base_url="https://llm.example.test/v1",
            model="test-model",
            client=http_client,
        )
        result = await client.complete_json(
            system_prompt="system",
            user_prompt="user",
            schema={"type": "object"},
        )

    assert result == {"ok": True}
    request = captured["request"]
    assert str(request.url) == "https://llm.example.test/v1/chat/completions"
    assert request.headers["Authorization"] == f"Bearer {secret}"
    body = captured["body"]
    assert body["model"] == "test-model"
    assert body["response_format"] == {"type": "json_object"}
    assert secret not in json.dumps(body)
    assert secret not in repr(client)

    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "unavailable"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as http_client:
        client = OpenAICompatibleClient(
            api_key=secret,
            base_url="https://llm.example.test/v1",
            model="test-model",
            client=http_client,
        )
        with pytest.raises(LlmProviderError) as http_error:
            await client.complete_json(
                system_prompt="system",
                user_prompt="user",
                schema={"type": "object"},
            )
    assert http_error.value.status_code == 503
    assert secret not in str(http_error.value)


async def test_llm_provider_anthropic_contract() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["request"] = request
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": '{"ok": true}'}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = AnthropicClient(
            api_key="anthropic-test-key",
            base_url="https://api.anthropic.com",
            model="claude-test",
            client=http_client,
        )
        result = await client.complete_json(
            system_prompt="system",
            user_prompt="user",
            schema={"type": "object"},
        )

    assert result == {"ok": True}
    request = captured["request"]
    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    assert request.headers["x-api-key"] == "anthropic-test-key"
    assert request.headers["anthropic-version"] == "2023-06-01"
    assert captured["body"]["model"] == "claude-test"
    assert "anthropic-test-key" not in json.dumps(captured["body"])


def test_llm_deterministic_synthesizer_and_join_inference() -> None:
    source_profiles = build_profile_tables(_profile_snapshots(_source_profiles()))
    target_profile = build_profile_tables([_target_profile().model_dump(mode="json")])[0]

    joins = infer_join_clauses(source_profiles)
    assert joins == [
        {
            "left_table": "shop.orders",
            "left_column": "user_id",
            "right_table": "shop.users",
            "right_column": "id",
            "join_type": "INNER",
            "extra_predicates": [],
        }
    ]

    request = SynthesisRequest(
        user_request=COMPLETE_REQUEST,
        slots={
            "source_tables": ["shop.orders", "shop.users"],
            "dedup_required": True,
            "dedup_partition_keys": ["order_id"],
            "dedup_order_by_column": "updated_at",
            "dedup_order_direction": "DESC",
            "write_mode": "SHADOW_ATOMIC_SWAP",
        },
        source_profiles=source_profiles,
        target_profile=target_profile,
    )
    synthesized = DeterministicSynthesizer().synthesize(request)
    assert synthesized == DeterministicSynthesizer().synthesize(request)

    plan = EtlPlan.model_validate(synthesized.plan)
    quality = QualityContract.model_validate(synthesized.quality_contract)
    supervision = RuntimeSupervisionContract.model_validate(synthesized.supervision_contract)

    assert plan.target_table == "dw.user_orders_wide"
    assert plan.source_tables == ["shop.orders", "shop.users"]
    assert plan.dedup_strategy is not None
    assert plan.dedup_strategy.partition_keys == ["order_id"]
    assert plan.dedup_strategy.order_by_column == "updated_at"
    assert plan.write_mode == "SHADOW_ATOMIC_SWAP"
    assert {
        mapping.pii_transform
        for mapping in plan.field_mappings
        if mapping.target_column in {"phone", "email", "user_name"}
    } == {"MASK_PHONE", "MASK_EMAIL", "MASK_NAME"}
    assert any(rule.sql_predicate == "order_amount >= 0" for rule in quality.rules)
    assert supervision.max_execution_seconds == 600
    assert supervision.max_amplification_ratio == 1.2
    assert PII_TRANSFORM_BY_TYPE["PHONE"] == "MASK_PHONE"


# ===========================================================================
# T3.4 Pipeline Studio：内存仓储 + 内存 Checkpointer 运行器
# ===========================================================================
@dataclass
class _PipelineRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    description: str | None
    source_ds_id: uuid.UUID
    target_ds_id: uuid.UUID
    current_version_id: uuid.UUID | None
    created_by: uuid.UUID
    status: PipelineStatusEnum
    created_at: datetime
    updated_at: datetime


@dataclass
class _SessionRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    pipeline_id: uuid.UUID
    langgraph_thread_id: str
    maker_id: uuid.UUID
    workflow_status: str
    pending_clarification: dict[str, Any] | None
    created_at: datetime
    updated_at: datetime


@dataclass
class _VersionRecord:
    id: uuid.UUID
    pipeline_id: uuid.UUID
    version_no: int
    version_sha256: str
    etl_plan_json: dict[str, Any]
    hocon_content: str
    quality_contract_json: dict[str, Any]
    supervision_contract_json: dict[str, Any]
    schema_mapping_json: dict[str, Any]
    gate_status: Any
    gate_report_json: dict[str, Any]
    created_by: uuid.UUID
    created_at: datetime


@dataclass
class _LedgerRecord:
    tenant_id: uuid.UUID
    seq_no: int
    prev_hash: str
    current_hash: str
    timestamp_iso: datetime
    actor_id: uuid.UUID
    event_type: str
    artifact_hash: str
    payload_canonical_json: str
    ed25519_signature: str


class _InMemoryStudioStore:
    """仅替代数据库 I/O；冻结哈希、链式账本、门禁复核全部走生产实现。"""

    def __init__(
        self,
        *,
        source_datasource: DataSource,
        target_datasource: DataSource,
        source_profiles: list[dict[str, Any]],
        target_profiles: list[dict[str, Any]],
    ) -> None:
        self.pipelines: dict[uuid.UUID, _PipelineRecord] = {}
        self.sessions: dict[uuid.UUID, _SessionRecord] = {}
        self.versions: dict[uuid.UUID, _VersionRecord] = {}
        self.ledger: list[_LedgerRecord] = []
        self.messages: list[dict[str, Any]] = []
        self.datasources = {
            source_datasource.id: source_datasource,
            target_datasource.id: target_datasource,
        }
        self.profiles = {
            source_datasource.id: source_profiles,
            target_datasource.id: target_profiles,
        }

    async def create_pipeline(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        description: str | None,
        source_datasource_id: uuid.UUID,
        target_datasource_id: uuid.UUID,
        created_by: uuid.UUID,
        project_id: uuid.UUID | None = None,
    ) -> _PipelineRecord:
        now = datetime.now(UTC)
        record = _PipelineRecord(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            name=name,
            description=description,
            source_ds_id=source_datasource_id,
            target_ds_id=target_datasource_id,
            current_version_id=None,
            created_by=created_by,
            status=PipelineStatusEnum.DRAFT,
            created_at=now,
            updated_at=now,
        )
        self.pipelines[record.id] = record
        return record

    async def get_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any:
        record = self.pipelines.get(pipeline_id)
        return record if record is not None and record.tenant_id == tenant_id else None

    async def lock_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any:
        return await self.get_pipeline(pipeline_id, tenant_id)

    async def create_session(
        self,
        *,
        tenant_id: uuid.UUID,
        pipeline_id: uuid.UUID,
        thread_id: str,
        maker_id: uuid.UUID,
    ) -> _SessionRecord:
        now = datetime.now(UTC)
        record = _SessionRecord(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            pipeline_id=pipeline_id,
            langgraph_thread_id=thread_id,
            maker_id=maker_id,
            workflow_status=ConversationWorkflowStatusEnum.RUNNING.value,
            pending_clarification=None,
            created_at=now,
            updated_at=now,
        )
        self.sessions[record.id] = record
        return record

    async def get_session(self, session_id: uuid.UUID, tenant_id: uuid.UUID) -> Any:
        record = self.sessions.get(session_id)
        return record if record is not None and record.tenant_id == tenant_id else None

    async def get_latest_session(self, pipeline_id: uuid.UUID) -> Any:
        candidates = [
            record for record in self.sessions.values() if record.pipeline_id == pipeline_id
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda record: record.updated_at)

    async def update_session(
        self,
        session_id: uuid.UUID,
        *,
        workflow_status: str,
        pending_clarification: Mapping[str, Any] | None,
    ) -> None:
        record = self.sessions[session_id]
        record.workflow_status = workflow_status
        record.pending_clarification = (
            dict(pending_clarification) if pending_clarification else None
        )
        record.updated_at = datetime.now(UTC)

    async def add_message(
        self,
        session_id: uuid.UUID,
        *,
        role: str,
        content: str,
        structured_payload: Mapping[str, Any] | None,
    ) -> None:
        self.messages.append(
            {
                "session_id": session_id,
                "role": role,
                "content": content,
                "structured_payload": dict(structured_payload or {}),
            }
        )

    async def list_profiles(self, datasource_id: uuid.UUID) -> list[Any]:
        return list(self.profiles.get(datasource_id, []))

    async def get_datasource(
        self,
        datasource_id: uuid.UUID,
        tenant_id: uuid.UUID,
    ) -> Any:
        datasource = self.datasources.get(datasource_id)
        if datasource is None or datasource.tenant_id != tenant_id:
            return None
        return datasource

    async def max_version_no(self, pipeline_id: uuid.UUID) -> int:
        numbers = [
            record.version_no
            for record in self.versions.values()
            if record.pipeline_id == pipeline_id
        ]
        return max(numbers, default=0)

    async def find_version_by_sha256(self, version_sha256: str) -> Any:
        for record in self.versions.values():
            if record.version_sha256 == version_sha256:
                return record
        return None

    async def add_version(self, payload: Mapping[str, Any]) -> _VersionRecord:
        record = _VersionRecord(**dict(payload))
        if any(
            existing.version_sha256 == record.version_sha256 for existing in self.versions.values()
        ):
            raise ValueError("duplicate version_sha256")
        self.versions[record.id] = record
        return record

    async def get_version(self, version_id: uuid.UUID) -> Any:
        return self.versions.get(version_id)

    async def list_versions(self, pipeline_id: uuid.UUID) -> list[Any]:
        return sorted(
            (record for record in self.versions.values() if record.pipeline_id == pipeline_id),
            key=lambda record: record.version_no,
            reverse=True,
        )

    async def update_pipeline(
        self,
        pipeline_id: uuid.UUID,
        *,
        current_version_id: uuid.UUID | None = None,
        status: str | None = None,
    ) -> None:
        record = self.pipelines[pipeline_id]
        if current_version_id is not None:
            record.current_version_id = current_version_id
        if status is not None:
            record.status = PipelineStatusEnum(status)
        record.updated_at = datetime.now(UTC)

    async def latest_ledger_entry(self, tenant_id: uuid.UUID) -> Any:
        candidates = [entry for entry in self.ledger if entry.tenant_id == tenant_id]
        return max(candidates, key=lambda entry: entry.seq_no) if candidates else None

    async def add_ledger_entry(self, payload: Mapping[str, Any]) -> None:
        self.ledger.append(_LedgerRecord(**dict(payload)))

    async def find_ledger_by_artifact(
        self,
        tenant_id: uuid.UUID,
        artifact_hash: str,
        event_type: str,
    ) -> Any:
        matches = [
            entry
            for entry in self.ledger
            if entry.tenant_id == tenant_id
            and entry.artifact_hash == artifact_hash
            and entry.event_type == event_type
        ]
        return max(matches, key=lambda entry: entry.seq_no) if matches else None

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


class _InMemoryStudioRunner:
    """共享同一 ``InMemorySaver`` 的真实 LangGraph 运行器。"""

    def __init__(self) -> None:
        self._saver = InMemorySaver()

    @staticmethod
    def _config(thread_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": thread_id}}

    def _graph(self, datasources: Mapping[str, Any]) -> Any:
        mapping = {str(key): value for key, value in datasources.items()}
        runtime = GraphRuntime(datasource_resolver=lambda datasource_id: mapping.get(datasource_id))
        return build_etl_graph(runtime, checkpointer=self._saver)

    async def start(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        return await self._graph(datasources).ainvoke(state, self._config(thread_id))

    async def resume(
        self,
        *,
        thread_id: str,
        resume_value: Mapping[str, Any],
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        return await self._graph(datasources).ainvoke(
            Command(resume=dict(resume_value)),
            self._config(thread_id),
        )

    async def load_state(self, *, thread_id: str) -> Mapping[str, Any]:
        graph = build_etl_graph(
            GraphRuntime(datasource_resolver=lambda _: None),
            checkpointer=self._saver,
        )
        snapshot = await graph.aget_state(self._config(thread_id))
        values = dict(snapshot.values)
        interrupts = list(getattr(snapshot, "interrupts", ()) or ())
        if interrupts:
            values["__interrupt__"] = interrupts
        return values

    async def astream_events(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ):
        graph = self._graph(datasources)
        async for event in graph.astream_events(
            state,
            self._config(thread_id),
            version="v2",
        ):
            yield event


def _profile_record(profile: MetadataProfilePayload) -> dict[str, Any]:
    return {
        "table_name": profile.table_name,
        "schema_snapshot": {
            "columns": [column.model_dump(mode="json") for column in profile.columns],
            "primary_keys": list(profile.primary_keys),
        },
        "pii_columns": [pii.model_dump(mode="json") for pii in profile.detected_pii_columns],
        "approx_row_count": profile.approx_row_count,
    }


@pytest.fixture()
def studio_environment() -> Any:
    tenant_id = uuid.uuid4()
    maker = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id,
        username="maker_alice",
        roles={RoleEnum.MAKER},
    )
    source_datasource = _source_datasource()
    target_datasource = _target_datasource()
    source_datasource.tenant_id = tenant_id
    target_datasource.tenant_id = tenant_id
    store = _InMemoryStudioStore(
        source_datasource=source_datasource,
        target_datasource=target_datasource,
        source_profiles=[_profile_record(profile) for profile in _landing_source_profiles()],
        target_profiles=[_profile_record(_target_profile())],
    )
    runner = _InMemoryStudioRunner()
    key_manager = Ed25519KeyManager(key_id="studio-test-ledger-key")
    settings = Settings(app_env="test", ed25519_private_key_pem=None)
    application = FastAPI()
    application.include_router(studio_router)
    application.dependency_overrides[get_current_user] = lambda: maker
    application.dependency_overrides[get_settings] = lambda: settings
    application.dependency_overrides[get_studio_store] = lambda: store
    application.dependency_overrides[get_graph_runner] = lambda: runner
    application.dependency_overrides[get_ledger_key_manager] = lambda: key_manager
    environment = SimpleNamespace(
        application=application,
        client=TestClient(application),
        store=store,
        maker=maker,
        runner=runner,
        key_manager=key_manager,
        source_datasource=source_datasource,
        target_datasource=target_datasource,
    )
    try:
        yield environment
    finally:
        environment.client.close()


def _create_studio_pipeline(environment: Any) -> dict[str, Any]:
    response = environment.client.post(
        "/api/v1/studio/pipelines",
        json={
            "name": "用户订单宽表同步",
            "description": "场景 1：MySQL 订单 + 用户 → 数仓宽表",
            "source_datasource_id": str(environment.source_datasource.id),
            "target_datasource_id": str(environment.target_datasource.id),
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


# ===========================================================================
# T3.4 主验收：创建 → 中断 → 恢复 → 冻结 → 账本
# ===========================================================================
def test_studio_pipeline_chat_resume_freeze_and_ledger(
    studio_environment: Any,
) -> None:
    environment = studio_environment
    created = _create_studio_pipeline(environment)
    pipeline_id = created["pipeline"]["id"]
    session_id = created["session"]["id"]
    assert created["pipeline"]["status"] == "DRAFT"
    assert created["session"]["workflow_status"] == "RUNNING"

    chat = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/chat",
        json={"message": LANDING_REQUEST},
    )
    assert chat.status_code == 200, chat.text
    chat_body = chat.json()
    assert chat_body["status"] == "INTERRUPTED_CLARIFICATION"
    assert chat_body["workflow_status"] == "RUNNING"
    clarification = chat_body["clarification_request"]
    assert clarification["reason"] == "MISSING_SLOTS"
    assert any(
        question["slot"] == "dedup_order_by_column" for question in clarification["questions"]
    )
    assert chat_body["candidate_etl_plan"] is None
    assert chat_body["dag"] is None
    assert environment.store.sessions[uuid.UUID(session_id)].pending_clarification is not None

    resumed = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/resume",
        json={
            "answers": {
                "dedup_partition_keys": ["order_id"],
                "dedup_order_by_column": "updated_at",
                "dedup_order_direction": "DESC",
            }
        },
    )
    assert resumed.status_code == 200, resumed.text
    resume_body = resumed.json()
    assert resume_body["status"] == "COMPLETED"
    assert resume_body["workflow_status"] == "COMPLETED"
    assert resume_body["gate_report"]["passed"] is True
    assert resume_body["gate_report"]["errors"] == []
    plan = resume_body["candidate_etl_plan"]
    amount_mapping = next(
        mapping for mapping in plan["field_mappings"] if mapping["target_column"] == "order_amount"
    )
    assert amount_mapping["cast_to"] == "NUMERIC(18,2)"
    assert "CAST(order_amount AS DECIMAL(18,2))" in resume_body["candidate_hocon"]
    assert SECRET_CANARY not in resume_body["candidate_hocon"]
    dag = resume_body["dag"]
    node_ids = {node["id"] for node in dag["nodes"]}
    assert {
        "source:shop.orders",
        "source:shop.users",
        "transform:joined",
        "transform:valid",
        "transform:error",
        "sink:valid",
        "sink:error",
    } <= node_ids
    assert any(edge["source"] == "source:shop.users" for edge in dag["edges"])
    session = environment.store.sessions[uuid.UUID(session_id)]
    assert session.workflow_status == "COMPLETED"
    assert session.pending_clarification is None

    frozen = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
        json={},
    )
    assert frozen.status_code == 201, frozen.text
    freeze_body = frozen.json()
    assert freeze_body["version_no"] == 1
    assert freeze_body["gate_status"] == "PASSED"
    assert re.fullmatch(r"[0-9a-f]{64}", freeze_body["version_sha256"])
    assert freeze_body["ledger_seq_no"] == 1
    assert re.fullmatch(r"[0-9a-f]{64}", freeze_body["ledger_hash"])
    version_id = freeze_body["pipeline_version_id"]

    stored_pipeline = environment.store.pipelines[uuid.UUID(pipeline_id)]
    assert stored_pipeline.status is PipelineStatusEnum.VERSION_FROZEN
    assert str(stored_pipeline.current_version_id) == version_id
    assert len(environment.store.versions) == 1
    assert len(environment.store.ledger) == 1

    # 账本：按 1.3.4 公式重算并验证 Ed25519 签名
    entry = environment.store.ledger[0]
    timestamp_iso = (
        entry.timestamp_iso.astimezone(UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
    preimage = (
        f"{entry.prev_hash}|{entry.seq_no}|{entry.tenant_id}|{timestamp_iso}|"
        f"{entry.actor_id}|{entry.event_type}|{entry.artifact_hash}|"
        f"{entry.payload_canonical_json}"
    ).encode()
    assert hashlib.sha256(preimage).hexdigest() == entry.current_hash
    assert entry.prev_hash == "0" * 64
    assert entry.event_type == ARTIFACT_VERSION_FROZEN
    assert entry.artifact_hash == freeze_body["version_sha256"]
    assert entry.current_hash == freeze_body["ledger_hash"]
    assert environment.key_manager.verify_detached(
        entry.current_hash.encode(),
        entry.ed25519_signature,
    )
    ledger_payload = json.loads(entry.payload_canonical_json)
    assert ledger_payload["pipeline_id"] == pipeline_id
    assert ledger_payload["pipeline_version_id"] == version_id
    assert ledger_payload["version_sha256"] == freeze_body["version_sha256"]

    # 幂等冻结：同一制品重复冻结必须返回同一版本与同一账本区块
    repeated = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
        json={"session_id": session_id},
    )
    assert repeated.status_code == 201, repeated.text
    assert repeated.json() == freeze_body
    assert len(environment.store.versions) == 1
    assert len(environment.store.ledger) == 1

    versions = environment.client.get(f"/api/v1/studio/pipelines/{pipeline_id}/versions")
    assert versions.status_code == 200
    version_list = versions.json()
    assert version_list["total"] == 1
    assert version_list["items"][0]["version_sha256"] == freeze_body["version_sha256"]

    detail = environment.client.get(f"/api/v1/studio/pipelines/{pipeline_id}/versions/{version_id}")
    assert detail.status_code == 200
    detail_body = detail.json()
    assert detail_body["gate_report"]["passed"] is True
    assert detail_body["schema_mapping"]["field_mappings"]
    assert detail_body["hocon_content"] == resume_body["candidate_hocon"]


def test_studio_freeze_requires_passed_gate_and_tenant_isolation(
    studio_environment: Any,
) -> None:
    environment = studio_environment
    created = _create_studio_pipeline(environment)
    pipeline_id = created["pipeline"]["id"]

    # 尚未运行 Chat：无候选制品 -> GATE_NOT_PASSED
    premature = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
        json={},
    )
    assert premature.status_code == 409
    assert premature.json()["detail"] == "GATE_NOT_PASSED"

    # 跨租户访问同一 pipeline：404，避免存在性探测
    other_tenant_user = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        username="other_maker",
        roles={RoleEnum.MAKER},
    )
    environment.application.dependency_overrides[get_current_user] = lambda: other_tenant_user
    try:
        denied = environment.client.post(
            f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
            json={},
        )
        assert denied.status_code == 404
        assert denied.json()["detail"] == "PIPELINE_NOT_FOUND"
        versions = environment.client.get(f"/api/v1/studio/pipelines/{pipeline_id}/versions")
        assert versions.status_code == 404
    finally:
        environment.application.dependency_overrides[get_current_user] = lambda: environment.maker


def test_studio_version_diff_and_pipeline_validation(
    studio_environment: Any,
) -> None:
    environment = studio_environment
    same_datasource = environment.client.post(
        "/api/v1/studio/pipelines",
        json={
            "name": "非法流水线",
            "source_datasource_id": str(environment.source_datasource.id),
            "target_datasource_id": str(environment.source_datasource.id),
        },
    )
    assert same_datasource.status_code == 422

    created = _create_studio_pipeline(environment)
    pipeline_id = created["pipeline"]["id"]
    chat = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/chat",
        json={"message": COMPLETE_REQUEST},
    )
    assert chat.status_code == 200
    assert chat.json()["status"] == "COMPLETED"
    first_freeze = environment.client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
        json={},
    )
    assert first_freeze.status_code == 201
    first_version = environment.store.versions[
        uuid.UUID(first_freeze.json()["pipeline_version_id"])
    ]

    second_id = uuid.uuid4()
    second_quality = dict(first_version.quality_contract_json)
    second_rules = [dict(rule) for rule in second_quality["rules"]]
    negative_rule = next(
        rule for rule in second_rules if rule["rule_id"] == "NEGATIVE_ORDER_AMOUNT"
    )
    negative_rule["sql_predicate"] = "order_amount > 0"
    second_quality["rules"] = second_rules
    second_schema = dict(first_version.schema_mapping_json)
    second_mappings = [dict(mapping) for mapping in second_schema["field_mappings"]]
    phone_mapping = next(
        mapping for mapping in second_mappings if mapping["target_column"] == "phone"
    )
    phone_mapping["pii_transform"] = "NONE"
    second_schema["field_mappings"] = second_mappings
    second_hocon = first_version.hocon_content.replace(
        "(order_amount >= 0)",
        "(order_amount > 0)",
    )
    asyncio.run(
        environment.store.add_version(
            {
                "id": second_id,
                "pipeline_id": uuid.UUID(pipeline_id),
                "version_no": 2,
                "version_sha256": hashlib.sha256(b"studio-v2").hexdigest(),
                "etl_plan_json": first_version.etl_plan_json,
                "hocon_content": second_hocon,
                "quality_contract_json": second_quality,
                "supervision_contract_json": first_version.supervision_contract_json,
                "schema_mapping_json": second_schema,
                "gate_status": GateStatusEnum.PASSED,
                "gate_report_json": first_version.gate_report_json,
                "created_by": environment.maker.user_id,
                "created_at": datetime.now(UTC),
            }
        )
    )

    diff = environment.client.get(
        f"/api/v1/studio/pipelines/{pipeline_id}/versions/diff",
        params={"v1": first_freeze.json()["pipeline_version_id"], "v2": str(second_id)},
    )
    assert diff.status_code == 200, diff.text
    diff_body = diff.json()
    assert diff_body["hocon_identical"] is False
    assert diff_body["hocon_diff"]
    assert diff_body["quality_rules"]["changed"]
    assert diff_body["schema_mapping"]["changed"]
    assert diff_body["v1"]["version_no"] == 1
    assert diff_body["v2"]["version_no"] == 2
