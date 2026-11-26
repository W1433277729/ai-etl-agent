"""LangGraph 6 节点状态机、interrupt() 恢复、静态门禁、HOCON 编译与 Studio SSE 测试。"""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END
from langgraph.types import Command
from pydantic import ValidationError

from app.core.config import Settings
from app.core.security import get_demo_persona
from app.langgraph_agent.graph import GraphRuntime, build_etl_graph, route_after_gate
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateIssueCode,
    GateSeverity,
)
from app.langgraph_agent.state import (
    STATE_REQUIRED_KEYS,
    build_initial_state,
    state_to_checkpoint_payload,
)
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import (
    ConversationWorkflowStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    SensitivityLevelEnum,
)
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    PiiWaiver,
    QualityContract,
    QualityRule,
    compile_etl_plan_to_seatunnel_hocon,
    negate_sql_predicate,
    parse_hocon_template,
)
from app.services.hocon_compiler import (
    SOURCE_CREDENTIAL_PLACEHOLDER,
    TARGET_CREDENTIAL_PLACEHOLDER,
    HoconCompilationError,
)
from app.services.studio_events import (
    InMemoryStudioEventBus,
    format_sse_event,
    sanitize_event_payload,
    service_stage_for_node,
)
from conftest import auth_headers_for


def _make_datasources(tenant_id: uuid.UUID) -> tuple[Any, Any]:
    src = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=3306,
        database_name="shop_oltp",
        username="etl_reader",
        extra_params={"jdbc_host": "source-mysql", "jdbc_port": 3306},
    )
    tgt = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=5433,
        database_name="dw_olap",
        username="dw_user",
        extra_params={"jdbc_host": "target-dw-pg", "jdbc_port": 5432},
    )
    return src, tgt


def _orders_source_profile(*, amount_type: str = "decimal(10,2)") -> dict[str, Any]:
    return {
        "table_name": "orders",
        "columns": [
            {"name": "order_id", "data_type": "bigint", "nullable": False, "is_primary_key": True},
            {"name": "amount", "data_type": amount_type, "nullable": False},
            {"name": "phone", "data_type": "varchar(32)", "nullable": True},
            {"name": "updated_at", "data_type": "timestamp", "nullable": False},
        ],
        "primary_keys": ["order_id"],
        "detected_pii_columns": [{"column_name": "phone", "pii_type": "PHONE"}],
        "approx_row_count": 200,
    }


def _orders_target_profile(*, amount_type: str = "decimal(10,2)") -> dict[str, Any]:
    return {
        "table_name": "dw.orders_clean",
        "columns": [
            {"name": "order_id", "data_type": "bigint", "nullable": False, "is_primary_key": True},
            {"name": "amount", "data_type": amount_type, "nullable": False},
            {"name": "phone", "data_type": "varchar(64)", "nullable": True},
            {"name": "updated_at", "data_type": "timestamp", "nullable": False},
        ],
        "primary_keys": ["order_id"],
        "detected_pii_columns": [],
        "approx_row_count": 100,
    }


# ---------------------------------------------------------------------------
# HOCON 编译器 & 静态门禁
# ---------------------------------------------------------------------------
def test_hocon_compiler_deterministic_and_dual_version_contract() -> None:
    src, tgt = _make_datasources(uuid.uuid4())
    plan = EtlPlan(
        source_tables=["orders"],
        field_mappings=[
            FieldMapping(
                source_table="orders", source_column="order_id",
                target_column="order_id", json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders", source_column="amount",
                target_column="amount", json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders", source_column="phone",
                target_column="phone", pii_transform="MASK_PHONE",
            ),
            FieldMapping(
                source_table="orders", source_column="updated_at",
                target_column="updated_at",
            ),
        ],
        target_table="dw.orders_clean",
        shadow_table="dw.orders_clean__shadow",
        error_table="dw.orders_clean_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )
    quality = QualityContract(
        rules=[
            QualityRule(
                rule_id="NON_NEG_AMOUNT",
                column="amount",
                sql_predicate="amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="金额非负",
            )
        ]
    )
    hocon_a = compile_etl_plan_to_seatunnel_hocon(plan, quality, src, tgt)
    hocon_b = compile_etl_plan_to_seatunnel_hocon(plan, quality, src, tgt)
    assert hocon_a == hocon_b
    assert SOURCE_CREDENTIAL_PLACEHOLDER in hocon_a
    assert TARGET_CREDENTIAL_PLACEHOLDER in hocon_a
    assert "source-mysql:3306" in hocon_a
    assert "target-dw-pg:5432" in hocon_a
    assert "plugin_input" in hocon_a and "source_table_name" in hocon_a
    assert "plugin_output" in hocon_a and "result_table_name" in hocon_a
    assert "joined_records_view" in hocon_a
    assert "valid_records_view" in hocon_a
    assert "error_records_view" in hocon_a
    assert 'table = "dw.orders_clean__shadow"' in hocon_a
    assert 'table = "dw.orders_clean_err"' in hocon_a
    assert parse_hocon_template(hocon_a) is not None
    assert negate_sql_predicate("amount >= 0") == "amount < 0"

    # CSV 数据源不得进入 JDBC 编译器
    csv_src = SimpleNamespace(
        ds_type=DataSourceTypeEnum.CSV, host="h", port=1, database_name="f", username="u"
    )
    with pytest.raises(HoconCompilationError) as err:
        compile_etl_plan_to_seatunnel_hocon(plan, quality, csv_src, tgt)
    assert err.value.code == "UNSUPPORTED_SOURCE_DATASOURCE_TYPE"


def test_deterministic_gate_p0_and_repairable_checks() -> None:
    src, tgt = _make_datasources(uuid.uuid4())
    src_prof = _orders_source_profile(amount_type="varchar(32)")
    tgt_prof = _orders_target_profile(amount_type="decimal(10,2)")
    plan = EtlPlan(
        source_tables=["orders"],
        field_mappings=[
            FieldMapping(source_table="orders", source_column="order_id", target_column="order_id"),
            FieldMapping(source_table="orders", source_column="amount", target_column="amount"),
            FieldMapping(source_table="orders", source_column="phone", target_column="phone"),
            FieldMapping(
                source_table="orders", source_column="updated_at", target_column="updated_at"
            ),
        ],
        target_table="dw.orders_clean",
        shadow_table="dw.orders_clean__shadow",
        error_table="dw.orders_clean_err",
        primary_keys=["order_id"],
    )
    quality = QualityContract(rules=[])
    hocon = compile_etl_plan_to_seatunnel_hocon(plan, quality, src, tgt)

    # 1) 跨类型未显式 CAST -> ERR_TYPE_MISMATCH (可修复) + 未脱敏 PII 警示
    res = DeterministicStaticGate.validate(plan, hocon, [src_prof], tgt_prof, quality)
    assert res.passed is False
    assert res.can_auto_repair is True
    assert any(e.code is GateIssueCode.ERR_TYPE_MISMATCH for e in res.errors)
    assert any(w.code is GateIssueCode.WARN_PII_COLUMN_NOT_MASKED for w in res.warnings)

    # 2) 明文凭据注入 -> P0_BLOCKED (不可自动修复)
    bad_hocon = hocon.replace(SOURCE_CREDENTIAL_PLACEHOLDER, '"PlaintextPwd123"')
    p0_cred = DeterministicStaticGate.validate(plan, bad_hocon, [src_prof], tgt_prof, quality)
    assert p0_cred.p0_blocked is True
    assert p0_cred.can_auto_repair is False

    # 3) 破坏性 SQL -> P0_BLOCKED
    evil_plan = plan.model_copy(
        update={
            "field_mappings": [
                FieldMapping(
                    source_table="orders",
                    source_column="order_id",
                    target_column="order_id",
                    expression="1; DROP TABLE dw.orders_clean",
                ),
                *plan.field_mappings[1:],
            ]
        }
    )
    p0_sql = DeterministicStaticGate.validate(evil_plan, hocon, [src_prof], tgt_prof, quality)
    assert p0_sql.p0_blocked is True
    assert any(e.severity is GateSeverity.P0_BLOCKED for e in p0_sql.errors)


# ---------------------------------------------------------------------------
# LangGraph 6 节点状态机 & msgpack 纯基础类型约束 & interrupt/resume
# ---------------------------------------------------------------------------
def test_state_contract_and_pure_json_checkpoint_constraint() -> None:
    state = build_initial_state(
        thread_id="t-1",
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="同步 orders 到 dw.orders_clean",
        source_datasource_id=str(uuid.uuid4()),
        target_datasource_id=str(uuid.uuid4()),
        source_profile_snapshot=[_orders_source_profile()],
        target_profile_snapshot=_orders_target_profile(),
        source_tables=["orders"],
    )
    for key in STATE_REQUIRED_KEYS:
        assert key in state
    payload = state_to_checkpoint_payload(state)
    assert payload["workflow_status"] == ConversationWorkflowStatusEnum.RUNNING.value

    bad = dict(state)
    bad["pipeline_id"] = uuid.uuid4()  # type: ignore[typeddict-item]
    with pytest.raises(TypeError):
        state_to_checkpoint_payload(bad)  # type: ignore[arg-type]


async def test_langgraph_interrupt_resume_and_auto_repair_flow() -> None:
    src, tgt = _make_datasources(uuid.uuid4())
    # 源表 amount 为 varchar(32)、目标表为 decimal(10,2)，触发 auto_repair 补齐 CAST 后通过门禁
    src_prof = _orders_source_profile(amount_type="varchar(32)")
    tgt_prof = _orders_target_profile(amount_type="decimal(10,2)")

    runtime = GraphRuntime(
        datasource_resolver=lambda ds_id: {str(src.id): src, str(tgt.id): tgt}.get(ds_id)
    )
    graph = build_etl_graph(runtime, checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": f"thread-{uuid.uuid4().hex}"}}

    initial = build_initial_state(
        thread_id=config["configurable"]["thread_id"],
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(src.tenant_id),
        maker_id=str(uuid.uuid4()),
        # 请求去重但未指定排序键 -> 触发 intent_parser interrupt()
        user_request="将 orders 按 order_id 去重后同步到 dw.orders_clean，金额不能为负",
        source_datasource_id=str(src.id),
        target_datasource_id=str(tgt.id),
        source_profile_snapshot=[src_prof],
        target_profile_snapshot=tgt_prof,
        source_tables=["orders"],
    )
    interrupted = await graph.ainvoke(initial, config)
    assert "__interrupt__" in interrupted
    questions = interrupted["__interrupt__"][0].value["questions"]
    assert any(q["slot"] == "dedup_order_by_column" for q in questions)

    # 通过 Command(resume=...) 补充排序键 -> plan_generator -> gate -> auto_repair -> gate -> END
    resumed = await graph.ainvoke(
        Command(resume={"answers": {"dedup_order_by_column": "updated_at"}}),
        config,
    )
    assert resumed["gate_passed"] is True
    assert resumed["workflow_status"] == ConversationWorkflowStatusEnum.COMPLETED.value
    assert resumed["repair_iteration_count"] >= 1
    assert any(
        m["target_column"] == "amount" and m.get("cast_to") == "decimal(10,2)"
        for m in resumed["candidate_etl_plan"]["field_mappings"]
    )
    assert route_after_gate({"gate_passed": True}) == END


async def test_langgraph_human_review_abort_when_repair_exhausted() -> None:
    src, tgt = _make_datasources(uuid.uuid4())
    # 存在跨族类型不匹配且 max_repair_iterations=0 -> 直接转入 human_review
    src_prof = _orders_source_profile(amount_type="varchar(32)")
    tgt_prof = _orders_target_profile(amount_type="decimal(10,2)")
    runtime = GraphRuntime(
        datasource_resolver=lambda ds_id: {str(src.id): src, str(tgt.id): tgt}.get(ds_id),
        max_repair_iterations=0,
    )
    graph = build_etl_graph(runtime, checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": f"thread-hr-{uuid.uuid4().hex}"}}
    initial = build_initial_state(
        thread_id=config["configurable"]["thread_id"],
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(src.tenant_id),
        maker_id=str(uuid.uuid4()),
        user_request="将 orders 同步到 dw.orders_clean",
        source_datasource_id=str(src.id),
        target_datasource_id=str(tgt.id),
        source_profile_snapshot=[src_prof],
        target_profile_snapshot=tgt_prof,
        source_tables=["orders"],
    )
    paused = await graph.ainvoke(initial, config)
    assert "__interrupt__" in paused
    assert paused["__interrupt__"][0].value["reason"] == "GATE_REPAIR_EXHAUSTED"

    aborted = await graph.ainvoke(Command(resume={"action": "ABORT"}), config)
    assert aborted["workflow_status"] == ConversationWorkflowStatusEnum.GATE_FAILED.value
    assert aborted["gate_passed"] is False


# ---------------------------------------------------------------------------
# Studio API (/chat, /chat/stream SSE, /resume, /freeze-version)
# ---------------------------------------------------------------------------
async def test_studio_chat_stream_sse_resume_and_freeze(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    assert dev is not None
    headers = auth_headers_for(dev.user, settings)

    # 准备数据源与元数据快照
    src_ds = DataSource(
        tenant_id=dev.user.tenant_id,
        name="studio-mysql",
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=3306,
        database_name="shop_oltp",
        username="etl_reader",
        secret_ref_id=uuid.uuid4(),
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    tgt_ds = DataSource(
        tenant_id=dev.user.tenant_id,
        name="studio-pg",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=5433,
        database_name="dw_olap",
        username="dw_user",
        secret_ref_id=uuid.uuid4(),
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    from app.core.secret_provider import SqlAlchemySecretReferenceRepository, create_secret_provider

    provider = create_secret_provider(settings, SqlAlchemySecretReferenceRepository(sqlite_db))  # type: ignore[arg-type]
    ref_s = await provider.store_secret(tenant_id=dev.user.tenant_id, raw_secret="src_pwd")
    ref_t = await provider.store_secret(tenant_id=dev.user.tenant_id, raw_secret="tgt_pwd")
    src_ds.secret_ref_id = ref_s.id
    tgt_ds.secret_ref_id = ref_t.id
    sqlite_db.add_all([src_ds, tgt_ds])  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    src_snap = _orders_source_profile()
    tgt_snap = _orders_target_profile()
    sqlite_db.add_all(  # type: ignore[attr-defined]
        [
            MetadataProfile(
                datasource_id=src_ds.id,
                table_name="orders",
                schema_snapshot=src_snap,
                approx_row_count=200,
                masked_samples=[],
                pii_columns=src_snap["detected_pii_columns"],
            ),
            MetadataProfile(
                datasource_id=tgt_ds.id,
                table_name="dw.orders_clean",
                schema_snapshot=tgt_snap,
                approx_row_count=100,
                masked_samples=[],
                pii_columns=[],
            ),
        ]
    )
    await sqlite_db.commit()  # type: ignore[attr-defined]

    created = await async_client.post(
        "/api/v1/studio/pipelines",
        headers=headers,
        json={
            "name": "Orders Studio Pipeline",
            "source_datasource_id": str(src_ds.id),
            "target_datasource_id": str(tgt_ds.id),
        },
    )
    assert created.status_code == 201
    pipeline_id = created.json()["pipeline"]["id"]

    # 1) /chat/stream SSE
    stream_resp = await async_client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/chat/stream",
        headers=headers,
        json={"message": "将 orders 同步到 dw.orders_clean，金额不能为负"},
    )
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]
    event_types = [
        line[len("event: ") :].strip()
        for line in stream_resp.text.splitlines()
        if line.startswith("event: ")
    ]
    assert "node.started" in event_types
    assert "gate.completed" in event_types
    assert "artifact.ready" in event_types
    assert "run.completed" in event_types

    # 2) /freeze-version 冻结不可变版本并生成审计日志
    freeze_resp = await async_client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
        headers=headers,
        json={},
    )
    assert freeze_resp.status_code == 201
    freeze_body = freeze_resp.json()
    assert freeze_body["gate_status"] == "PASSED"
    assert freeze_body["version_no"] == 1

    # 3) /chat 触发澄清中断 -> /resume 恢复
    chat_interrupt = await async_client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/chat",
        headers=headers,
        json={"message": "将 orders 按 order_id 去重同步到 dw.orders_clean"},
    )
    assert chat_interrupt.status_code == 200
    assert chat_interrupt.json()["status"] == "INTERRUPTED_CLARIFICATION"

    resumed = await async_client.post(
        f"/api/v1/studio/pipelines/{pipeline_id}/resume",
        headers=headers,
        json={"answers": {"dedup_order_by_column": "updated_at"}},
    )
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "COMPLETED"


def test_studio_event_sanitization_and_bus_replay() -> None:
    sanitized = sanitize_event_payload(
        {
            "candidate_hocon": 'source { password = "SecretPassword!" }\n'
            'sink { password = "${SECRET_TARGET_PASSWORD}" }',
            "raw_secret": "drop_me",
        }
    )
    assert "raw_secret" not in sanitized
    assert "SecretPassword!" not in json.dumps(sanitized)
    assert "${SECRET_TARGET_PASSWORD}" in sanitized["candidate_hocon"]
    assert service_stage_for_node("deterministic_gate") == "gate"

    frame = format_sse_event({"event_id": "1-1", "type": "node.started", "payload": {"a": 1}})
    assert frame.startswith("id: 1-1\nevent: node.started\n")
    assert InMemoryStudioEventBus() is not None


def test_pii_waiver_accepts_new_roles_and_rejects_legacy_roles() -> None:
    default_waiver = PiiWaiver(
        source_table="orders",
        column="phone",
        justification="已通过隐私合规评审，仅用于脱敏对账",
    )
    assert default_waiver.declared_by_role == "APPROVER"

    for role in ("APPROVER", "ADMIN"):
        waiver = PiiWaiver(
            source_table="orders",
            column="phone",
            justification="已通过隐私合规评审，仅用于脱敏对账",
            declared_by_role=role,
        )
        assert waiver.declared_by_role == role

    for legacy_role in ("DATA_APPROVER", "SECURITY_APPROVER"):
        with pytest.raises(ValidationError):
            PiiWaiver(
                source_table="orders",
                column="phone",
                justification="已通过隐私合规评审，仅用于脱敏对账",
                declared_by_role=legacy_role,  # type: ignore[arg-type]
            )
