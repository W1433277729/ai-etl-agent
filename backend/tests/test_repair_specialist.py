"""Wave 2 验收测试：确定性优先 + 局部 SQL/方言定向修复工作流（SqlRepairSpecialist）。"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import Enum
from typing import Any

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError

from app.langgraph_agent.graph import (
    HUMAN_REVIEW_NODE,
    deterministic_gate_node,
    human_review_node,
    route_after_gate,
)
from app.langgraph_agent.llm_provider import LlmProviderError, LlmRouter, SpecialistRole
from app.langgraph_agent.nodes.auto_repair import auto_repair_node
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateIssueCode,
    GateSeverity,
)
from app.langgraph_agent.specialists.repair_specialist import (
    SqlRepairError,
    SqlRepairPatch,
    SqlRepairSpecialist,
)
from app.langgraph_agent.state import (
    MAX_REPAIR_ITERATIONS,
    EtlGraphState,
    GraphNodeName,
    build_initial_state,
    state_to_checkpoint_payload,
)
from app.models.datasource import DataSource
from app.models.enums import (
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    SensitivityLevelEnum,
)
from app.schemas.datasource import ColumnMeta, MetadataProfilePayload
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
    compile_etl_plan_to_seatunnel_hocon,
)


def _datasource(ds_type: DataSourceTypeEnum, *, database_name: str, port: int) -> DataSource:
    now = datetime.now(UTC)
    ds = DataSource(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        name=f"{database_name}_ds",
        ds_type=ds_type,
        environment=EnvironmentEnum.PROD,
        host="db.internal",
        port=port,
        database_name=database_name,
        username="etl_user",
        secret_ref_id=uuid.uuid4(),
        extra_params={"password": "Canary-Must-Not-Appear"},
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
        status=DataSourceStatusEnum.ACTIVE,
    )
    ds.created_at = now
    ds.updated_at = now
    return ds


def _source_profile() -> MetadataProfilePayload:
    return MetadataProfilePayload(
        table_name="shop.orders",
        columns=[
            ColumnMeta(name="order_id", data_type="BIGINT", nullable=False, is_primary_key=True),
            ColumnMeta(name="order_amount", data_type="DECIMAL(18,2)", nullable=False),
            ColumnMeta(name="order_status", data_type="VARCHAR(32)", nullable=False),
            ColumnMeta(name="note_text", data_type="VARCHAR(64)", nullable=True),
        ],
        primary_keys=["order_id"],
    )


def _target_profile() -> MetadataProfilePayload:
    return MetadataProfilePayload(
        table_name="dw.orders_clean",
        columns=[
            ColumnMeta(name="order_id", data_type="BIGINT", nullable=False, is_primary_key=True),
            ColumnMeta(name="order_amount", data_type="DECIMAL(18,2)", nullable=False),
            ColumnMeta(name="order_status", data_type="VARCHAR(32)", nullable=False),
            ColumnMeta(name="note_text", data_type="VARCHAR(64)", nullable=True),
        ],
        primary_keys=["order_id"],
    )


def _base_plan(*, expression: str | None = None) -> EtlPlan:
    return EtlPlan(
        source_tables=["shop.orders"],
        join_conditions=[],
        dedup_strategy=None,
        field_mappings=[
            FieldMapping(
                source_table="shop.orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_amount",
                target_column="order_amount",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_status",
                target_column="order_status",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="note_text",
                target_column="note_text",
                expression=expression,
            ),
        ],
        target_table="dw.orders_clean",
        shadow_table="dw.orders_clean__shadow",
        error_table="dw.orders_clean_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
        pii_waivers=[],
    )


def _base_quality() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="NEGATIVE_AMOUNT",
                column="order_amount",
                sql_predicate="order_amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="订单金额不得为负",
            )
        ],
        max_rejection_rate=0.20,
    )


def _build_repair_state(
    *,
    plan: EtlPlan,
    quality: QualityContract,
    source_profile: MetadataProfilePayload | None = None,
    target_profile: MetadataProfilePayload | None = None,
    hocon: str | None = None,
    errors: list[dict[str, Any]] | None = None,
    repair_iteration_count: int = 0,
) -> tuple[EtlGraphState, Any]:
    src_ds = _datasource(DataSourceTypeEnum.MYSQL, database_name="shop", port=3306)
    tgt_ds = _datasource(DataSourceTypeEnum.POSTGRESQL, database_name="dw", port=5432)
    datasources = {str(src_ds.id): src_ds, str(tgt_ds.id): tgt_ds}
    src_prof = source_profile or _source_profile()
    tgt_prof = target_profile or _target_profile()
    compiled = (
        hocon
        if hocon is not None
        else compile_etl_plan_to_seatunnel_hocon(plan, quality, src_ds, tgt_ds)
    )
    state = build_initial_state(
        thread_id=str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="把 shop.orders 清洗后写入 dw.orders_clean",
        source_datasource_id=str(src_ds.id),
        target_datasource_id=str(tgt_ds.id),
        source_profile_snapshot=[src_prof.model_dump(mode="json")],
        target_profile_snapshot=tgt_prof.model_dump(mode="json"),
        source_tables=["shop.orders"],
    )
    state["candidate_etl_plan"] = plan.model_dump(mode="json")
    state["candidate_quality_contract"] = quality.model_dump(mode="json")
    state["candidate_hocon"] = compiled
    state["repair_iteration_count"] = repair_iteration_count
    if errors is not None:
        state["gate_validation_errors"] = errors
    else:
        gate = DeterministicStaticGate.validate(
            plan,
            compiled,
            [src_prof.model_dump(mode="json")],
            tgt_prof.model_dump(mode="json"),
            quality,
        )
        state["gate_passed"] = gate.passed
        state["gate_validation_errors"] = [issue.to_snapshot() for issue in gate.errors]
    return state, lambda ds_id: datasources.get(ds_id)


class _SpyLlmClient:
    def __init__(self, responses: list[dict[str, Any]] | Exception) -> None:
        self._responses = responses
        self.calls: list[dict[str, Any]] = []

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "schema": schema,
            }
        )
        if isinstance(self._responses, Exception):
            raise self._responses
        idx = min(len(self.calls) - 1, len(self._responses) - 1)
        return json.loads(json.dumps(self._responses[idx]))

    async def aclose(self) -> None:
        return None


def _assert_no_enum_instances(value: Any) -> None:
    assert not isinstance(value, Enum), f"发现非法 Enum 实例: {value!r}"
    if isinstance(value, dict):
        for key, item in value.items():
            assert not isinstance(key, Enum), f"发现非法 Enum 键: {key!r}"
            _assert_no_enum_instances(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_enum_instances(item)


# ===========================================================================
# 验收 1：P0 明文凭据 / 越权 DDL 绝不触发 SqlRepairSpecialist
# ===========================================================================
async def test_p0_plaintext_credential_and_dangerous_ddl_never_trigger_specialist() -> None:
    plan = _base_plan()
    quality = _base_quality()
    spy = _SpyLlmClient(
        [
            {
                "field_mappings_patch": [
                    {
                        "action": "UPSERT",
                        "target_column": "note_text",
                        "expression": "COALESCE(note_text, '')",
                    }
                ],
                "quality_rules_patch": [],
                "rationale_zh": "尝试修复",
            }
        ]
    )
    router = LlmRouter({SpecialistRole.SQL_REPAIR: spy})

    # 1) 明文凭据 P0 与 ERR_SQL_PARSE_ERROR 混杂：绝不触发专家
    p0_cred_errors = [
        {
            "code": GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value,
            "message": "source.Jdbc 使用了明文密码",
            "severity": GateSeverity.P0_BLOCKED.value,
            "location": "source.Jdbc",
            "repairable": False,
        },
        {
            "code": GateIssueCode.ERR_SQL_PARSE_ERROR.value,
            "message": "SQL 解析失败",
            "severity": GateSeverity.ERROR.value,
            "location": "field_mappings.note_text.expression",
            "repairable": True,
        },
    ]
    state, resolver = _build_repair_state(plan=plan, quality=quality, errors=p0_cred_errors)
    out = await auto_repair_node(state, datasource_resolver=resolver, llm_router=router)
    assert spy.calls == []
    assert out["last_error"] == "AUTO_REPAIR_NO_PROGRESS"
    assert out["repair_history"][0]["applied"] is False
    assert out["specialist_trace"][0]["invoked"] is False

    # 2) 越权 DDL (DROP TABLE) P0：门禁拦截且 auto_repair 绝不触发专家
    ddl_plan = _base_plan(expression="DROP TABLE shop.orders")
    ddl_state, ddl_resolver = _build_repair_state(plan=ddl_plan, quality=quality)
    assert any(
        err["severity"] == GateSeverity.P0_BLOCKED.value
        for err in ddl_state["gate_validation_errors"]
    )
    assert route_after_gate(ddl_state) == HUMAN_REVIEW_NODE
    ddl_out = await auto_repair_node(
        ddl_state,
        datasource_resolver=ddl_resolver,
        llm_router=router,
    )
    assert spy.calls == []
    assert ddl_out["last_error"] == "AUTO_REPAIR_NO_PROGRESS"

    # 3) 直接调用 SqlRepairSpecialist 也必须拒绝 P0
    specialist = SqlRepairSpecialist(spy)
    with pytest.raises(SqlRepairError) as exc_info:
        await specialist.repair(
            plan_dict=plan.model_dump(mode="json"),
            quality_dict=quality.model_dump(mode="json"),
            errors=p0_cred_errors,
            source_profiles_snapshot=state["source_profile_snapshot"],
            target_profile_snapshot=state["target_profile_snapshot"],
        )
    assert exc_info.value.code == "P0_BLOCKED_FORBIDDEN"
    assert spy.calls == []


def test_sql_repair_patch_rejects_unsafe_sql_credentials_and_hocon() -> None:
    with pytest.raises(ValidationError):
        SqlRepairPatch.model_validate(
            {
                "field_mappings_patch": [
                    {
                        "target_column": "note_text",
                        "expression": "note_text; DROP TABLE shop.orders",
                    }
                ],
                "quality_rules_patch": [],
                "rationale_zh": "注入测试",
            }
        )
    with pytest.raises(ValidationError):
        SqlRepairPatch.model_validate(
            {
                "field_mappings_patch": [],
                "quality_rules_patch": [],
                "rationale_zh": "password=abc123",
            }
        )
    with pytest.raises(ValidationError):
        SqlRepairPatch.model_validate(
            {
                "field_mappings_patch": [],
                "quality_rules_patch": [],
                "rationale_zh": "尝试修改目标表",
                "target_table": "dw.other",
            }
        )


# ===========================================================================
# 验收 2：ERR_SQL_PARSE_ERROR 经 Mock 专家局部修补并重编译后通过门禁
# ===========================================================================
async def test_sql_parse_error_repaired_by_specialist_and_passes_gate() -> None:
    broken_plan = _base_plan(expression="CASE WHEN note_text IS NULL THEN 'N/A' ELSE")
    quality = _base_quality()
    state, resolver = _build_repair_state(plan=broken_plan, quality=quality)

    error_codes = {err["code"] for err in state["gate_validation_errors"]}
    assert GateIssueCode.ERR_SQL_PARSE_ERROR.value in error_codes
    assert route_after_gate(state) == GraphNodeName.AUTO_REPAIR.value

    spy = _SpyLlmClient(
        [
            {
                "field_mappings_patch": [
                    {
                        "action": "UPSERT",
                        "target_column": "note_text",
                        "expression": "COALESCE(src_0.note_text, 'N/A')",
                    }
                ],
                "quality_rules_patch": [],
                "rationale_zh": "补全缺失的 ELSE/END 分支为标准 COALESCE 表达式",
            }
        ]
    )
    router = LlmRouter({SpecialistRole.SQL_REPAIR: spy})

    # 通过真实 LangGraph 子图闭环：deterministic_gate <-> auto_repair
    builder = StateGraph(EtlGraphState)
    builder.add_node(GraphNodeName.DETERMINISTIC_GATE.value, deterministic_gate_node)

    async def _repair(st: EtlGraphState) -> dict[str, Any]:
        return await auto_repair_node(st, datasource_resolver=resolver, llm_router=router)

    builder.add_node(GraphNodeName.AUTO_REPAIR.value, _repair)
    builder.add_node(HUMAN_REVIEW_NODE, human_review_node)
    builder.add_edge(START, GraphNodeName.DETERMINISTIC_GATE.value)
    builder.add_conditional_edges(
        GraphNodeName.DETERMINISTIC_GATE.value,
        route_after_gate,
        {
            GraphNodeName.AUTO_REPAIR.value: GraphNodeName.AUTO_REPAIR.value,
            HUMAN_REVIEW_NODE: HUMAN_REVIEW_NODE,
            END: END,
        },
    )
    builder.add_edge(GraphNodeName.AUTO_REPAIR.value, GraphNodeName.DETERMINISTIC_GATE.value)
    graph = builder.compile(checkpointer=InMemorySaver())

    result = await graph.ainvoke(state, {"configurable": {"thread_id": state["thread_id"]}})

    assert len(spy.calls) == 1
    assert result["gate_passed"] is True
    assert result["gate_validation_errors"] == []
    assert result["repair_iteration_count"] == 1
    assert result["repair_history"][0]["applied"] is True
    assert result["repair_history"][0]["repair_mode"] == "LLM_SPECIALIST"
    assert "COALESCE(src_0.note_text, 'N/A')" in result["candidate_hocon"]

    # 局部上下文校验：仅传入受影响的 note_text 映射，不含未受影响映射、凭据与 HOCON
    user_prompt_payload = json.loads(spy.calls[0]["user_prompt"])
    affected_cols = [m["target_column"] for m in user_prompt_payload["affected_field_mappings"]]
    assert affected_cols == ["note_text"]
    assert "Canary-Must-Not-Appear" not in spy.calls[0]["user_prompt"]
    assert "secret_uri" not in spy.calls[0]["user_prompt"]
    assert "${SECRET_" not in spy.calls[0]["user_prompt"]

    # msgpack / JSON 纯基础类型校验（严禁 Enum 实例）
    _assert_no_enum_instances(result["specialist_trace"])
    _assert_no_enum_instances(result["repair_history"])
    state_to_checkpoint_payload(dict(result))
    saver = InMemorySaver()
    loaded = saver.serde.loads_typed(saver.serde.dumps_typed(dict(result)))
    assert loaded["specialist_trace"] == result["specialist_trace"]
    assert result["specialist_trace"][0]["role"] == SpecialistRole.SQL_REPAIR.value
    assert result["specialist_trace"][0]["invoked"] is True
    assert result["specialist_trace"][0]["fallback_used"] is False


# ===========================================================================
# 验收 3：超过 3 轮或修复无进展时正常进入 human_review
# ===========================================================================
async def test_max_iterations_or_no_progress_routes_to_human_review() -> None:
    broken_plan = _base_plan(expression="CASE WHEN note_text IS NULL THEN 'N/A' ELSE")
    quality = _base_quality()

    # 3a) 已达 MAX_REPAIR_ITERATIONS (3 轮) 时不再调用专家，直接进入 human_review
    spy_max = _SpyLlmClient([])
    state_max, resolver_max = _build_repair_state(
        plan=broken_plan,
        quality=quality,
        repair_iteration_count=MAX_REPAIR_ITERATIONS,
    )
    assert route_after_gate(state_max) == HUMAN_REVIEW_NODE
    direct_out = await auto_repair_node(
        state_max,
        datasource_resolver=resolver_max,
        llm_router=LlmRouter({SpecialistRole.SQL_REPAIR: spy_max}),
    )
    assert spy_max.calls == []
    assert direct_out["last_error"] == "AUTO_REPAIR_NO_PROGRESS"

    # 3b) 专家报错 / 无进展时回退 AUTO_REPAIR_NO_PROGRESS，由图路由进入 human_review interrupt
    failing_spy = _SpyLlmClient(LlmProviderError("LLM_TIMEOUT", "timeout"))
    state_fail, resolver_fail = _build_repair_state(plan=broken_plan, quality=quality)
    router_fail = LlmRouter({SpecialistRole.SQL_REPAIR: failing_spy})

    builder = StateGraph(EtlGraphState)
    builder.add_node(GraphNodeName.DETERMINISTIC_GATE.value, deterministic_gate_node)

    async def _repair_fail(st: EtlGraphState) -> dict[str, Any]:
        return await auto_repair_node(st, datasource_resolver=resolver_fail, llm_router=router_fail)

    builder.add_node(GraphNodeName.AUTO_REPAIR.value, _repair_fail)
    builder.add_node(HUMAN_REVIEW_NODE, human_review_node)
    builder.add_edge(START, GraphNodeName.DETERMINISTIC_GATE.value)
    builder.add_conditional_edges(
        GraphNodeName.DETERMINISTIC_GATE.value,
        route_after_gate,
        {
            GraphNodeName.AUTO_REPAIR.value: GraphNodeName.AUTO_REPAIR.value,
            HUMAN_REVIEW_NODE: HUMAN_REVIEW_NODE,
            END: END,
        },
    )
    builder.add_edge(GraphNodeName.AUTO_REPAIR.value, GraphNodeName.DETERMINISTIC_GATE.value)
    graph = builder.compile(checkpointer=InMemorySaver())

    res = await graph.ainvoke(state_fail, {"configurable": {"thread_id": state_fail["thread_id"]}})
    interrupts = res.get("__interrupt__") or []
    assert len(interrupts) == 1
    assert interrupts[0].value["reason"] == "GATE_REPAIR_EXHAUSTED"
    assert res["last_error"] == "AUTO_REPAIR_NO_PROGRESS"
    assert res["repair_history"][-1]["applied"] is False
    assert res["specialist_trace"][-1]["invoked"] is True
    assert res["specialist_trace"][-1]["fallback_used"] is True


# ===========================================================================
# 验收 4：分层触发、消除 _RECOMPILE_CODES 短路与离线 DETERMINISTIC 回退
# ===========================================================================
async def test_layered_trigger_and_no_recompile_short_circuit() -> None:
    # 4a) 混合错误：ERR_TYPE_MISMATCH（确定性可修）+ ERR_SQL_PARSE_ERROR（需专家修）
    # 源端 note_text 无需 cast，让 order_amount 在源端为 VARCHAR 触发 ERR_TYPE_MISMATCH
    varchar_amount_source = MetadataProfilePayload(
        table_name="shop.orders",
        columns=[
            ColumnMeta(name="order_id", data_type="BIGINT", nullable=False, is_primary_key=True),
            ColumnMeta(name="order_amount", data_type="VARCHAR(32)", nullable=False),
            ColumnMeta(name="order_status", data_type="VARCHAR(32)", nullable=False),
            ColumnMeta(name="note_text", data_type="VARCHAR(64)", nullable=True),
        ],
        primary_keys=["order_id"],
    )
    broken_plan = _base_plan(expression="INVALID_FUNC(((")
    quality = _base_quality()
    state, resolver = _build_repair_state(
        plan=broken_plan,
        quality=quality,
        source_profile=varchar_amount_source,
    )
    codes = {err["code"] for err in state["gate_validation_errors"]}
    assert GateIssueCode.ERR_TYPE_MISMATCH.value in codes
    assert GateIssueCode.ERR_SQL_PARSE_ERROR.value in codes

    spy = _SpyLlmClient(
        [
            {
                "field_mappings_patch": [
                    {
                        "action": "UPSERT",
                        "target_column": "note_text",
                        "expression": "COALESCE(src_0.note_text, '')",
                    }
                ],
                "quality_rules_patch": [],
                "rationale_zh": "修复 note_text 语法错误",
            }
        ]
    )
    out = await auto_repair_node(
        state,
        datasource_resolver=resolver,
        llm_router=LlmRouter({SpecialistRole.SQL_REPAIR: spy}),
    )
    assert len(spy.calls) == 1
    assert out["repair_history"][0]["applied"] is True
    assert out["repair_history"][0]["repair_mode"] == "LLM_SPECIALIST"
    repaired_plan = EtlPlan.model_validate(out["candidate_etl_plan"])
    assert repaired_plan.mapping_for_target("order_amount").cast_to == "DECIMAL(18,2)"
    gate_after = DeterministicStaticGate.validate(
        repaired_plan,
        out["candidate_hocon"],
        [varchar_amount_source.model_dump(mode="json")],
        _target_profile().model_dump(mode="json"),
        QualityContract.model_validate(out["candidate_quality_contract"]),
    )
    assert gate_after.passed is True

    # 4b) ERR_QUALITY_RULE_MISSING_IN_HOCON 不被 _RECOMPILE_CODES 短路掩盖：有专家时触发专家
    clean_plan = _base_plan()
    state_qr, resolver_qr = _build_repair_state(
        plan=clean_plan,
        quality=quality,
        errors=[
            {
                "code": GateIssueCode.ERR_QUALITY_RULE_MISSING_IN_HOCON.value,
                "message": "质量规则 NEGATIVE_AMOUNT 未出现在错误分流视图中",
                "severity": GateSeverity.ERROR.value,
                "location": "quality.rules.NEGATIVE_AMOUNT",
                "repairable": True,
            }
        ],
    )
    spy_qr = _SpyLlmClient(
        [
            {
                "field_mappings_patch": [],
                "quality_rules_patch": [
                    {
                        "action": "UPSERT",
                        "rule_id": "NEGATIVE_AMOUNT",
                        "sql_predicate": "order_amount >= 0 AND order_amount IS NOT NULL",
                    }
                ],
                "rationale_zh": "补充质量规则非空约束并重新编译绑定到 HOCON",
            }
        ]
    )
    out_qr = await auto_repair_node(
        state_qr,
        datasource_resolver=resolver_qr,
        llm_router=LlmRouter({SpecialistRole.SQL_REPAIR: spy_qr}),
    )
    assert len(spy_qr.calls) == 1
    assert out_qr["repair_history"][0]["repair_mode"] == "LLM_SPECIALIST"
    assert out_qr["repair_history"][0]["applied"] is True

    # 4c) 纯确定性错误（仅 ERR_TYPE_MISMATCH）不触发专家
    pure_type_state, pure_resolver = _build_repair_state(
        plan=_base_plan(),
        quality=quality,
        source_profile=varchar_amount_source,
    )
    spy_unused = _SpyLlmClient([])
    out_det = await auto_repair_node(
        pure_type_state,
        datasource_resolver=pure_resolver,
        llm_router=LlmRouter({SpecialistRole.SQL_REPAIR: spy_unused}),
    )
    assert spy_unused.calls == []
    assert out_det["repair_history"][0]["applied"] is True
    assert out_det["repair_history"][0]["repair_mode"] == "DETERMINISTIC"
    assert out_det["specialist_trace"][0]["invoked"] is False

    # 4d) 离线 DETERMINISTIC 模式（llm_router=None）遇到 ERR_SQL_PARSE_ERROR 安全退场
    offline_out = await auto_repair_node(state, datasource_resolver=resolver, llm_router=None)
    assert offline_out["repair_history"][0]["repair_mode"] == "DETERMINISTIC"
    assert offline_out["specialist_trace"][0]["invoked"] is False
    assert offline_out["specialist_trace"][0]["fallback_used"] is True
