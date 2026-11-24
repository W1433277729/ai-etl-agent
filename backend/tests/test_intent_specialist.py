"""Wave 1 验收测试：前置意图召回工作流。

覆盖：
1. 简单单表/双表（或短文本）不触发 LLM，直接走确定性正则路径；
2. 10 张候选表口语化需求成功召回 2 张目标表、最小上下文投影，
   并裁剪 ``plan_generator`` 上下文；
3. ``interrupt()`` 恢复重放时 ``IntentRecallSpecialist`` 调用次数严格为 1；
4. Mock LLM 超时、返回异常结构或输出幻觉表名/列名时，白名单过滤并安全回退确定性正则。
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from enum import Enum
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from app.langgraph_agent.graph import GraphRuntime, build_etl_graph
from app.langgraph_agent.llm_provider import LlmProviderError, LlmRouter, SpecialistRole
from app.langgraph_agent.nodes.plan_generator import plan_generator_node
from app.langgraph_agent.state import build_initial_state, state_to_checkpoint_payload
from app.models.enums import ConversationWorkflowStatusEnum
from app.schemas.datasource import ColumnMeta, MetadataProfilePayload
from test_phase3_langgraph_gate import (
    COMPLETE_REQUEST,
    _orders_profile,
    _source_datasource,
    _target_datasource,
    _target_profile,
    _users_profile,
)


class _SpyStructuredLlmClient:
    """记录调用次数与 Prompt 的假客户端。"""

    def __init__(
        self,
        response: dict[str, Any] | Exception,
    ) -> None:
        self._response = response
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
                "schema": dict(schema),
            }
        )
        if isinstance(self._response, Exception):
            raise self._response
        return json.loads(json.dumps(self._response))

    async def aclose(self) -> None:
        return None


def _distractor_profiles(count: int = 8) -> list[MetadataProfilePayload]:
    domains = (
        ("crm", "tickets", "ticket_id"),
        ("wms", "inventory", "sku_id"),
        ("fin", "invoices", "invoice_id"),
        ("mkt", "campaigns", "campaign_id"),
        ("hr", "employees", "emp_id"),
        ("log", "audit_events", "event_id"),
        ("pay", "settlements", "settle_id"),
        ("sup", "shipments", "shipment_id"),
    )
    profiles: list[MetadataProfilePayload] = []
    for index in range(count):
        schema_name, table_name, pk_col = domains[index % len(domains)]
        suffix = "" if index < len(domains) else f"_{index}"
        profiles.append(
            MetadataProfilePayload(
                table_name=f"{schema_name}.{table_name}{suffix}",
                columns=[
                    ColumnMeta(
                        name=pk_col,
                        data_type="BIGINT",
                        nullable=False,
                        is_primary_key=True,
                        ordinal_position=1,
                    ),
                    ColumnMeta(
                        name="status_code",
                        data_type="VARCHAR(32)",
                        nullable=True,
                        is_primary_key=False,
                        ordinal_position=2,
                    ),
                    ColumnMeta(
                        name="created_at",
                        data_type="TIMESTAMPTZ",
                        nullable=False,
                        is_primary_key=False,
                        ordinal_position=3,
                    ),
                ],
                primary_keys=[pk_col],
                detected_pii_columns=[],
                approx_row_count=5000 + index,
            )
        )
    return profiles


def _ten_source_profiles() -> list[MetadataProfilePayload]:
    return [*_distractor_profiles(8), _orders_profile(), _users_profile()]


def _build_state_and_datasources(
    source_profiles: list[MetadataProfilePayload],
    *,
    user_request: str,
) -> tuple[dict[str, Any], Any, Any]:
    source_ds = _source_datasource()
    target_ds = _target_datasource()
    state = build_initial_state(
        thread_id=str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request=user_request,
        source_datasource_id=str(source_ds.id),
        target_datasource_id=str(target_ds.id),
        source_profile_snapshot=[p.model_dump(mode="json") for p in source_profiles],
        target_profile_snapshot=_target_profile().model_dump(mode="json"),
    )
    return dict(state), source_ds, target_ds


def _assert_no_enum_instances(value: Any) -> None:
    assert not isinstance(value, Enum), f"发现未转换的 Enum 实例: {value!r}"
    if isinstance(value, dict):
        for key, item in value.items():
            assert not isinstance(key, Enum)
            _assert_no_enum_instances(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_enum_instances(item)


# ---------------------------------------------------------------------------
# 1. Workflow-First 门控：简单单表 / 双表不触发 LLM
# ---------------------------------------------------------------------------
async def test_simple_single_and_two_table_requests_skip_intent_llm() -> None:
    single_profile = _distractor_profiles(1)[0]
    single_target = MetadataProfilePayload(
        table_name="dw.tickets_dim",
        columns=single_profile.columns,
        primary_keys=single_profile.primary_keys,
        detected_pii_columns=[],
        approx_row_count=100,
    )
    recall_spy = _SpyStructuredLlmClient({"recalled_source_tables": ["crm.tickets"]})
    router = LlmRouter({SpecialistRole.INTENT_RECALL: recall_spy})

    source_ds = _source_datasource()
    target_ds = _target_datasource()
    single_state = build_initial_state(
        thread_id=str(uuid.uuid4()),
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="把 crm.tickets 同步到 dw.tickets_dim",
        source_datasource_id=str(source_ds.id),
        target_datasource_id=str(target_ds.id),
        source_profile_snapshot=[single_profile.model_dump(mode="json")],
        target_profile_snapshot=single_target.model_dump(mode="json"),
    )
    datasources = {str(source_ds.id): source_ds, str(target_ds.id): target_ds}
    graph = build_etl_graph(
        GraphRuntime(datasource_resolver=datasources.get, llm_router=router)
    )
    single_result = await graph.ainvoke(
        single_state,
        {"configurable": {"thread_id": single_state["thread_id"]}},
    )
    assert single_result["gate_passed"] is True
    assert len(recall_spy.calls) == 0
    assert single_result["recalled_source_tables"] == []
    assert single_result["specialist_trace"][0]["invoked"] is False
    assert single_result["specialist_trace"][0]["provider"] == "DETERMINISTIC"

    # 双表且正则无缺槽位：同样不触发 IntentRecallSpecialist
    two_state, two_src_ds, two_tgt_ds = _build_state_and_datasources(
        [_orders_profile(), _users_profile()],
        user_request=COMPLETE_REQUEST,
    )
    two_datasources = {str(two_src_ds.id): two_src_ds, str(two_tgt_ds.id): two_tgt_ds}
    two_graph = build_etl_graph(
        GraphRuntime(datasource_resolver=two_datasources.get, llm_router=router)
    )
    two_result = await two_graph.ainvoke(
        two_state,
        {"configurable": {"thread_id": two_state["thread_id"]}},
    )
    assert two_result["gate_passed"] is True
    assert len(recall_spy.calls) == 0


# ---------------------------------------------------------------------------
# 2. 10 张候选表口语化需求：最小上下文投影 + 成功召回 2 表 + 裁剪 plan_generator 上下文
# ---------------------------------------------------------------------------
async def test_ten_tables_colloquial_request_recalls_two_tables_and_prunes_plan_context() -> None:
    colloquial_request = (
        "把最近下单流水和会员联系信息整合同步到订单宽表，按订单保留最新那条"
    )
    recall_spy = _SpyStructuredLlmClient(
        {
            "recalled_source_tables": ["shop.orders", "shop.users"],
            "dedup_required": True,
            "dedup_partition_keys": ["order_id"],
            "dedup_order_by_column": "updated_at",
            "dedup_order_direction": "DESC",
            "write_mode": "SHADOW_ATOMIC_SWAP",
        }
    )

    state, source_ds, target_ds = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request=colloquial_request,
    )
    datasources = {str(source_ds.id): source_ds, str(target_ds.id): target_ds}

    # 先在默认确定性 plan_generator 下生成基准合法载荷，供后续捕获 plan_generator 上下文验证
    baseline_router = LlmRouter({SpecialistRole.INTENT_RECALL: recall_spy})
    baseline_graph = build_etl_graph(
        GraphRuntime(datasource_resolver=datasources.get, llm_router=baseline_router)
    )
    baseline_result = await baseline_graph.ainvoke(
        state,
        {"configurable": {"thread_id": state["thread_id"]}},
    )

    assert baseline_result["gate_passed"] is True
    assert baseline_result["workflow_status"] == ConversationWorkflowStatusEnum.COMPLETED.value
    assert baseline_result["recalled_source_tables"] == ["shop.orders", "shop.users"]
    assert baseline_result["source_tables"] == ["shop.orders", "shop.users"]
    assert baseline_result["candidate_etl_plan"]["source_tables"] == [
        "shop.orders",
        "shop.users",
    ]
    assert baseline_result["generation_provider"] == "DETERMINISTIC"
    assert baseline_result["generation_fallback_note"] is None

    # 校验最小上下文投影：仅含 {table_name, column_names, primary_keys}
    assert len(recall_spy.calls) == 1
    recall_prompt = json.loads(recall_spy.calls[0]["user_prompt"])
    assert len(recall_prompt["source_tables"]) == 10
    for table_item in recall_prompt["source_tables"]:
        assert set(table_item.keys()) == {"table_name", "column_names", "primary_keys"}
    assert set(recall_prompt["target_table"].keys()) == {
        "table_name",
        "column_names",
        "primary_keys",
    }
    raw_prompt_text = recall_spy.calls[0]["user_prompt"]
    for forbidden in ("pii_columns", "approx_row_count", "data_type", "secret_uri", "password"):
        assert forbidden not in raw_prompt_text

    # 校验 specialist_trace 全为纯基础类型且可 msgpack / JSON 往返
    trace = baseline_result["specialist_trace"]
    assert len(trace) == 1
    assert trace[0]["role"] == "intent_recall"
    assert trace[0]["invoked"] is True
    assert trace[0]["fallback_used"] is False
    _assert_no_enum_instances(baseline_result)
    state_to_checkpoint_payload(dict(baseline_result))
    saver = InMemorySaver()
    loaded = saver.serde.loads_typed(saver.serde.dumps_typed(baseline_result))
    _assert_no_enum_instances(loaded)

    # 校验 plan_generator 上下文被裁剪为 2 张表（非 10 张）
    plan_spy = _SpyStructuredLlmClient(
        {
            "etl_plan": baseline_result["candidate_etl_plan"],
            "quality_contract": baseline_result["candidate_quality_contract"],
            "runtime_supervision_contract": baseline_result["candidate_supervision_contract"],
        }
    )
    recall_spy_2 = _SpyStructuredLlmClient(
        {
            "recalled_source_tables": ["shop.orders", "shop.users"],
            "dedup_required": True,
            "dedup_partition_keys": ["order_id"],
            "dedup_order_by_column": "updated_at",
            "dedup_order_direction": "DESC",
        }
    )
    dual_router = LlmRouter(
        {
            SpecialistRole.INTENT_RECALL: recall_spy_2,
            SpecialistRole.PLAN_SYNTHESIS: plan_spy,
        }
    )
    state2, src2, tgt2 = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request=colloquial_request,
    )
    ds2 = {str(src2.id): src2, str(tgt2.id): tgt2}
    dual_graph = build_etl_graph(
        GraphRuntime(datasource_resolver=ds2.get, llm_router=dual_router)
    )
    dual_result = await dual_graph.ainvoke(
        state2,
        {"configurable": {"thread_id": state2["thread_id"]}},
    )
    assert dual_result["gate_passed"] is True
    assert dual_result["generation_provider"] == "_SpyStructuredLlmClient"
    assert len(plan_spy.calls) == 1
    plan_prompt = json.loads(plan_spy.calls[0]["user_prompt"])
    assert [t["table_name"] for t in plan_prompt["source_profiles"]] == [
        "shop.orders",
        "shop.users",
    ]


# ---------------------------------------------------------------------------
# 3. interrupt() 恢复重放：IntentRecallSpecialist 调用次数严格为 1
# ---------------------------------------------------------------------------
async def test_interrupt_resume_calls_intent_recall_specialist_strictly_once() -> None:
    recall_spy = _SpyStructuredLlmClient(
        {
            # 故意不给出 dedup_order_by_column，触发 intent_parser interrupt()
            "recalled_source_tables": ["shop.orders", "shop.users"],
            "dedup_required": True,
        }
    )
    router = LlmRouter({SpecialistRole.INTENT_RECALL: recall_spy})
    state, source_ds, target_ds = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request="把下单和客户资料整合同步到订单宽表，按订单保留最新记录",
    )
    datasources = {str(source_ds.id): source_ds, str(target_ds.id): target_ds}
    graph = build_etl_graph(
        GraphRuntime(datasource_resolver=datasources.get, llm_router=router)
    )
    config = {"configurable": {"thread_id": state["thread_id"]}}

    first = await graph.ainvoke(state, config)
    assert first.get("__interrupt__"), "缺少 dedup_order_by_column 时必须 interrupt"
    assert len(recall_spy.calls) == 1

    # 空恢复导致再次 interrupt，仍不能重调 IntentRecallSpecialist
    second = await graph.ainvoke(Command(resume={}), config)
    assert second.get("__interrupt__")
    assert len(recall_spy.calls) == 1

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
    assert len(recall_spy.calls) == 1
    assert resumed["candidate_etl_plan"]["source_tables"] == ["shop.orders", "shop.users"]


# ---------------------------------------------------------------------------
# 4. LLM 超时或输出幻觉表名：白名单过滤并安全回退正则与全量快照
# ---------------------------------------------------------------------------
async def test_timeout_and_hallucination_fallback_to_deterministic_regex() -> None:
    # 4a) 超时异常回退正则
    timeout_spy = _SpyStructuredLlmClient(TimeoutError("llm timeout"))
    timeout_router = LlmRouter({SpecialistRole.INTENT_RECALL: timeout_spy})
    state, source_ds, target_ds = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request=COMPLETE_REQUEST,
    )
    datasources = {str(source_ds.id): source_ds, str(target_ds.id): target_ds}
    graph = build_etl_graph(
        GraphRuntime(datasource_resolver=datasources.get, llm_router=timeout_router)
    )
    result = await graph.ainvoke(state, {"configurable": {"thread_id": state["thread_id"]}})

    assert len(timeout_spy.calls) == 1
    assert result["gate_passed"] is True
    assert result["recalled_source_tables"] == []
    assert result["recalled_slot_hints"] == {}
    assert result["source_tables"] == ["shop.orders", "shop.users"]
    assert result["specialist_trace"][0]["invoked"] is True
    assert result["specialist_trace"][0]["fallback_used"] is True
    assert result["specialist_trace"][0]["provider"] == "DETERMINISTIC"

    # 4b) 传输异常 (LlmProviderError) 同样安全回退
    http_err_spy = _SpyStructuredLlmClient(
        LlmProviderError("LLM_TRANSPORT_ERROR", "timeout", status_code=504)
    )
    http_router = LlmRouter({SpecialistRole.INTENT_RECALL: http_err_spy})
    state_http, src_http, tgt_http = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request=COMPLETE_REQUEST,
    )
    ds_http = {str(src_http.id): src_http, str(tgt_http.id): tgt_http}
    res_http = await build_etl_graph(
        GraphRuntime(datasource_resolver=ds_http.get, llm_router=http_router)
    ).ainvoke(state_http, {"configurable": {"thread_id": state_http["thread_id"]}})
    assert res_http["gate_passed"] is True
    assert res_http["specialist_trace"][0]["fallback_used"] is True

    # 4c) 全幻觉表名与幻觉列名：全部丢弃并安全回退正则
    hallucination_spy = _SpyStructuredLlmClient(
        {
            "recalled_source_tables": ["ghost.nonexistent_orders", "fake.user_shadow"],
            "dedup_partition_keys": ["ghost_pk"],
            "dedup_order_by_column": "nonexistent_ts",
            "dedup_order_direction": "SIDEWAYS",
            "write_mode": "TRUNCATE_ALL",
        }
    )
    hal_router = LlmRouter({SpecialistRole.INTENT_RECALL: hallucination_spy})
    state_hal, src_hal, tgt_hal = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request=COMPLETE_REQUEST,
    )
    ds_hal = {str(src_hal.id): src_hal, str(tgt_hal.id): tgt_hal}
    res_hal = await build_etl_graph(
        GraphRuntime(datasource_resolver=ds_hal.get, llm_router=hal_router)
    ).ainvoke(state_hal, {"configurable": {"thread_id": state_hal["thread_id"]}})
    assert res_hal["gate_passed"] is True
    assert res_hal["recalled_source_tables"] == []
    assert res_hal["recalled_slot_hints"] == {}
    assert res_hal["source_tables"] == ["shop.orders", "shop.users"]
    assert res_hal["specialist_trace"][0]["fallback_used"] is True

    # 4d) 混合真实表与幻觉表：仅保留真实表，丢弃幻觉表
    mixed_spy = _SpyStructuredLlmClient(
        {
            "recalled_source_tables": ["shop.orders", "ghost.fake_table", "shop.users"],
            "dedup_partition_keys": ["order_id", "fake_col"],
            "dedup_order_by_column": "updated_at",
            "dedup_order_direction": "DESC",
        }
    )
    mixed_router = LlmRouter({SpecialistRole.INTENT_RECALL: mixed_spy})
    state_mix, src_mix, tgt_mix = _build_state_and_datasources(
        _ten_source_profiles(),
        user_request="把下单和客户资料同步到订单宽表，按订单取最新记录",
    )
    ds_mix = {str(src_mix.id): src_mix, str(tgt_mix.id): tgt_mix}
    res_mix = await build_etl_graph(
        GraphRuntime(datasource_resolver=ds_mix.get, llm_router=mixed_router)
    ).ainvoke(state_mix, {"configurable": {"thread_id": state_mix["thread_id"]}})
    assert res_mix["gate_passed"] is True
    assert res_mix["recalled_source_tables"] == ["shop.orders", "shop.users"]
    assert res_mix["recalled_slot_hints"]["dedup_partition_keys"] == ["order_id"]
    assert "fake_col" not in res_mix["recalled_slot_hints"]["dedup_partition_keys"]

    # 4e) plan_generator 在 recalled_source_tables 为空时回退全量快照且保留 provider 说明
    empty_recall_state, pg_src, pg_tgt = _build_state_and_datasources(
        [_orders_profile(), _users_profile()],
        user_request=COMPLETE_REQUEST,
    )
    empty_recall_state["recalled_source_tables"] = []
    empty_recall_state["clarification_answers"] = {
        "source_tables": ["shop.orders", "shop.users"],
        "dedup_required": True,
        "dedup_partition_keys": ["order_id"],
        "dedup_order_by_column": "updated_at",
        "dedup_order_direction": "DESC",
        "write_mode": "SHADOW_ATOMIC_SWAP",
    }
    pg_ds = {str(pg_src.id): pg_src, str(pg_tgt.id): pg_tgt}
    pg_failing_client = _SpyStructuredLlmClient(
        LlmProviderError("LLM_HTTP_ERROR", "unavailable", status_code=503)
    )
    pg_out = await plan_generator_node(
        empty_recall_state,  # type: ignore[arg-type]
        datasource_resolver=pg_ds.get,
        llm_client=pg_failing_client,
    )
    assert pg_out["generation_provider"] == "DETERMINISTIC"
    assert isinstance(pg_out["generation_fallback_note"], str)
    assert "回退确定性合成" in pg_out["generation_fallback_note"]
    assert len(pg_failing_client.calls) == 1
    pg_prompt = json.loads(pg_failing_client.calls[0]["user_prompt"])
    assert len(pg_prompt["source_profiles"]) == 2
