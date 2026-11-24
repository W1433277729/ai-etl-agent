"""前置意图召回节点（Workflow-First 门控 + IntentRecallSpecialist）。

编排位置：``START -> intent_recall -> intent_parser -> ...``。

门控策略：
1. 先运行确定性正则 ``extract_intent``；
2. 仅当 ``llm_router.client_for(SpecialistRole.INTENT_RECALL)`` 非空，且满足
   ``len(source_profiles) > 5`` 或（存在 ``missing_slots`` 且 ``len(user_request) > 15``）时，
   才调用 ``IntentRecallSpecialist``；
3. 本节点先于含 ``interrupt()`` 的 ``intent_parser_node`` 执行并落盘 Checkpoint，
   因此后续 ``Command(resume=...)`` 恢复重放绝不会重复触发 LLM 调用。
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.langgraph_agent.llm_provider import (
    LlmRouter,
    SpecialistRole,
    build_profile_table,
    build_profile_tables,
)
from app.langgraph_agent.nodes.intent_parser import extract_intent
from app.langgraph_agent.specialists.intent_specialist import IntentRecallSpecialist
from app.langgraph_agent.state import EtlGraphState, SpecialistTraceEntry

__all__ = ["intent_recall_node"]


def _trace_entry(
    *,
    invoked: bool,
    provider: str,
    fallback_used: bool,
    summary: str,
) -> SpecialistTraceEntry:
    return {
        "role": SpecialistRole.INTENT_RECALL.value,
        "invoked": invoked,
        "provider": provider,
        "fallback_used": fallback_used,
        "summary": summary,
    }


async def intent_recall_node(
    state: EtlGraphState,
    *,
    llm_router: LlmRouter | None = None,
) -> dict[str, Any]:
    """LangGraph 前置节点：按 Workflow-First 门控按需召回高相关源表与槽位提示。"""
    raw_request = state.get("user_request")
    user_request = raw_request.strip() if isinstance(raw_request, str) else ""
    if not user_request:
        return {}

    try:
        source_profiles = build_profile_tables(state.get("source_profile_snapshot") or [])
        target_snapshot = state.get("target_profile_snapshot") or None
        target_profile = (
            build_profile_table(target_snapshot)
            if isinstance(target_snapshot, Mapping) and target_snapshot
            else None
        )
    except (TypeError, ValueError):
        return {}

    answers = dict(state.get("clarification_answers") or {})
    extraction = extract_intent(
        user_request,
        source_profiles,
        target_profile,
        answers,
    )

    client = llm_router.client_for(SpecialistRole.INTENT_RECALL) if llm_router is not None else None
    needs_specialist = len(source_profiles) > 5 or (
        bool(extraction.missing_slots) and len(user_request) > 15
    )

    if client is None or not needs_specialist:
        reason = (
            "未配置意图召回模型，走确定性正则路径"
            if client is None
            else (
                f"确定性意图提取已满足条件（源表={len(source_profiles)}，"
                f"缺失槽位={len(extraction.missing_slots)}），跳过 LLM"
            )
        )
        return {
            "recalled_source_tables": [],
            "recalled_slot_hints": {},
            "specialist_trace": [
                _trace_entry(
                    invoked=False,
                    provider="DETERMINISTIC",
                    fallback_used=False,
                    summary=reason,
                )
            ],
        }

    specialist = IntentRecallSpecialist()
    result = await specialist.recall(
        client=client,
        user_request=user_request,
        source_profiles=source_profiles,
        target_profile=target_profile,
        missing_slots=extraction.missing_slots,
    )
    return {
        "recalled_source_tables": list(result.recalled_source_tables),
        "recalled_slot_hints": dict(result.recalled_slot_hints),
        "specialist_trace": [
            _trace_entry(
                invoked=result.invoked,
                provider=result.provider,
                fallback_used=result.fallback_used,
                summary=result.summary,
            )
        ],
    }
