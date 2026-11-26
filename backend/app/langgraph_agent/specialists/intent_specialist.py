"""前置意图召回专职子智能体（IntentRecallSpecialist）。

职责边界：
- 仅在 Workflow-First 门控放行时被 ``intent_recall_node`` 调用；
- 仅接收最小元数据投影 ``{table_name, column_names, primary_keys}``，
  严禁传入样本数据、PII 标记、类型细节或任何连接/凭据信息；
- 模型输出必须通过 Pydantic 强校验与元数据白名单过滤，丢弃任何幻觉表名或列名；
- 任何模型调用失败、超时或格式非法均静默降级为确定性空结果，确保主流程安全回退。
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.observability import bind_observability_context
from app.langgraph_agent.llm_provider import (
    LlmProviderError,
    ProfileTable,
    SpecialistRole,
    StructuredLlmClient,
)

__all__ = [
    "IntentRecallLlmPayload",
    "IntentRecallResult",
    "IntentRecallSpecialist",
    "build_minimal_recall_context",
    "filter_recalled_slot_hints",
    "filter_recalled_source_tables",
]

_SYSTEM_PROMPT: Final[str] = (
    "你是 ETL 意图探查与源表召回专家。请根据用户需求和只读表结构摘要，"
    "选出最相关的源表列表，并可选补充缺失的去重/写入/Join 槽位提示。"
    "你只能输出严格 JSON 对象，禁止输出 Markdown 或解释性长文本；"
    "所有表名与列名必须严格来自输入中的 table_name 与 column_names，禁止编造任何表名或列名；"
    "禁止输出任何密码、连接串、secret_uri 或样本数据。"
)

_JOIN_EXPRESSION_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*$"
)
_VALID_DIRECTIONS: Final[frozenset[str]] = frozenset({"ASC", "DESC"})
_VALID_WRITE_MODES: Final[frozenset[str]] = frozenset({"SHADOW_ATOMIC_SWAP", "APPEND"})


class IntentRecallLlmPayload(BaseModel):
    """LLM 返回的意图召回原始结构（Pydantic 强校验边界）。"""

    model_config = ConfigDict(extra="ignore")

    recalled_source_tables: list[str] = Field(default_factory=list)
    dedup_required: bool | None = None
    dedup_partition_keys: list[str] = Field(default_factory=list)
    dedup_order_by_column: str | None = None
    dedup_order_direction: str | None = None
    write_mode: str | None = None
    join_conditions: list[str | dict[str, Any]] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class IntentRecallResult:
    """经过白名单过滤与降级处理的意图召回结果（仅含基础类型字段）。"""

    recalled_source_tables: tuple[str, ...]
    recalled_slot_hints: dict[str, Any]
    invoked: bool
    provider: str
    fallback_used: bool
    summary: str


def _project_table(profile: ProfileTable) -> dict[str, Any]:
    """最小上下文投影：仅保留 table_name、column_names、primary_keys。"""
    return {
        "table_name": profile.table_name,
        "column_names": list(profile.column_names()),
        "primary_keys": list(profile.primary_keys),
    }


def build_minimal_recall_context(
    *,
    user_request: str,
    source_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable | None = None,
    missing_slots: Sequence[str] = (),
) -> dict[str, Any]:
    """构造仅含最小表结构投影的上下文载荷（严禁样本/PII/凭据）。"""
    payload: dict[str, Any] = {
        "user_request": user_request.strip(),
        "missing_slots": [str(slot) for slot in missing_slots if str(slot).strip()],
        "source_tables": [_project_table(profile) for profile in source_profiles],
    }
    if target_profile is not None:
        payload["target_table"] = _project_table(target_profile)
    return payload


def _resolve_table_name(
    raw_name: str,
    source_profiles: Sequence[ProfileTable],
) -> str | None:
    candidate = raw_name.strip().lower()
    if not candidate:
        return None
    for profile in source_profiles:
        if profile.table_name.lower() == candidate:
            return profile.table_name
    basename_matches = [
        profile.table_name
        for profile in source_profiles
        if profile.basename.lower() == candidate.rsplit(".", 1)[-1]
        and "." not in candidate
    ]
    if len(basename_matches) == 1:
        return basename_matches[0]
    return None


def filter_recalled_source_tables(
    raw_tables: Any,
    source_profiles: Sequence[ProfileTable],
) -> list[str]:
    """按源端元数据白名单过滤召回表名，丢弃任何幻觉表名并规范化大小写。"""
    if not isinstance(raw_tables, Sequence) or isinstance(raw_tables, (str, bytes, bytearray)):
        return []
    filtered: list[str] = []
    for item in raw_tables:
        if not isinstance(item, str):
            continue
        resolved = _resolve_table_name(item, source_profiles)
        if resolved is not None and resolved not in filtered:
            filtered.append(resolved)
    return filtered


def _resolve_column_name(
    raw_column: str,
    profiles: Sequence[ProfileTable],
) -> str | None:
    candidate = raw_column.strip()
    if not candidate:
        return None
    for profile in profiles:
        col = profile.column(candidate)
        if col is not None:
            return col.name
    return None


def _filter_join_conditions(
    raw_joins: Sequence[str | Mapping[str, Any]],
    candidate_profiles: Sequence[ProfileTable],
) -> list[dict[str, Any]]:
    profile_by_name = {profile.table_name: profile for profile in candidate_profiles}
    clauses: list[dict[str, Any]] = []
    for item in raw_joins:
        if isinstance(item, str):
            match = _JOIN_EXPRESSION_RE.match(item)
            if not match:
                continue
            raw_left_table, raw_left_col, raw_right_table, raw_right_col = match.groups()
            raw_join_type = "INNER"
        elif isinstance(item, Mapping):
            raw_left_table = str(item.get("left_table") or "").strip()
            raw_left_col = str(item.get("left_column") or "").strip()
            raw_right_table = str(item.get("right_table") or "").strip()
            raw_right_col = str(item.get("right_column") or "").strip()
            raw_join_type = str(item.get("join_type") or "INNER").strip().upper() or "INNER"
        else:
            continue

        left_table = _resolve_table_name(raw_left_table, candidate_profiles)
        right_table = _resolve_table_name(raw_right_table, candidate_profiles)
        if left_table is None or right_table is None or left_table == right_table:
            continue
        left_col = profile_by_name[left_table].column(raw_left_col)
        right_col = profile_by_name[right_table].column(raw_right_col)
        if left_col is None or right_col is None:
            continue
        if raw_join_type not in {"INNER", "LEFT", "RIGHT", "FULL"}:
            raw_join_type = "INNER"
        clauses.append(
            {
                "left_table": left_table,
                "left_column": left_col.name,
                "right_table": right_table,
                "right_column": right_col.name,
                "join_type": raw_join_type,
                "extra_predicates": [],
            }
        )
    return clauses


def filter_recalled_slot_hints(
    payload: IntentRecallLlmPayload,
    *,
    recalled_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable | None,
) -> dict[str, Any]:
    """按元数据白名单过滤槽位提示，丢弃任何幻觉列名或非法枚举值。"""
    hints: dict[str, Any] = {}
    column_scope: list[ProfileTable] = (
        [target_profile] if target_profile is not None else list(recalled_profiles)
    )

    if isinstance(payload.dedup_required, bool):
        hints["dedup_required"] = payload.dedup_required

    partition_keys: list[str] = []
    for raw_key in payload.dedup_partition_keys:
        if not isinstance(raw_key, str):
            continue
        resolved = _resolve_column_name(raw_key, column_scope)
        if resolved is not None and resolved not in partition_keys:
            partition_keys.append(resolved)
    if partition_keys:
        hints["dedup_partition_keys"] = partition_keys

    if isinstance(payload.dedup_order_by_column, str) and payload.dedup_order_by_column.strip():
        resolved_order = _resolve_column_name(payload.dedup_order_by_column, column_scope)
        if resolved_order is not None:
            hints["dedup_order_by_column"] = resolved_order

    if isinstance(payload.dedup_order_direction, str):
        direction = payload.dedup_order_direction.strip().upper()
        if direction in _VALID_DIRECTIONS:
            hints["dedup_order_direction"] = direction

    if isinstance(payload.write_mode, str):
        mode = payload.write_mode.strip().upper()
        if mode in _VALID_WRITE_MODES:
            hints["write_mode"] = mode

    if payload.join_conditions and len(recalled_profiles) > 1:
        joins = _filter_join_conditions(payload.join_conditions, recalled_profiles)
        if joins:
            hints["join_conditions"] = joins

    return hints


class IntentRecallSpecialist:
    """多源表召回与缺失槽位澄清子智能体。"""

    async def recall(
        self,
        *,
        client: StructuredLlmClient,
        user_request: str,
        source_profiles: Sequence[ProfileTable],
        target_profile: ProfileTable | None = None,
        missing_slots: Sequence[str] = (),
    ) -> IntentRecallResult:
        """调用受管 LLM 召回候选源表与槽位提示；失败或全幻觉时安全降级。"""
        context = build_minimal_recall_context(
            user_request=user_request,
            source_profiles=source_profiles,
            target_profile=target_profile,
            missing_slots=missing_slots,
        )
        user_prompt = json.dumps(context, ensure_ascii=False, sort_keys=True)
        schema = IntentRecallLlmPayload.model_json_schema()

        try:
            with bind_observability_context(llm_role=SpecialistRole.INTENT_RECALL.value):
                raw_output = await client.complete_json(
                    system_prompt=_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    schema=schema,
                )
            parsed = IntentRecallLlmPayload.model_validate(raw_output)
        except (
            LlmProviderError,
            ValidationError,
            TimeoutError,
            TypeError,
            ValueError,
            OSError,
            RuntimeError,
        ) as exc:
            return IntentRecallResult(
                recalled_source_tables=(),
                recalled_slot_hints={},
                invoked=True,
                provider="DETERMINISTIC",
                fallback_used=True,
                summary=f"意图召回专家调用失败（{type(exc).__name__}），已回退确定性正则",
            )

        recalled_tables = filter_recalled_source_tables(
            parsed.recalled_source_tables,
            source_profiles,
        )
        recalled_profile_scope = [
            profile for profile in source_profiles if profile.table_name in recalled_tables
        ] or list(source_profiles)
        slot_hints = filter_recalled_slot_hints(
            parsed,
            recalled_profiles=recalled_profile_scope,
            target_profile=target_profile,
        )

        raw_table_count = len(parsed.recalled_source_tables)
        all_tables_hallucinated = raw_table_count > 0 and not recalled_tables
        if all_tables_hallucinated and not slot_hints:
            return IntentRecallResult(
                recalled_source_tables=(),
                recalled_slot_hints={},
                invoked=True,
                provider="DETERMINISTIC",
                fallback_used=True,
                summary="意图召回输出均未命中元数据白名单，已安全回退确定性正则",
            )

        dropped_count = raw_table_count - len(recalled_tables)
        summary = (
            f"意图召回完成：筛选 {len(recalled_tables)}/{len(source_profiles)} 张源表"
            f"，提取槽位提示 {len(slot_hints)} 项"
        )
        if dropped_count > 0:
            summary = f"{summary}（已过滤 {dropped_count} 项非白名单表名）"
        return IntentRecallResult(
            recalled_source_tables=tuple(recalled_tables),
            recalled_slot_hints=slot_hints,
            invoked=True,
            provider=type(client).__name__,
            fallback_used=False,
            summary=summary,
        )
