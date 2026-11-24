"""意图解析与缺参中断节点。

该节点把数据工程师的自然语言需求转换为确定性槽位（源表、目标表、去重键、排序键、
写入模式、Join 条件），并在槽位缺失时通过 LangGraph ``interrupt()`` 挂起状态机，
等待前端表单补充后从 PostgreSQL Checkpoint 精确恢复。

解析规则（确定性，不依赖 LLM）：

- 表名识别：请求文本中出现元数据快照的 ``schema.table`` 或裸表名即视为已选择；
- 去重意图：出现“去重 / dedup / 取最新 / 最新一条 / 主键去重”或多源表 Join 时触发；
- 去重键：支持“按 order_id 去重”“按 a, b 分组”“group by / partition by”；
- 排序键：支持“按 updated_at 取最新”“order by updated_at desc”；
- 缺失槽位：源表不明确、目标表不明确、多源表无法推导 Join、多表去重缺少排序键时，
  构造结构化 ``clarification_request`` 并 ``interrupt``。

恢复值既可以是平铺的 ``{slot: value}``，也可以是 ``{"answers": {slot: value}}``。
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from langgraph.types import interrupt

from app.core.crypto_canonical import compute_sha256_hex
from app.langgraph_agent.llm_provider import (
    ProfileTable,
    build_profile_table,
    build_profile_tables,
    detect_dedup_intent,
    infer_join_clauses,
)
from app.langgraph_agent.state import EtlGraphState
from app.models.enums import ConversationWorkflowStatusEnum

__all__ = [
    "IntentExtraction",
    "build_clarification_request",
    "extract_intent",
    "intent_parser_node",
]

_PARTITION_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"(?:按|以)\s*([A-Za-z_][A-Za-z0-9_]*(?:\s*[,，、]\s*[A-Za-z_][A-Za-z0-9_]*)*)"
        r"\s*(?:字段|列)?\s*(?:去重|分组|聚合)"
    ),
    re.compile(
        r"(?:group\s+by|partition\s+by|distinct\s+on)\s+"
        r"([A-Za-z_][A-Za-z0-9_]*(?:\s*[,，]\s*[A-Za-z_][A-Za-z0-9_]*)*)",
        re.IGNORECASE,
    ),
)
_ORDER_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"(?:按|以)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:字段|列)?\s*"
        r"(?:取最新|最新|降序|倒序|排序)"
    ),
    re.compile(
        r"order\s+by\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(asc|desc))?",
        re.IGNORECASE,
    ),
)
_DESC_DIRECTION = re.compile(r"(desc|降序|倒序|最新)", re.IGNORECASE)
_ASC_DIRECTION = re.compile(r"(asc|升序)", re.IGNORECASE)
_JOIN_EXPRESSION_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*$"
)
_TIMESTAMP_HINTS: Final[tuple[str, ...]] = (
    "updated_at",
    "updated_time",
    "last_modified",
    "modified_at",
    "created_at",
    "log_ts",
    "event_time",
)


@dataclass(frozen=True, slots=True)
class IntentExtraction:
    """一次确定性的意图解析结果。"""

    source_tables: tuple[str, ...]
    target_table: str | None
    dedup_required: bool
    dedup_partition_keys: tuple[str, ...]
    dedup_order_by_column: str | None
    dedup_order_direction: str
    write_mode: str
    join_conditions: tuple[dict[str, Any], ...]
    questions: tuple[dict[str, Any], ...]
    missing_slots: tuple[str, ...]
    intent_summary: str


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in re.split(r"[,，、\s]+", value) if item.strip()]
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()]


def _mentioned(request: str, table_name: str) -> bool:
    lowered = request.lower()
    candidate = table_name.lower()
    if candidate and candidate in lowered:
        return True
    basename = candidate.rsplit(".", 1)[-1]
    return bool(
        re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(basename)}(?![A-Za-z0-9_])",
            lowered,
        )
    )


def _table_matches(left: str, right: str) -> bool:
    left_lowered = left.strip().lower()
    right_lowered = right.strip().lower()
    if left_lowered == right_lowered:
        return True
    return left_lowered.rsplit(".", 1)[-1] == right_lowered.rsplit(".", 1)[-1]


def _resolve_target_columns(
    target_profile: ProfileTable | None,
    raw_values: Sequence[str],
) -> list[str]:
    if target_profile is None:
        return [value for value in raw_values if value]
    resolved: list[str] = []
    for raw_value in raw_values:
        column = target_profile.column(raw_value)
        if column is not None and column.name not in resolved:
            resolved.append(column.name)
    return resolved


def _parse_partition_keys(request: str) -> list[str]:
    for pattern in _PARTITION_PATTERNS:
        match = pattern.search(request)
        if match:
            return _as_list(match.group(1))
    return []


def _parse_order_column(request: str) -> str | None:
    for pattern in _ORDER_PATTERNS:
        match = pattern.search(request)
        if match:
            return match.group(1).strip()
    return None


def _parse_direction(request: str, answers: Mapping[str, Any]) -> str:
    explicit = _text(answers.get("dedup_order_direction")).upper()
    if explicit in {"ASC", "DESC"}:
        return explicit
    if _DESC_DIRECTION.search(request):
        return "DESC"
    if _ASC_DIRECTION.search(request):
        return "ASC"
    return "DESC"


def _coerce_join_conditions(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, Mapping):
        raw = [raw]
    if isinstance(raw, str):
        clause = _parse_join_expression(raw)
        return [clause] if clause else []
    if not isinstance(raw, Sequence):
        return []
    clauses: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, Mapping):
            clause = {
                "left_table": _text(item.get("left_table")),
                "left_column": _text(item.get("left_column")),
                "right_table": _text(item.get("right_table")),
                "right_column": _text(item.get("right_column")),
                "join_type": _text(item.get("join_type")).upper() or "INNER",
                "extra_predicates": list(item.get("extra_predicates") or []),
            }
            if all(
                clause[key] for key in ("left_table", "left_column", "right_table", "right_column")
            ):
                clauses.append(clause)
        elif isinstance(item, str):
            clause = _parse_join_expression(item)
            if clause:
                clauses.append(clause)
    return clauses


def _parse_join_expression(expression: str) -> dict[str, Any] | None:
    match = _JOIN_EXPRESSION_RE.match(expression)
    if not match:
        return None
    return {
        "left_table": match.group(1),
        "left_column": match.group(2),
        "right_table": match.group(3),
        "right_column": match.group(4),
        "join_type": "INNER",
        "extra_predicates": [],
    }


def _order_column_candidates(target_profile: ProfileTable | None) -> list[str]:
    if target_profile is None:
        return []
    names = [column.name for column in target_profile.columns]
    candidates: list[str] = []
    for hint in _TIMESTAMP_HINTS:
        for name in names:
            if name.lower() == hint and name not in candidates:
                candidates.append(name)
    for primary_key in target_profile.primary_keys:
        column = target_profile.column(primary_key)
        if column is not None and column.name not in candidates:
            candidates.append(column.name)
    for name in names:
        if name not in candidates:
            candidates.append(name)
    return candidates[:8]


def _join_candidates(source_profiles: Sequence[ProfileTable]) -> list[str]:
    candidates: list[str] = []
    if len(source_profiles) < 2:
        return candidates
    for profile in source_profiles[1:]:
        for column in profile.columns:
            if not column.name.lower().endswith("_id"):
                continue
            for previous in source_profiles:
                if previous is profile:
                    continue
                for primary_key in previous.primary_keys:
                    expression = (
                        f"{previous.table_name}.{primary_key}={profile.table_name}.{column.name}"
                    )
                    if expression not in candidates:
                        candidates.append(expression)
    return candidates[:8]


def _question(
    slot: str,
    prompt: str,
    *,
    kind: str,
    options: Sequence[str],
    required: bool = True,
) -> dict[str, Any]:
    return {
        "question_id": f"q_{slot}",
        "slot": slot,
        "prompt": prompt,
        "kind": kind,
        "options": list(options),
        "required": required,
    }


def extract_intent(
    user_request: str,
    source_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable | None,
    answers: Mapping[str, Any],
) -> IntentExtraction:
    """把自然语言 + 已有回答解析为确定性槽位；缺失槽位生成结构化提问。"""
    request = _text(user_request)
    if not request:
        raise ValueError("user_request 不能为空")
    answers = dict(answers or {})
    questions: list[dict[str, Any]] = []
    missing_slots: list[str] = []

    # ---- 源表 ----
    raw_sources = answers.get("source_tables")
    source_tables: list[str] = []
    if raw_sources is not None:
        requested = _as_list(raw_sources)
        source_tables = [
            profile.table_name
            for profile in source_profiles
            if any(_table_matches(profile.table_name, item) for item in requested)
        ]
    else:
        source_tables = [
            profile.table_name
            for profile in source_profiles
            if _mentioned(request, profile.table_name)
        ]
    if not source_tables and raw_sources is None and len(source_profiles) == 1:
        source_tables = [source_profiles[0].table_name]
    if not source_tables:
        missing_slots.append("source_tables")
        questions.append(
            _question(
                "source_tables",
                "请指定需要同步的源表（多个表用逗号分隔）",
                kind="TEXT",
                options=[profile.table_name for profile in source_profiles],
            )
        )

    selected_profiles = [
        profile for profile in source_profiles if profile.table_name in source_tables
    ]

    # ---- 目标表 ----
    target_table = target_profile.table_name if target_profile is not None else None
    if target_profile is not None:
        answer_target = _text(answers.get("target_table"))
        if answer_target and not _table_matches(answer_target, target_table or ""):
            questions.append(
                _question(
                    "target_table",
                    "请确认目标表（当前元数据快照只包含一个候选目标表）",
                    kind="SINGLE_SELECT",
                    options=[target_profile.table_name],
                )
            )
            missing_slots.append("target_table")
            target_table = None
    else:
        target_table = _text(answers.get("target_table")) or None
        if not target_table:
            missing_slots.append("target_table")
            questions.append(
                _question(
                    "target_table",
                    "请指定目标表（schema.table）",
                    kind="TEXT",
                    options=[],
                )
            )

    # ---- 去重策略 ----
    dedup_required = (
        len(source_tables) > 1
        or detect_dedup_intent(request)
        or bool(answers.get("dedup_required"))
    )
    raw_partition_keys = answers.get("dedup_partition_keys")
    partition_keys = (
        _as_list(raw_partition_keys)
        if raw_partition_keys is not None
        else _parse_partition_keys(request)
    )
    partition_keys = _resolve_target_columns(target_profile, partition_keys)
    if dedup_required and not partition_keys and target_profile is not None:
        partition_keys = list(target_profile.primary_keys)
    if dedup_required and not partition_keys:
        missing_slots.append("dedup_partition_keys")
        questions.append(
            _question(
                "dedup_partition_keys",
                "请指定主键去重的分区键（多个列用逗号分隔）",
                kind="TEXT",
                options=_order_column_candidates(target_profile),
            )
        )

    raw_order_column = _text(answers.get("dedup_order_by_column"))
    order_candidates = _order_column_candidates(target_profile)
    order_column = raw_order_column or _parse_order_column(request) or ""
    if order_column:
        resolved_order = (
            target_profile.column(order_column).name
            if target_profile is not None and target_profile.column(order_column) is not None
            else order_column
        )
        order_column = resolved_order
    if dedup_required and not order_column:
        missing_slots.append("dedup_order_by_column")
        questions.append(
            _question(
                "dedup_order_by_column",
                "请指定去重排序键（例如按 updated_at 取最新一条）",
                kind="SINGLE_SELECT" if order_candidates else "TEXT",
                options=order_candidates,
            )
        )
        order_column = None

    direction = _parse_direction(request, answers)

    # ---- Join ----
    raw_join_conditions = answers.get("join_conditions")
    if raw_join_conditions is not None:
        join_conditions = _coerce_join_conditions(raw_join_conditions)
    else:
        join_conditions = infer_join_clauses(selected_profiles)
    if len(source_tables) > 1 and len(join_conditions) != len(source_tables) - 1:
        missing_slots.append("join_conditions")
        questions.append(
            _question(
                "join_conditions",
                "请指定多表 Join 条件（格式：schema.table.col=schema.table.col）",
                kind="TEXT",
                options=_join_candidates(selected_profiles),
            )
        )
        join_conditions = []

    # ---- 写入模式 ----
    write_mode = _text(answers.get("write_mode")).upper()
    if write_mode not in {"SHADOW_ATOMIC_SWAP", "APPEND"}:
        write_mode = (
            "APPEND"
            if re.search(r"(追加|append)", request, re.IGNORECASE)
            else ("SHADOW_ATOMIC_SWAP")
        )

    summary = (
        f"同步 {', '.join(source_tables) or '未指定源表'} → "
        f"{target_table or '未指定目标表'}；"
        f"去重键={','.join(partition_keys) or '-'}；"
        f"排序={order_column or '-'} {direction}；写入模式={write_mode}"
    )
    return IntentExtraction(
        source_tables=tuple(source_tables),
        target_table=target_table,
        dedup_required=dedup_required,
        dedup_partition_keys=tuple(partition_keys),
        dedup_order_by_column=order_column,
        dedup_order_direction=direction,
        write_mode=write_mode,
        join_conditions=tuple(join_conditions),
        questions=tuple(questions),
        missing_slots=tuple(missing_slots),
        intent_summary=summary,
    )


def build_clarification_request(
    extraction: IntentExtraction,
    user_request: str,
) -> dict[str, Any]:
    """构造确定性的澄清请求（request_id 由问题槽位哈希得到，恢复重放稳定）。"""
    slots = [question["slot"] for question in extraction.questions]
    digest = compute_sha256_hex({"user_request": user_request, "slots": slots})[:16]
    return {
        "request_id": f"clarify-{digest}",
        "reason": "MISSING_SLOTS",
        "questions": list(extraction.questions),
        "gate_errors": [],
    }


def _coerce_resume_answers(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    nested = value.get("answers")
    source = nested if isinstance(nested, Mapping) else value
    coerced: dict[str, Any] = {}
    for key, raw in source.items():
        key_text = str(key)
        if key_text in {"source_tables", "dedup_partition_keys"}:
            items = _as_list(raw)
            if items:
                coerced[key_text] = items
        elif key_text in {
            "dedup_order_by_column",
            "dedup_order_direction",
            "target_table",
            "write_mode",
        }:
            text = _text(raw)
            if text:
                coerced[key_text] = text
        elif key_text == "join_conditions":
            clauses = _coerce_join_conditions(raw)
            if clauses:
                coerced[key_text] = clauses
        elif key_text == "dedup_required":
            coerced[key_text] = bool(raw)
        else:
            coerced[key_text] = raw
    return coerced


def _resolve_recalled_source_tables(
    source_profiles: Sequence[ProfileTable],
    recalled_tables: Any,
) -> list[str]:
    """对 state.recalled_source_tables 做二次元数据白名单校验。"""
    if not isinstance(recalled_tables, Sequence) or isinstance(recalled_tables, (str, bytes)):
        return []
    resolved: list[str] = []
    for item in recalled_tables:
        if not isinstance(item, str) or not item.strip():
            continue
        candidate = item.strip().lower()
        exact = [p.table_name for p in source_profiles if p.table_name.lower() == candidate]
        if exact:
            if exact[0] not in resolved:
                resolved.append(exact[0])
            continue
        if "." not in candidate:
            by_base = [p.table_name for p in source_profiles if p.basename.lower() == candidate]
            if len(by_base) == 1 and by_base[0] not in resolved:
                resolved.append(by_base[0])
    return resolved


def _filter_join_hint(
    raw_joins: Any,
    selected_profiles: Sequence[ProfileTable],
) -> list[dict[str, Any]]:
    profile_by_name = {profile.table_name: profile for profile in selected_profiles}
    clauses = _coerce_join_conditions(raw_joins)
    valid: list[dict[str, Any]] = []
    for clause in clauses:
        left_candidates = [
            p.table_name
            for p in selected_profiles
            if _table_matches(p.table_name, clause["left_table"])
        ]
        right_candidates = [
            p.table_name
            for p in selected_profiles
            if _table_matches(p.table_name, clause["right_table"])
        ]
        if len(left_candidates) != 1 or len(right_candidates) != 1:
            continue
        left_table = left_candidates[0]
        right_table = right_candidates[0]
        if left_table == right_table:
            continue
        left_col = profile_by_name[left_table].column(clause["left_column"])
        right_col = profile_by_name[right_table].column(clause["right_column"])
        if left_col is None or right_col is None:
            continue
        valid.append(
            {
                "left_table": left_table,
                "left_column": left_col.name,
                "right_table": right_table,
                "right_column": right_col.name,
                "join_type": clause["join_type"]
                if clause["join_type"] in {"INNER", "LEFT", "RIGHT", "FULL"}
                else "INNER",
                "extra_predicates": [],
            }
        )
    return valid


def _merge_recalled_context(
    *,
    user_request: str,
    source_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable | None,
    base_answers: Mapping[str, Any],
    recalled_source_tables: Any,
    recalled_slot_hints: Any,
) -> dict[str, Any]:
    """按“显式回答 > 确定性正则 > 召回建议（白名单校验）”合并前置召回结果。"""
    merged = dict(base_answers)

    if "source_tables" not in merged:
        recalled_valid = _resolve_recalled_source_tables(source_profiles, recalled_source_tables)
        if recalled_valid:
            regex_mentioned = [
                profile.table_name
                for profile in source_profiles
                if _mentioned(user_request, profile.table_name)
            ]
            combined = list(regex_mentioned)
            for table_name in recalled_valid:
                if table_name not in combined:
                    combined.append(table_name)
            if combined:
                merged["source_tables"] = combined

    if not isinstance(recalled_slot_hints, Mapping) or not recalled_slot_hints:
        return merged

    selected_names = _as_list(merged.get("source_tables"))
    selected_profiles = (
        [
            profile
            for profile in source_profiles
            if any(_table_matches(profile.table_name, name) for name in selected_names)
        ]
        if selected_names
        else [
            profile
            for profile in source_profiles
            if _mentioned(user_request, profile.table_name)
        ]
    )

    if (
        "dedup_required" not in merged
        and not detect_dedup_intent(user_request)
        and isinstance(recalled_slot_hints.get("dedup_required"), bool)
        and recalled_slot_hints["dedup_required"]
    ):
        merged["dedup_required"] = True

    if (
        "dedup_partition_keys" not in merged
        and not _parse_partition_keys(user_request)
        and (target_profile is None or not target_profile.primary_keys)
    ):
        raw_keys = _as_list(recalled_slot_hints.get("dedup_partition_keys"))
        if target_profile is not None:
            valid_keys = _resolve_target_columns(target_profile, raw_keys)
        else:
            valid_keys = []
            for key in raw_keys:
                for profile in selected_profiles or source_profiles:
                    col = profile.column(key)
                    if col is not None and col.name not in valid_keys:
                        valid_keys.append(col.name)
                        break
        if valid_keys:
            merged["dedup_partition_keys"] = valid_keys

    if "dedup_order_by_column" not in merged and _parse_order_column(user_request) is None:
        raw_order = _text(recalled_slot_hints.get("dedup_order_by_column"))
        if raw_order:
            resolved_order: str | None = None
            if target_profile is not None:
                col = target_profile.column(raw_order)
                if col is not None:
                    resolved_order = col.name
            else:
                for profile in selected_profiles or source_profiles:
                    col = profile.column(raw_order)
                    if col is not None:
                        resolved_order = col.name
                        break
            if resolved_order is not None:
                merged["dedup_order_by_column"] = resolved_order

    if (
        "dedup_order_direction" not in merged
        and not _DESC_DIRECTION.search(user_request)
        and not _ASC_DIRECTION.search(user_request)
    ):
        direction = _text(recalled_slot_hints.get("dedup_order_direction")).upper()
        if direction in {"ASC", "DESC"}:
            merged["dedup_order_direction"] = direction

    if "write_mode" not in merged and not re.search(r"(追加|append)", user_request, re.IGNORECASE):
        mode = _text(recalled_slot_hints.get("write_mode")).upper()
        if mode in {"SHADOW_ATOMIC_SWAP", "APPEND"}:
            merged["write_mode"] = mode

    if (
        "join_conditions" not in merged
        and len(selected_profiles) > 1
        and not infer_join_clauses(selected_profiles)
    ):
        valid_joins = _filter_join_hint(
            recalled_slot_hints.get("join_conditions"),
            selected_profiles,
        )
        if len(valid_joins) == len(selected_profiles) - 1:
            merged["join_conditions"] = valid_joins

    return merged


async def intent_parser_node(state: EtlGraphState) -> dict[str, Any]:
    """LangGraph 节点：解析意图，缺参时 ``interrupt`` 并以回答从断点继续。"""
    user_request = _text(state.get("user_request"))
    if not user_request:
        raise ValueError("user_request 不能为空")

    source_profiles = build_profile_tables(state.get("source_profile_snapshot") or [])
    target_snapshot = state.get("target_profile_snapshot") or None
    target_profile = (
        build_profile_table(target_snapshot)
        if isinstance(target_snapshot, Mapping) and target_snapshot
        else None
    )
    answers = _merge_recalled_context(
        user_request=user_request,
        source_profiles=source_profiles,
        target_profile=target_profile,
        base_answers=dict(state.get("clarification_answers") or {}),
        recalled_source_tables=state.get("recalled_source_tables"),
        recalled_slot_hints=state.get("recalled_slot_hints"),
    )

    while True:
        extraction = extract_intent(
            user_request,
            source_profiles,
            target_profile,
            answers,
        )
        if not extraction.questions:
            break
        resume_value = interrupt(build_clarification_request(extraction, user_request))
        merged = _coerce_resume_answers(resume_value)
        if not merged:
            # 空回答视为未提供信息：再次挂起等待有效表单（不会忙等，interrupt 已暂停）
            continue
        answers.update(merged)

    resolved_answers = {
        **answers,
        "source_tables": list(extraction.source_tables),
        "target_table": extraction.target_table,
        "dedup_required": extraction.dedup_required,
        "dedup_partition_keys": list(extraction.dedup_partition_keys),
        "dedup_order_by_column": extraction.dedup_order_by_column,
        "dedup_order_direction": extraction.dedup_order_direction,
        "join_conditions": list(extraction.join_conditions),
        "write_mode": extraction.write_mode,
    }
    return {
        "source_tables": list(extraction.source_tables),
        "intent_summary": extraction.intent_summary,
        "missing_slots": [],
        "clarification_questions": [],
        "clarification_request": None,
        "clarification_answers": resolved_answers,
        "workflow_status": ConversationWorkflowStatusEnum.RUNNING.value,
        "messages": [
            {
                "role": "ASSISTANT",
                "content": f"意图解析完成：{extraction.intent_summary}",
            }
        ],
    }
