"""有限自动修复节点（最多 3 次迭代）。

修复策略完全确定性、可解释：

- ``ERR_TYPE_MISMATCH`` / ``ERR_CAST_TYPE_INCOMPATIBLE``：依据目标端元数据快照，为对应字段
  补上显式 ``cast_to``；
- ``ERR_MISSING_PRIMARY_KEY_DEDUP``：依据目标主键与排序键候选重建 ``dedup_strategy``；
- HOCON 结构 / 视图串联 / 去重 SQL / 质量规则绑定类问题：用修正后的计划重新编译即可修复；
- 元数据缺失、字段不存在、明文凭据（P0）等**不可自动修复**的问题保持现状，由
  ``route_after_gate`` 转入人工确认节点。

节点只返回状态增量，不修改磁盘或数据库；每次修复都会写入 ``repair_history`` 供审计。
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

from pydantic import ValidationError

from app.langgraph_agent.llm_provider import (
    LlmProviderError,
    LlmRouter,
    ProfileTable,
    SpecialistRole,
    build_profile_table,
    select_order_column,
)
from app.langgraph_agent.nodes.deterministic_gate import GateIssueCode, GateSeverity
from app.langgraph_agent.specialists.repair_specialist import (
    SPECIALIST_REPAIRABLE_CODES,
    SqlRepairError,
    SqlRepairSpecialist,
)
from app.langgraph_agent.state import MAX_REPAIR_ITERATIONS, EtlGraphState, SpecialistTraceEntry
from app.models.enums import ConversationWorkflowStatusEnum
from app.schemas.etl_plan import (
    EtlPlan,
    HoconCompilationError,
    QualityContract,
    compile_etl_plan_to_seatunnel_hocon,
)

__all__ = ["auto_repair_node"]

DatasourceResolver = Callable[[str], Any]

_SAFE_CAST_TYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z][A-Za-z0-9_ ]*(\(\s*\d{1,4}(\s*,\s*\d{1,4})?\s*\))?$"
)
_TYPE_REPAIR_CODES: Final[frozenset[str]] = frozenset(
    {
        GateIssueCode.ERR_TYPE_MISMATCH.value,
        GateIssueCode.ERR_CAST_TYPE_INCOMPATIBLE.value,
    }
)
_DEDUP_CODES: Final[frozenset[str]] = frozenset(
    {
        GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP.value,
        GateIssueCode.ERR_DEDUP_SQL_MISMATCH.value,
        GateIssueCode.ERR_UNEXPECTED_DEDUP_SQL.value,
        GateIssueCode.ERR_DEDUP_FILTER_MISSING.value,
    }
)
_RECOMPILE_CODES: Final[frozenset[str]] = frozenset(
    {
        GateIssueCode.ERR_HOCON_PARSE_ERROR.value,
        GateIssueCode.ERR_HOCON_BLOCK_PARSE_ERROR.value,
        GateIssueCode.ERR_HOCON_SECTION_MISSING.value,
        GateIssueCode.ERR_HOCON_SOURCE_COUNT_MISMATCH.value,
        GateIssueCode.ERR_HOCON_TRANSFORM_VIEWS_MISSING.value,
        GateIssueCode.ERR_HOCON_VIEW_WIRING.value,
        GateIssueCode.ERR_HOCON_SINK_TARGET_MISMATCH.value,
        GateIssueCode.ERR_QUALITY_RULE_MISSING_IN_HOCON.value,
        GateIssueCode.ERR_VALID_VIEW_COLUMNS_MISMATCH.value,
        GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISSING.value,
        GateIssueCode.ERR_DEDUP_SQL_MISMATCH.value,
        GateIssueCode.ERR_UNEXPECTED_DEDUP_SQL.value,
        GateIssueCode.ERR_DEDUP_FILTER_MISSING.value,
    }
)
#: 仅靠重编译即可确定性修复的纯结构错误码；严禁掩盖白名单内的语义修复错误。
_PURE_RECOMPILE_CODES: Final[frozenset[str]] = _RECOMPILE_CODES - SPECIALIST_REPAIRABLE_CODES


def _error_codes(state: EtlGraphState) -> set[str]:
    return {
        str(error.get("code"))
        for error in (state.get("gate_validation_errors") or [])
        if isinstance(error, Mapping)
    }


def _plan_dict(state: EtlGraphState) -> dict[str, Any]:
    raw = state.get("candidate_etl_plan")
    if not isinstance(raw, Mapping):
        raise ValueError("candidate_etl_plan 缺失")
    return copy.deepcopy(dict(raw))


def _quality_dict(state: EtlGraphState) -> dict[str, Any]:
    raw = state.get("candidate_quality_contract")
    if not isinstance(raw, Mapping):
        raise ValueError("candidate_quality_contract 缺失")
    return copy.deepcopy(dict(raw))


def _target_profile(state: EtlGraphState) -> ProfileTable | None:
    snapshot = state.get("target_profile_snapshot")
    if not isinstance(snapshot, Mapping) or not snapshot:
        return None
    try:
        return build_profile_table(snapshot)
    except (TypeError, ValueError):
        return None


def _repair_field_types(
    plan_dict: dict[str, Any],
    target: ProfileTable,
    errors: Sequence[Mapping[str, Any]],
    changes: list[dict[str, Any]],
) -> bool:
    changed = False
    mappings = plan_dict.get("field_mappings")
    if not isinstance(mappings, list):
        return False
    for error in errors:
        if str(error.get("code")) not in _TYPE_REPAIR_CODES:
            continue
        location = str(error.get("location") or "")
        prefix = "field_mappings."
        if not location.startswith(prefix):
            continue
        target_name = location[len(prefix) :]
        target_column = target.column(target_name)
        if target_column is None:
            continue
        cast_type = target_column.data_type.strip()
        if not cast_type or not _SAFE_CAST_TYPE_RE.fullmatch(cast_type):
            continue
        for mapping in mappings:
            if not isinstance(mapping, dict):
                continue
            if str(mapping.get("target_column")) != target_name:
                continue
            if mapping.get("cast_to") == cast_type:
                break
            mapping["cast_to"] = cast_type
            changes.append(
                {
                    "code": str(error.get("code")),
                    "target_column": target_name,
                    "action": f"cast_to={cast_type}",
                }
            )
            changed = True
            break
    return changed


def _repair_dedup(
    plan_dict: dict[str, Any],
    target: ProfileTable,
    codes: set[str],
    changes: list[dict[str, Any]],
) -> bool:
    if not codes & _DEDUP_CODES:
        return False
    mappings = plan_dict.get("field_mappings")
    if not isinstance(mappings, list):
        return False
    mapped_targets = {
        str(mapping.get("target_column")).lower()
        for mapping in mappings
        if isinstance(mapping, Mapping)
    }
    plan_primary_keys = [
        str(key)
        for key in (plan_dict.get("primary_keys") or [])
        if str(key).lower() in mapped_targets
    ]
    target_primary_keys = [key for key in target.primary_keys if key.lower() in mapped_targets]
    partition_keys = plan_primary_keys or target_primary_keys
    order_column = select_order_column(target, mappings)
    current = plan_dict.get("dedup_strategy")
    if not partition_keys or not order_column:
        return False
    desired = {
        "partition_keys": partition_keys,
        "order_by_column": order_column,
        "order_direction": (
            str(current.get("order_direction")).upper()
            if isinstance(current, Mapping) and current.get("order_direction")
            else "DESC"
        ),
    }
    if desired["order_direction"] not in {"ASC", "DESC"}:
        desired["order_direction"] = "DESC"
    if current == desired:
        return False
    plan_dict["dedup_strategy"] = desired
    changes.append(
        {
            "code": GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP.value,
            "target_column": None,
            "action": (
                f"dedup_strategy(partition={partition_keys}, "
                f"order_by={order_column} {desired['order_direction']})"
            ),
        }
    )
    return True


def _compile(
    plan: EtlPlan,
    quality: QualityContract,
    state: EtlGraphState,
    resolver: DatasourceResolver,
) -> str:
    source_id = state.get("source_datasource_id")
    target_id = state.get("target_datasource_id")
    if not isinstance(source_id, str) or not isinstance(target_id, str):
        raise ValueError("数据源 ID 缺失")
    source_datasource = resolver(source_id)
    target_datasource = resolver(target_id)
    if source_datasource is None or target_datasource is None:
        raise ValueError("数据源解析失败")
    return compile_etl_plan_to_seatunnel_hocon(
        plan,
        quality,
        source_datasource,
        target_datasource,
    )


def _compute_remaining_errors(
    errors: Sequence[Mapping[str, Any]],
    changes: Sequence[Mapping[str, Any]],
    *,
    dedup_repaired: bool,
) -> list[dict[str, Any]]:
    """计算确定性规则与纯结构重编译未覆盖的剩余门禁错误。"""
    repaired_type_pairs = {
        (str(change.get("code") or ""), f"field_mappings.{change['target_column']}")
        for change in changes
        if change.get("target_column") and str(change.get("code") or "") in _TYPE_REPAIR_CODES
    }
    remaining: list[dict[str, Any]] = []
    for error in errors:
        code = str(error.get("code") or "")
        location = str(error.get("location") or "")
        if (code, location) in repaired_type_pairs:
            continue
        if dedup_repaired and code in _DEDUP_CODES:
            continue
        if code in _PURE_RECOMPILE_CODES:
            continue
        remaining.append(dict(error))
    return remaining


def _make_trace_entry(
    *,
    invoked: bool,
    provider: str,
    fallback_used: bool,
    summary: str,
) -> SpecialistTraceEntry:
    # 严格写入纯内置基础类型（str/bool），禁止把 StrEnum 实例写入 Checkpoint。
    return {
        "role": str(SpecialistRole.SQL_REPAIR.value),
        "invoked": bool(invoked),
        "provider": str(provider),
        "fallback_used": bool(fallback_used),
        "summary": str(summary),
    }


def _no_progress_response(
    *,
    next_count: int,
    codes: set[str],
    changes: list[dict[str, Any]],
    repair_mode: str,
    trace_entry: SpecialistTraceEntry,
) -> dict[str, Any]:
    history_entry = {
        "iteration": next_count,
        "applied": False,
        "gate_error_codes": sorted(codes),
        "changes": changes,
        "reason": "AUTO_REPAIR_NO_PROGRESS",
        "repair_mode": repair_mode,
    }
    return {
        "repair_iteration_count": max(next_count, MAX_REPAIR_ITERATIONS),
        "repair_history": [history_entry],
        "specialist_trace": [trace_entry],
        "last_error": "AUTO_REPAIR_NO_PROGRESS",
        "workflow_status": ConversationWorkflowStatusEnum.RUNNING.value,
        "messages": [
            {
                "role": "SYSTEM",
                "content": (
                    f"自动修复第 {next_count} 次未取得可验证进展，剩余错误：{sorted(codes)}"
                ),
            }
        ],
    }


async def auto_repair_node(
    state: EtlGraphState,
    *,
    datasource_resolver: DatasourceResolver,
    llm_router: LlmRouter | None = None,
) -> dict[str, Any]:
    """LangGraph 节点：确定性优先 + 局部 SQL 专家定向修复，并重新编译 HOCON。"""
    current_count = int(state.get("repair_iteration_count") or 0)
    next_count = current_count + 1
    codes = _error_codes(state)
    errors = [
        error for error in (state.get("gate_validation_errors") or []) if isinstance(error, Mapping)
    ]
    has_p0 = any(error.get("severity") == GateSeverity.P0_BLOCKED.value for error in errors)

    if has_p0:
        return _no_progress_response(
            next_count=next_count,
            codes=codes,
            changes=[],
            repair_mode="DETERMINISTIC",
            trace_entry=_make_trace_entry(
                invoked=False,
                provider="DETERMINISTIC",
                fallback_used=False,
                summary="检测到 P0 阻断错误，禁止自动修复与调用 SQL 修复专家",
            ),
        )

    if current_count >= MAX_REPAIR_ITERATIONS:
        return _no_progress_response(
            next_count=next_count,
            codes=codes,
            changes=[],
            repair_mode="DETERMINISTIC",
            trace_entry=_make_trace_entry(
                invoked=False,
                provider="DETERMINISTIC",
                fallback_used=False,
                summary=f"已达到最大自动修复轮数 {MAX_REPAIR_ITERATIONS}，转人工确认",
            ),
        )

    target = _target_profile(state)
    plan_dict = _plan_dict(state)
    quality_dict = _quality_dict(state)
    changes: list[dict[str, Any]] = []

    type_repaired = False
    dedup_repaired = False
    if target is not None:
        type_repaired = _repair_field_types(plan_dict, target, errors, changes)
        dedup_repaired = _repair_dedup(plan_dict, target, codes, changes)
    deterministic_changed = type_repaired or dedup_repaired

    base_plan_dict = copy.deepcopy(plan_dict)
    base_quality_dict = copy.deepcopy(quality_dict)
    base_changes = list(changes)

    remaining_errors = _compute_remaining_errors(
        errors,
        changes,
        dedup_repaired=dedup_repaired,
    )
    remaining_codes = {str(error.get("code") or "") for error in remaining_errors}

    repair_mode = "DETERMINISTIC"
    specialist_changed = False
    client = llm_router.client_for(SpecialistRole.SQL_REPAIR) if llm_router is not None else None

    if not remaining_errors:
        trace_entry = _make_trace_entry(
            invoked=False,
            provider="DETERMINISTIC",
            fallback_used=False,
            summary=f"确定性修复第 {next_count} 轮已覆盖全部错误，未触发 SQL 修复专家",
        )
    elif not remaining_codes.issubset(SPECIALIST_REPAIRABLE_CODES):
        trace_entry = _make_trace_entry(
            invoked=False,
            provider="DETERMINISTIC",
            fallback_used=False,
            summary="剩余错误包含非白名单错误码，未触发 SQL 修复专家",
        )
    elif client is None:
        trace_entry = _make_trace_entry(
            invoked=False,
            provider="DETERMINISTIC",
            fallback_used=True,
            summary="未配置 SQL 修复专家模型，回退确定性修复路径",
        )
    else:
        specialist = SqlRepairSpecialist(client)
        try:
            specialist_result = await specialist.repair(
                plan_dict=plan_dict,
                quality_dict=quality_dict,
                errors=remaining_errors,
                source_profiles_snapshot=state.get("source_profile_snapshot") or [],
                target_profile_snapshot=state.get("target_profile_snapshot") or {},
                user_request=str(state.get("user_request") or ""),
            )
        except (SqlRepairError, LlmProviderError, ValidationError, TypeError, ValueError) as exc:
            repair_mode = "LLM_SPECIALIST"
            trace_entry = _make_trace_entry(
                invoked=True,
                provider=type(client).__name__,
                fallback_used=True,
                summary=f"SQL 修复专家输出未通过校验，已安全降级：{type(exc).__name__}",
            )
        else:
            if specialist_result.changed:
                plan_dict = specialist_result.patched_plan_dict
                quality_dict = specialist_result.patched_quality_dict
                changes.extend(specialist_result.changes)
                specialist_changed = True
                repair_mode = "LLM_SPECIALIST"
                trace_entry = _make_trace_entry(
                    invoked=True,
                    provider=specialist_result.provider,
                    fallback_used=False,
                    summary=specialist_result.summary,
                )
            else:
                repair_mode = "LLM_SPECIALIST"
                trace_entry = _make_trace_entry(
                    invoked=True,
                    provider=specialist_result.provider,
                    fallback_used=True,
                    summary=specialist_result.summary,
                )

    should_compile = (
        deterministic_changed
        or specialist_changed
        or (not remaining_errors and bool(codes & _PURE_RECOMPILE_CODES))
        or (bool(remaining_codes) and remaining_codes.issubset(_RECOMPILE_CODES))
    )

    hocon_rebuilt = False
    plan: EtlPlan | None = None
    quality: QualityContract | None = None
    hocon: str | None = None
    if should_compile:
        try:
            plan = EtlPlan.model_validate(plan_dict)
            quality = QualityContract.model_validate(quality_dict)
            hocon = _compile(plan, quality, state, datasource_resolver)
            previous_hocon = state.get("candidate_hocon")
            made_progress = (
                deterministic_changed
                or specialist_changed
                or not isinstance(previous_hocon, str)
                or hocon != previous_hocon
            )
            hocon_rebuilt = made_progress
        except (ValidationError, HoconCompilationError, ValueError, TypeError):
            plan = None
            quality = None
            hocon = None
            if specialist_changed:
                plan_dict = base_plan_dict
                quality_dict = base_quality_dict
                changes = base_changes
                specialist_changed = False
                trace_entry = _make_trace_entry(
                    invoked=True,
                    provider=trace_entry.get("provider", "DETERMINISTIC"),
                    fallback_used=True,
                    summary="SQL 修复专家补丁未通过编译校验，已安全回退到确定性修复",
                )
                if deterministic_changed or bool(codes & _PURE_RECOMPILE_CODES):
                    try:
                        plan = EtlPlan.model_validate(plan_dict)
                        quality = QualityContract.model_validate(quality_dict)
                        hocon = _compile(plan, quality, state, datasource_resolver)
                        previous_hocon = state.get("candidate_hocon")
                        hocon_rebuilt = (
                            deterministic_changed
                            or not isinstance(previous_hocon, str)
                            or hocon != previous_hocon
                        )
                    except (ValidationError, HoconCompilationError, ValueError, TypeError):
                        plan = None
                        quality = None
                        hocon = None
                        hocon_rebuilt = False

    if not hocon_rebuilt or plan is None or quality is None or hocon is None:
        return _no_progress_response(
            next_count=next_count,
            codes=codes,
            changes=changes,
            repair_mode=repair_mode,
            trace_entry=trace_entry,
        )

    effective_mode = "LLM_SPECIALIST" if specialist_changed else "DETERMINISTIC"
    history_entry = {
        "iteration": next_count,
        "applied": True,
        "gate_error_codes": sorted(codes),
        "changes": changes,
        "reason": "AUTO_REPAIR_APPLIED",
        "repair_mode": effective_mode,
    }
    return {
        "candidate_etl_plan": plan.model_dump(mode="json"),
        "candidate_quality_contract": quality.model_dump(mode="json"),
        "candidate_hocon": hocon,
        "gate_passed": False,
        "gate_validation_errors": [],
        "gate_validation_warnings": [],
        "gate_ast_digest": "",
        "repair_iteration_count": next_count,
        "repair_history": [history_entry],
        "specialist_trace": [trace_entry],
        "last_error": None,
        "workflow_status": ConversationWorkflowStatusEnum.RUNNING.value,
        "messages": [
            {
                "role": "SYSTEM",
                "content": (
                    f"自动修复第 {next_count} 次完成（{effective_mode}）："
                    f"{len(changes)} 处变更，HOCON 已重新编译"
                ),
            }
        ],
    }
