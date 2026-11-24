"""计划生成节点：结构化 EtlPlan / 质量契约 / 监督契约与 SeaTunnel HOCON 编译。

生成策略：

1. 配置了真实 LLM Provider 时，把只读元数据快照与已解析槽位送入模型，要求返回严格 JSON；
   模型输出必须通过 Pydantic 强类型校验，任何异常都会**确定性回退**到规则合成引擎，
   绝不允许无效制品进入门禁。
2. 未配置 Provider（离线 CI / 演示）时，直接使用
   :class:`~app.langgraph_agent.llm_provider.DeterministicSynthesizer`。
3. 无论哪条路径，最终都由 ``compile_etl_plan_to_seatunnel_hocon`` 编译 HOCON，其中数据库
   口令只会是 ``${SECRET_*}`` 占位符，真实连接信息仅通过受控 ``datasource_resolver`` 获取。

本节点不访问数据库、不写日志明文凭据。
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

from pydantic import ValidationError

from app.langgraph_agent.llm_provider import (
    DeterministicSynthesizer,
    LlmProviderError,
    ProfileTable,
    StructuredLlmClient,
    SynthesisError,
    SynthesisRequest,
    build_profile_table,
    build_profile_tables,
)
from app.langgraph_agent.state import EtlGraphState
from app.models.enums import ConversationWorkflowStatusEnum
from app.schemas.etl_plan import (
    EtlPlan,
    HoconCompilationError,
    QualityContract,
    RuntimeSupervisionContract,
    compile_etl_plan_to_seatunnel_hocon,
)

__all__ = ["PlanGenerationError", "plan_generator_node"]

DatasourceResolver = Callable[[str], Any]

_SYSTEM_PROMPT: Final[str] = (
    "你是生产级 ETL 计划生成引擎。你只能输出严格 JSON 对象，包含 "
    "etl_plan、quality_contract、runtime_supervision_contract 三个字段。"
    "所有表名与列名必须来自给定的元数据快照；禁止臆造字段；"
    "禁止输出任何数据库口令、Token、secret_uri 或连接串中的凭据；"
    "HOCON 由控制面编译器生成，你不需要也不允许输出 HOCON。"
    "命名约定必须严格遵守："
    "target_table 必须是目标端元数据快照中的完整表名；"
    "shadow_table 必须严格等于 '<target_table>__shadow'（两个下划线）；"
    "error_table 必须严格等于 '<target_table>_err'（一个下划线）；"
    "dedup_strategy.partition_keys 与 order_by_column 必须引用已映射的目标列；"
    "quality_contract.rules 的 column 必须引用已映射的目标列。"
)


class PlanGenerationError(RuntimeError):
    """计划生成失败（数据源不可用、模型输出不可修复等）。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _load_profiles(state: EtlGraphState) -> tuple[tuple[ProfileTable, ...], ProfileTable]:
    try:
        source_profiles = build_profile_tables(state.get("source_profile_snapshot") or [])
        target_snapshot = state.get("target_profile_snapshot") or {}
        if not isinstance(target_snapshot, Mapping) or not target_snapshot:
            raise PlanGenerationError(
                "TARGET_PROFILE_MISSING",
                "目标端元数据快照缺失，无法生成字段映射",
            )
        target_profile = build_profile_table(target_snapshot)
    except (TypeError, ValueError) as exc:
        raise PlanGenerationError(
            "METADATA_SNAPSHOT_INVALID",
            f"元数据快照无法解析：{exc}",
        ) from exc
    if not source_profiles:
        raise PlanGenerationError("SOURCE_PROFILE_MISSING", "源端元数据快照缺失")
    return source_profiles, target_profile


def _filter_recalled_source_profiles(
    source_profiles: Sequence[ProfileTable],
    state: EtlGraphState,
) -> tuple[ProfileTable, ...]:
    """优先按 recalled_source_tables 过滤源表快照（为空或无匹配时回退全量）。"""
    raw_recalled = state.get("recalled_source_tables")
    if not isinstance(raw_recalled, Sequence) or isinstance(raw_recalled, (str, bytes)):
        return tuple(source_profiles)

    recalled_names = [
        item.strip().lower() for item in raw_recalled if isinstance(item, str) and item.strip()
    ]
    if not recalled_names:
        return tuple(source_profiles)

    answers = state.get("clarification_answers")
    confirmed_names: list[str] = []
    if isinstance(answers, Mapping):
        raw_confirmed = answers.get("source_tables")
        if isinstance(raw_confirmed, Sequence) and not isinstance(raw_confirmed, (str, bytes)):
            confirmed_names = [
                item.strip().lower()
                for item in raw_confirmed
                if isinstance(item, str) and item.strip()
            ]

    allowed = set(recalled_names) | set(confirmed_names)
    bare_allowed = {name for name in allowed if "." not in name}
    filtered = tuple(
        profile
        for profile in source_profiles
        if profile.table_name.lower() in allowed or profile.basename.lower() in bare_allowed
    )
    return filtered or tuple(source_profiles)


def _resolved_slots(
    state: EtlGraphState, source_profiles: Sequence[ProfileTable]
) -> dict[str, Any]:
    slots = dict(state.get("clarification_answers") or {})
    if not slots:
        slots = {
            "source_tables": list(
                state.get("source_tables") or [p.table_name for p in source_profiles]
            ),
        }
    return slots


def _resolve_datasource(
    resolver: DatasourceResolver,
    state: EtlGraphState,
    key: str,
    *,
    role: str,
) -> Any:
    datasource_id = state.get(key)  # type: ignore[literal-required]
    if not isinstance(datasource_id, str) or not datasource_id.strip():
        raise PlanGenerationError(
            f"{role.upper()}_DATASOURCE_ID_MISSING",
            f"{role} 数据源 ID 缺失",
        )
    try:
        datasource = resolver(datasource_id)
    except Exception as exc:  # noqa: BLE001 —— 解析器可能抛任意 DB 异常，仅保留类型名
        raise PlanGenerationError(
            f"{role.upper()}_DATASOURCE_RESOLUTION_FAILED",
            f"{role} 数据源解析失败：{type(exc).__name__}",
        ) from exc
    if datasource is None:
        raise PlanGenerationError(
            f"{role.upper()}_DATASOURCE_NOT_FOUND",
            f"{role} 数据源不存在：{datasource_id}",
        )
    return datasource


def _llm_user_prompt(
    state: EtlGraphState,
    slots: Mapping[str, Any],
    source_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable,
) -> str:
    payload = {
        "user_request": state.get("user_request", ""),
        "resolved_slots": dict(slots),
        "source_profiles": [
            {
                "table_name": profile.table_name,
                "columns": [
                    {
                        "name": column.name,
                        "data_type": column.data_type,
                        "nullable": column.nullable,
                        "is_primary_key": column.is_primary_key,
                    }
                    for column in profile.columns
                ],
                "primary_keys": list(profile.primary_keys),
                "pii_columns": dict(profile.pii_columns),
            }
            for profile in source_profiles
        ],
        "target_profile": {
            "table_name": target_profile.table_name,
            "columns": [
                {
                    "name": column.name,
                    "data_type": column.data_type,
                    "nullable": column.nullable,
                    "is_primary_key": column.is_primary_key,
                }
                for column in target_profile.columns
            ],
            "primary_keys": list(target_profile.primary_keys),
        },
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _llm_response_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["etl_plan", "quality_contract", "runtime_supervision_contract"],
        "properties": {
            "etl_plan": EtlPlan.model_json_schema(),
            "quality_contract": QualityContract.model_json_schema(),
            "runtime_supervision_contract": RuntimeSupervisionContract.model_json_schema(),
        },
    }


def _validate_llm_payload(
    payload: Mapping[str, Any],
) -> tuple[EtlPlan, QualityContract, RuntimeSupervisionContract]:
    if not isinstance(payload, Mapping):
        raise PlanGenerationError("LLM_PAYLOAD_INVALID", "模型输出不是 JSON 对象")
    try:
        plan = EtlPlan.model_validate(payload.get("etl_plan"))
        quality = QualityContract.model_validate(payload.get("quality_contract"))
        supervision = RuntimeSupervisionContract.model_validate(
            payload.get("runtime_supervision_contract")
        )
    except (ValidationError, TypeError) as exc:
        raise PlanGenerationError(
            "LLM_PAYLOAD_INVALID",
            f"模型输出不满足结构化契约：{type(exc).__name__}",
        ) from exc
    return plan, quality, supervision


def _compile_hocon(
    plan: EtlPlan,
    quality: QualityContract,
    source_datasource: Any,
    target_datasource: Any,
) -> str:
    try:
        return compile_etl_plan_to_seatunnel_hocon(
            plan,
            quality,
            source_datasource,
            target_datasource,
        )
    except HoconCompilationError as exc:
        raise PlanGenerationError(exc.code, exc.message) from exc


async def plan_generator_node(
    state: EtlGraphState,
    *,
    datasource_resolver: DatasourceResolver,
    llm_client: StructuredLlmClient | None = None,
) -> dict[str, Any]:
    """LangGraph 节点：生成候选制品并编译 HOCON。"""
    all_source_profiles, target_profile = _load_profiles(state)
    source_profiles = _filter_recalled_source_profiles(all_source_profiles, state)
    slots = _resolved_slots(state, source_profiles)

    source_datasource = _resolve_datasource(
        datasource_resolver,
        state,
        "source_datasource_id",
        role="source",
    )
    target_datasource = _resolve_datasource(
        datasource_resolver,
        state,
        "target_datasource_id",
        role="target",
    )

    provider_label = "DETERMINISTIC"
    fallback_note = ""
    plan: EtlPlan | None = None
    quality: QualityContract | None = None
    supervision: RuntimeSupervisionContract | None = None

    if llm_client is not None:
        provider_label = type(llm_client).__name__
        try:
            payload = await llm_client.complete_json(
                system_prompt=_SYSTEM_PROMPT,
                user_prompt=_llm_user_prompt(state, slots, source_profiles, target_profile),
                schema=_llm_response_schema(),
            )
            plan, quality, supervision = _validate_llm_payload(payload)
        except (LlmProviderError, PlanGenerationError, TypeError, ValueError) as exc:
            fallback_note = f"LLM 不可用或输出非法，已回退确定性合成：{type(exc).__name__}"
            provider_label = "DETERMINISTIC"
            plan = None

    if plan is None or quality is None or supervision is None:
        synthesis_request = SynthesisRequest(
            user_request=str(state.get("user_request") or ""),
            slots=slots,
            source_profiles=source_profiles,
            target_profile=target_profile,
        )
        try:
            synthesized = DeterministicSynthesizer().synthesize(synthesis_request)
            plan = EtlPlan.model_validate(synthesized.plan)
            quality = QualityContract.model_validate(synthesized.quality_contract)
            supervision = RuntimeSupervisionContract.model_validate(
                synthesized.supervision_contract
            )
        except SynthesisError as exc:
            raise PlanGenerationError(exc.code, exc.message) from exc
        except (ValidationError, TypeError, ValueError) as exc:
            raise PlanGenerationError(
                "SYNTHESIZED_PLAN_INVALID",
                f"确定性合成结果不满足结构化契约：{type(exc).__name__}",
            ) from exc

    hocon = _compile_hocon(plan, quality, source_datasource, target_datasource)

    message = (
        f"候选计划生成完成：provider={provider_label}，"
        f"源表={list(plan.source_tables)}，目标表={plan.target_table}，"
        f"HOCON={len(hocon)} chars"
    )
    if fallback_note:
        message = f"{message}；{fallback_note}"

    return {
        "candidate_etl_plan": plan.model_dump(mode="json"),
        "candidate_quality_contract": quality.model_dump(mode="json"),
        "candidate_supervision_contract": supervision.model_dump(mode="json"),
        "candidate_hocon": hocon,
        "gate_passed": False,
        "gate_validation_errors": [],
        "gate_validation_warnings": [],
        "gate_ast_digest": "",
        "generation_provider": provider_label,
        "generation_fallback_note": fallback_note or None,
        "workflow_status": ConversationWorkflowStatusEnum.RUNNING.value,
        "last_error": None,
        "messages": [{"role": "ASSISTANT", "content": message}],
    }
