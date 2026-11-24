"""LangGraph 编排状态（``EtlGraphState``）的严格类型契约与状态工厂。

三层状态隔离红线（Agent.md 第 3 条）要求：本模块只描述 **编排工作流状态**，
由 ``AsyncPostgresSaver`` 持久化为 Checkpoint；它绝不承载
``ExecutionRun`` 物理运行指标，也绝不保存任何明文凭据。

关键设计：

- TypedDict 全部字段可选（``total=False``），便于 LangGraph 节点只返回增量字段；
- ``messages`` / ``repair_history`` 使用 ``operator.add`` reducer，多节点并发追加不会互相覆盖；
- ``state_to_checkpoint_payload`` 强制状态必须可被 JSON 序列化，从而在任何
  Checkpoint 后端（PostgreSQL JSONB）上都不会静默丢字段；
- 凭据仅以 ``secret_uri`` 形式出现在 ``source_profile_snapshot`` 之外的元数据中，
  状态本身不定义任何 password/token 字段。
"""

from __future__ import annotations

import json
import operator
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, TypedDict

from app.models.enums import ConversationWorkflowStatusEnum

__all__ = [
    "MAX_REPAIR_ITERATIONS",
    "STATE_REQUIRED_KEYS",
    "ClarificationQuestion",
    "ClarificationRequest",
    "EtlGraphState",
    "GateIssueSnapshot",
    "GraphNodeName",
    "SpecialistTraceEntry",
    "build_initial_state",
    "state_to_checkpoint_payload",
]

#: 自动修复节点最多迭代次数（超过后必须交回人工确认）。
MAX_REPAIR_ITERATIONS: Final[int] = 3

#: 卡片要求的必备状态字段（缺失即视为状态契约被破坏）。
STATE_REQUIRED_KEYS: Final[tuple[str, ...]] = (
    "source_profile_snapshot",
    "target_profile_snapshot",
    "clarification_questions",
    "missing_slots",
    "candidate_etl_plan",
    "candidate_hocon",
    "gate_validation_errors",
    "repair_iteration_count",
)


class GraphNodeName(StrEnum):
    """状态机节点名（避免 graph.py 与测试中出现魔法字符串）。"""

    INTENT_RECALL = "intent_recall"
    INTENT_PARSER = "intent_parser"
    PLAN_GENERATOR = "plan_generator"
    DETERMINISTIC_GATE = "deterministic_gate"
    AUTO_REPAIR = "auto_repair"


class SpecialistTraceEntry(TypedDict, total=False):
    """专职子智能体（Specialist）单步调用轨迹（全纯基础类型，无 Enum 实例）。"""

    role: str
    invoked: bool
    provider: str
    fallback_used: bool
    summary: str


class ClarificationQuestion(TypedDict):
    """单个澄清问题（LangGraph ``interrupt()`` 的载荷元素）。"""

    question_id: str
    slot: str
    prompt: str
    kind: Literal["TEXT", "SINGLE_SELECT", "CONFIRM"]
    options: list[str]
    required: bool


class GateIssueSnapshot(TypedDict, total=False):
    """门禁问题快照；与 ``GateValidationResult`` 的序列化结果保持字段对齐。"""

    code: str
    message: str
    location: str
    severity: str
    repairable: bool


class ClarificationRequest(TypedDict, total=False):
    """一次性澄清请求；恢复时通过 ``Command(resume=...)`` 传回答案字典。"""

    request_id: str
    reason: str
    questions: list[ClarificationQuestion]
    gate_errors: list[GateIssueSnapshot]


class EtlGraphState(TypedDict, total=False):
    """LangGraph 编排状态。

    字段与 ``EtlGraphState`` 在任务卡中的定义一一对应，并补充幂等运行所需的
    身份字段（thread/pipeline/tenant/maker）与 DAG 落库需要的候选制品字段。
    """

    # ---- 身份与输入 ----
    thread_id: str
    pipeline_id: str
    tenant_id: str
    maker_id: str
    user_request: str
    source_datasource_id: str
    target_datasource_id: str

    # ---- 元数据探查快照（只读、已脱敏） ----
    source_profile_snapshot: list[dict[str, Any]]
    target_profile_snapshot: dict[str, Any]
    source_tables: list[str]

    # ---- 意图与澄清 ----
    intent_summary: str
    recalled_source_tables: list[str]
    recalled_slot_hints: dict[str, Any]
    missing_slots: list[str]
    clarification_questions: list[ClarificationQuestion]
    clarification_request: ClarificationRequest | None
    clarification_answers: dict[str, Any]

    # ---- 候选制品（均为可 Canonical JSON 序列化的纯字典） ----
    candidate_etl_plan: dict[str, Any] | None
    candidate_quality_contract: dict[str, Any] | None
    candidate_supervision_contract: dict[str, Any] | None
    candidate_hocon: str

    # ---- 确定性门禁结果 ----
    gate_passed: bool
    gate_validation_errors: list[GateIssueSnapshot]
    gate_validation_warnings: list[GateIssueSnapshot]
    gate_ast_digest: str

    # ---- 有限自动修复 ----
    repair_iteration_count: int
    repair_history: Annotated[list[dict[str, Any]], operator.add]

    # ---- 会话与观测 ----
    messages: Annotated[list[dict[str, Any]], operator.add]
    specialist_trace: Annotated[list[SpecialistTraceEntry], operator.add]
    #: 本次候选制品的实际来源（``DETERMINISTIC`` 或客户端类名），供 API/前端展示。
    generation_provider: str
    #: LLM 不可用/输出非法时的确定性回退说明（供前端展示"已降级"，绝不包含凭据）。
    generation_fallback_note: str | None
    # 使用枚举的 ``str`` 值而非枚举实例：LangGraph Checkpoint 走 msgpack 序列化，
    # 自定义 Enum 属于"未注册类型"（未来版本会直接拒绝反序列化）。写入值字符串
    # 既能被 JSON/msgpack 无损往返，也保证 ``/resume`` 跨版本恢复不会失败。
    workflow_status: str
    last_error: str | None


def _require_non_blank(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} 必须是字符串")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} 不得为空白字符串")
    return stripped


def build_initial_state(
    *,
    thread_id: str,
    pipeline_id: str,
    tenant_id: str,
    maker_id: str,
    user_request: str,
    source_datasource_id: str,
    target_datasource_id: str,
    source_profile_snapshot: list[dict[str, Any]] | None = None,
    target_profile_snapshot: dict[str, Any] | None = None,
    source_tables: list[str] | None = None,
    intent_summary: str = "",
) -> EtlGraphState:
    """构造一张全新的编排状态；所有可变容器都是新实例，禁止跨会话共享引用。"""
    state: EtlGraphState = {
        "thread_id": _require_non_blank(thread_id, "thread_id"),
        "pipeline_id": _require_non_blank(pipeline_id, "pipeline_id"),
        "tenant_id": _require_non_blank(tenant_id, "tenant_id"),
        "maker_id": _require_non_blank(maker_id, "maker_id"),
        "user_request": _require_non_blank(user_request, "user_request"),
        "source_datasource_id": _require_non_blank(source_datasource_id, "source_datasource_id"),
        "target_datasource_id": _require_non_blank(target_datasource_id, "target_datasource_id"),
        "source_profile_snapshot": [dict(item) for item in (source_profile_snapshot or [])],
        "target_profile_snapshot": dict(target_profile_snapshot or {}),
        "source_tables": [str(table) for table in (source_tables or [])],
        "intent_summary": intent_summary.strip(),
        "recalled_source_tables": [],
        "recalled_slot_hints": {},
        "missing_slots": [],
        "clarification_questions": [],
        "clarification_request": None,
        "clarification_answers": {},
        "candidate_etl_plan": None,
        "candidate_quality_contract": None,
        "candidate_supervision_contract": None,
        "candidate_hocon": "",
        "gate_passed": False,
        "gate_validation_errors": [],
        "gate_validation_warnings": [],
        "gate_ast_digest": "",
        "repair_iteration_count": 0,
        "repair_history": [],
        "messages": [],
        "specialist_trace": [],
        "generation_provider": "DETERMINISTIC",
        "generation_fallback_note": None,
        "workflow_status": ConversationWorkflowStatusEnum.RUNNING.value,
        "last_error": None,
    }
    return state


def state_to_checkpoint_payload(state: EtlGraphState) -> dict[str, Any]:
    """把状态转换为可安全写入 PostgreSQL Checkpoint 的纯 JSON 结构。

    该函数刻意使用 ``json.dumps`` 而不是宽松的 ``default=str``：任何 UUID、datetime、
    Enum 之外的不可序列化对象都必须由节点在写入状态前自行转换为字符串，否则立即
    抛出 ``TypeError``，避免 Checkpoint 静默丢字段。
    """
    if not isinstance(state, dict):
        raise TypeError("state 必须是 EtlGraphState 字典")
    serialized = json.dumps(state, ensure_ascii=False, allow_nan=False)
    payload = json.loads(serialized)
    if not isinstance(payload, dict):
        raise TypeError("state 序列化结果必须是 JSON 对象")
    return payload
