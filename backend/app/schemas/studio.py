"""Pipeline Studio 的 Pydantic v2 契约、DAG 投影与不可变版本指纹计算。

本模块只包含**纯函数**与数据结构：

- ``build_version_fingerprint`` / ``compute_pipeline_version_sha256`` 严格按项目分析
  1.3.2 节字段清单构造 Canonical JSON 指纹，供不可变 ``pipeline_versions`` 冻结；
- ``build_schema_mapping_snapshot`` 生成版本 Schema 映射快照（同时用于版本 Diff）；
- ``build_dag`` 把 ``EtlPlan`` 投影为前端 Vue Flow 可直接消费的节点/边；
- ``diff_*`` 生成两个不可变版本之间的 Schema / 质量规则 / HOCON 差异。

HOCON 规范化规则：统一 ``\n`` 换行、去除每行行尾空白；指纹计算绝不包含任何凭据。
"""

from __future__ import annotations

import difflib
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.crypto_canonical import compute_sha256_hex
from app.models.enums import PipelineStatusEnum
from app.schemas.etl_plan import (
    EtlPlan,
    QualityContract,
    RuntimeSupervisionContract,
)

__all__ = [
    "ChatRequest",
    "ChatResponse",
    "ClarificationQuestionView",
    "ClarificationRequestView",
    "ConversationSessionResponse",
    "CreatePipelineResponse",
    "DagEdge",
    "DagGraph",
    "DagNode",
    "FreezeVersionRequest",
    "FreezeVersionResponse",
    "GateIssueView",
    "GateReportView",
    "MappingChange",
    "PipelineCreateRequest",
    "PipelineVersionDetailResponse",
    "PipelineVersionListResponse",
    "PipelineVersionSummary",
    "QualityRuleChange",
    "QualityRulesDiff",
    "ResumeRequest",
    "SchemaMappingDiff",
    "StudioPipelineResponse",
    "VersionDiffResponse",
    "build_dag",
    "build_schema_mapping_snapshot",
    "build_version_fingerprint",
    "compute_pipeline_version_sha256",
    "diff_hocon",
    "diff_quality_contracts",
    "diff_schema_mappings",
    "normalize_hocon_text",
]

_HEX64_PATTERN: Final[str] = r"^[0-9a-f]{64}$"
_SHA256_FIELD = Field(min_length=64, max_length=64, pattern=_HEX64_PATTERN)


# ---------------------------------------------------------------------------
# 基础请求/响应
# ---------------------------------------------------------------------------
class PipelineCreateRequest(BaseModel):
    """创建流水线：同时创建一条对话会话（LangGraph thread）。"""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1024)
    source_datasource_id: uuid.UUID
    target_datasource_id: uuid.UUID

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("name 不得为空白字符串")
        return stripped

    @field_validator("description")
    @classmethod
    def _strip_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None

    @model_validator(mode="after")
    def _reject_same_datasource(self) -> PipelineCreateRequest:
        if self.source_datasource_id == self.target_datasource_id:
            raise ValueError("源端与目标端数据源不得相同")
        return self


class StudioPipelineResponse(BaseModel):
    """流水线元数据响应。"""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    description: str | None = None
    source_datasource_id: uuid.UUID
    target_datasource_id: uuid.UUID
    current_version_id: uuid.UUID | None = None
    created_by: uuid.UUID
    status: PipelineStatusEnum
    created_at: datetime
    updated_at: datetime

    @model_validator(mode="before")
    @classmethod
    def _normalize_orm_datasource_ids(cls, value: Any) -> Any:
        if isinstance(value, Mapping):
            data = dict(value)
            if "source_datasource_id" not in data and "source_ds_id" in data:
                data["source_datasource_id"] = data.pop("source_ds_id")
            if "target_datasource_id" not in data and "target_ds_id" in data:
                data["target_datasource_id"] = data.pop("target_ds_id")
            return data
        if hasattr(value, "source_ds_id") or hasattr(value, "target_ds_id"):
            return {
                "id": getattr(value, "id"),
                "tenant_id": getattr(value, "tenant_id"),
                "name": getattr(value, "name"),
                "description": getattr(value, "description", None),
                "source_datasource_id": getattr(value, "source_datasource_id", None)
                or getattr(value, "source_ds_id"),
                "target_datasource_id": getattr(value, "target_datasource_id", None)
                or getattr(value, "target_ds_id"),
                "current_version_id": getattr(value, "current_version_id", None),
                "created_by": getattr(value, "created_by"),
                "status": getattr(value, "status"),
                "created_at": getattr(value, "created_at"),
                "updated_at": getattr(value, "updated_at"),
            }
        return value


class PipelineListItem(StudioPipelineResponse):
    """流水线列表项：附带项目归属与当前版本摘要。"""

    project_id: uuid.UUID | None = None
    current_version_sha256: str | None = None
    version_total: int = 0


class PipelineListResponse(BaseModel):
    items: list[PipelineListItem]
    total: int


class ConversationSessionResponse(BaseModel):
    """对话会话响应；``pending_clarification`` 为结构化澄清表单。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    pipeline_id: uuid.UUID
    langgraph_thread_id: str
    maker_id: uuid.UUID
    workflow_status: str
    pending_clarification: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class CreatePipelineResponse(BaseModel):
    """创建流水线响应：流水线 + 初始会话。"""

    model_config = ConfigDict(extra="forbid")

    pipeline: StudioPipelineResponse
    session: ConversationSessionResponse


# ---------------------------------------------------------------------------
# 门禁与澄清视图
# ---------------------------------------------------------------------------
class GateIssueView(BaseModel):
    """门禁问题视图（与 ``GateIssue`` 字段一一对应）。"""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    severity: str
    location: str = ""
    repairable: bool = False


class GateReportView(BaseModel):
    """门禁报告视图。"""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    errors: list[GateIssueView] = Field(default_factory=list)
    warnings: list[GateIssueView] = Field(default_factory=list)
    ast_digest: str
    can_auto_repair: bool = False


class ClarificationQuestionView(BaseModel):
    """单个澄清问题。"""

    model_config = ConfigDict(extra="forbid")

    question_id: str
    slot: str
    prompt: str
    kind: Literal["TEXT", "SINGLE_SELECT", "CONFIRM"]
    options: list[str] = Field(default_factory=list)
    required: bool = True


class ClarificationRequestView(BaseModel):
    """澄清请求（``interrupt`` 载荷）。"""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    reason: str
    questions: list[ClarificationQuestionView] = Field(default_factory=list)
    gate_errors: list[GateIssueView] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# DAG 拓扑
# ---------------------------------------------------------------------------
class DagNode(BaseModel):
    """Vue Flow 节点。"""

    model_config = ConfigDict(extra="forbid")

    id: str
    label: str
    kind: Literal["SOURCE", "TRANSFORM", "SINK", "ERROR_SINK"]
    data: dict[str, Any] = Field(default_factory=dict)


class DagEdge(BaseModel):
    """Vue Flow 连线。"""

    model_config = ConfigDict(extra="forbid")

    id: str
    source: str
    target: str
    label: str = ""


class DagGraph(BaseModel):
    """完整 DAG 拓扑投影。"""

    model_config = ConfigDict(extra="forbid")

    nodes: list[DagNode] = Field(default_factory=list)
    edges: list[DagEdge] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Chat / Resume
# ---------------------------------------------------------------------------
class ChatRequest(BaseModel):
    """自然语言需求输入。"""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    message: str = Field(min_length=1, max_length=4000)


class ResumeRequest(BaseModel):
    """澄清回答或人工确认指令。

    - ``answers``：平铺的槽位字典（如 ``{"dedup_order_by_column": "updated_at"}``）；
    - ``action``：门禁耗尽后的人工决策（``RETRY_PLAN_GENERATION`` / ``ABORT``）。
    """

    model_config = ConfigDict(extra="forbid")

    answers: dict[str, Any] = Field(default_factory=dict)
    action: Literal["RETRY_PLAN_GENERATION", "ABORT"] | None = None

    @model_validator(mode="after")
    def _require_answers_or_action(self) -> ResumeRequest:
        if not self.answers and self.action is None:
            raise ValueError("必须提供 answers 或 action")
        return self


class ChatResponse(BaseModel):
    """Chat / Resume 统一响应。"""

    model_config = ConfigDict(extra="forbid")

    status: Literal[
        "INTERRUPTED_CLARIFICATION",
        "COMPLETED",
        "GATE_FAILED",
        "RUNNING",
    ]
    pipeline_id: uuid.UUID
    session_id: uuid.UUID
    thread_id: str
    workflow_status: str
    #: 候选制品来源：``DETERMINISTIC`` 或具体 LLM 客户端类名。
    generation_provider: str = "DETERMINISTIC"
    #: LLM 不可用时的确定性回退说明（前端展示"已降级"徽章）。
    generation_fallback_note: str | None = None
    clarification_request: ClarificationRequestView | None = None
    candidate_etl_plan: dict[str, Any] | None = None
    candidate_hocon: str | None = None
    dag: DagGraph | None = None
    gate_report: GateReportView | None = None
    #: 各专职子智能体（Specialist）的调用轨迹，向后兼容默认空列表。
    specialist_trace: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 版本冻结 / 列表 / Diff
# ---------------------------------------------------------------------------
class FreezeVersionRequest(BaseModel):
    """冻结请求；未指定会话时使用该流水线最近更新的会话。"""

    model_config = ConfigDict(extra="forbid")

    session_id: uuid.UUID | None = None


class FreezeVersionResponse(BaseModel):
    """冻结响应：严格对应任务卡字段。"""

    model_config = ConfigDict(extra="forbid")

    pipeline_version_id: uuid.UUID
    version_no: int = Field(ge=1)
    version_sha256: str = _SHA256_FIELD
    gate_status: Literal["PASSED"]
    ledger_seq_no: int = Field(ge=1)
    ledger_hash: str = _SHA256_FIELD


class PipelineVersionSummary(BaseModel):
    """不可变版本摘要。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    pipeline_id: uuid.UUID
    version_no: int = Field(ge=1)
    version_sha256: str = _SHA256_FIELD
    gate_status: str
    created_by: uuid.UUID
    created_at: datetime


class PipelineVersionDetailResponse(PipelineVersionSummary):
    """不可变版本详情（含完整制品）。"""

    model_config = ConfigDict(extra="forbid")

    etl_plan: dict[str, Any]
    hocon_content: str
    quality_contract: dict[str, Any]
    supervision_contract: dict[str, Any]
    schema_mapping: dict[str, Any]
    gate_report: dict[str, Any]


class PipelineVersionListResponse(BaseModel):
    """版本列表（按 version_no 倒序）。"""

    model_config = ConfigDict(extra="forbid")

    items: list[PipelineVersionSummary] = Field(default_factory=list)
    total: int = Field(ge=0)


class MappingChange(BaseModel):
    """字段映射变更。"""

    model_config = ConfigDict(extra="forbid")

    target_column: str
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None


class SchemaMappingDiff(BaseModel):
    """Schema 映射差异。"""

    model_config = ConfigDict(extra="forbid")

    added: list[dict[str, Any]] = Field(default_factory=list)
    removed: list[dict[str, Any]] = Field(default_factory=list)
    changed: list[MappingChange] = Field(default_factory=list)


class QualityRuleChange(BaseModel):
    """单条质量规则变更。"""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None


class QualityRulesDiff(BaseModel):
    """质量规则差异。"""

    model_config = ConfigDict(extra="forbid")

    added: list[dict[str, Any]] = Field(default_factory=list)
    removed: list[dict[str, Any]] = Field(default_factory=list)
    changed: list[QualityRuleChange] = Field(default_factory=list)


class VersionDiffResponse(BaseModel):
    """两个不可变版本的差异。"""

    model_config = ConfigDict(extra="forbid")

    pipeline_id: uuid.UUID
    v1: PipelineVersionSummary
    v2: PipelineVersionSummary
    schema_mapping: SchemaMappingDiff
    quality_rules: QualityRulesDiff
    hocon_diff: list[str] = Field(default_factory=list)
    hocon_identical: bool


# ---------------------------------------------------------------------------
# 纯函数：HOCON 规范化与版本指纹
# ---------------------------------------------------------------------------
def normalize_hocon_text(hocon_text: str) -> str:
    """去除行尾空白并统一 ``\n`` 换行（版本指纹的唯一文本形态）。"""
    if not isinstance(hocon_text, str):
        raise TypeError("hocon_text 必须是字符串")
    normalized = hocon_text.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in normalized.split("\n"))


def _snapshot_records(
    snapshots: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for snapshot in snapshots or []:
        if not isinstance(snapshot, Mapping):
            continue
        columns = snapshot.get("columns")
        if not isinstance(columns, Sequence) or isinstance(columns, (str, bytes)):
            continue
        for column in columns:
            if not isinstance(column, Mapping):
                continue
            name = column.get("name")
            data_type = column.get("data_type")
            if not isinstance(name, str) or not name.strip():
                continue
            record = {
                "name": name.strip(),
                "type": data_type.strip() if isinstance(data_type, str) else "",
            }
            signature = (record["name"], record["type"])
            if signature in seen:
                continue
            seen.add(signature)
            records.append(record)
    return records


def build_schema_mapping_snapshot(
    plan: EtlPlan,
    source_profile_snapshots: Sequence[Mapping[str, Any]] | None,
    target_profile_snapshot: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """构造版本 Schema 映射快照（含字段映射，供 UI 与 Diff 使用）。"""
    target_records = _snapshot_records(
        [target_profile_snapshot] if isinstance(target_profile_snapshot, Mapping) else []
    )
    field_mappings = [mapping.model_dump(mode="json") for mapping in plan.field_mappings]
    return {
        "source_columns": _snapshot_records(source_profile_snapshots),
        "target_columns": target_records,
        "primary_keys": list(plan.primary_keys),
        "field_mappings": field_mappings,
    }


def build_version_fingerprint(
    *,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    hocon_text: str,
    schema_mapping: Mapping[str, Any],
    source_datasource_id: uuid.UUID,
    target_datasource_id: uuid.UUID,
) -> dict[str, Any]:
    """按 1.3.2 节字段清单构造不可变制品指纹载荷。"""
    quality_payload = {
        "error_table_name": plan.error_table,
        "max_rejection_rate": quality.max_rejection_rate,
        "rules": [
            {
                "column": rule.column,
                "expr": rule.sql_predicate,
                "error_code": rule.error_code,
                "severity": "REDIRECT_ERROR_TABLE",
            }
            for rule in quality.rules
        ],
    }
    mapping_snapshot = {
        "source_columns": list(schema_mapping.get("source_columns") or []),
        "target_columns": list(schema_mapping.get("target_columns") or []),
        "primary_keys": list(schema_mapping.get("primary_keys") or plan.primary_keys),
    }
    return {
        "etl_plan": plan.model_dump(mode="json"),
        "hocon_text_normalized": normalize_hocon_text(hocon_text),
        "quality_contract": quality_payload,
        "runtime_supervision_contract": supervision.model_dump(mode="json"),
        "schema_mapping_snapshot": mapping_snapshot,
        "source_datasource_id": str(source_datasource_id),
        "target_datasource_id": str(target_datasource_id),
    }


def compute_pipeline_version_sha256(
    *,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    hocon_text: str,
    schema_mapping: Mapping[str, Any],
    source_datasource_id: uuid.UUID,
    target_datasource_id: uuid.UUID,
) -> str:
    """计算不可变制品 ``version_sha256``。"""
    return compute_sha256_hex(
        build_version_fingerprint(
            plan=plan,
            quality=quality,
            supervision=supervision,
            hocon_text=hocon_text,
            schema_mapping=schema_mapping,
            source_datasource_id=source_datasource_id,
            target_datasource_id=target_datasource_id,
        )
    )


# ---------------------------------------------------------------------------
# 纯函数：DAG 投影
# ---------------------------------------------------------------------------
def build_dag(plan: EtlPlan) -> DagGraph:
    """把 ``EtlPlan`` 投影为 Source → Transform → Shadow/Error Sink 拓扑。"""
    nodes: list[DagNode] = []
    edges: list[DagEdge] = []

    for table in plan.source_tables:
        nodes.append(
            DagNode(
                id=f"source:{table}",
                label=table,
                kind="SOURCE",
                data={"table": table},
            )
        )
        edges.append(
            DagEdge(
                id=f"edge:source:{table}->joined",
                source=f"source:{table}",
                target="transform:joined",
                label="read",
            )
        )

    dedup_data: dict[str, Any] = {
        "views": [mapping.target_column for mapping in plan.field_mappings]
    }
    if plan.dedup_strategy is not None:
        dedup_data.update(
            {
                "partition_keys": list(plan.dedup_strategy.partition_keys),
                "order_by_column": plan.dedup_strategy.order_by_column,
                "order_direction": plan.dedup_strategy.order_direction,
            }
        )
    nodes.append(
        DagNode(id="transform:joined", label="Join & Dedup", kind="TRANSFORM", data=dedup_data)
    )
    nodes.append(
        DagNode(
            id="transform:valid",
            label="Valid Records",
            kind="TRANSFORM",
            data={"target_columns": list(plan.target_columns)},
        )
    )
    nodes.append(
        DagNode(
            id="transform:error",
            label="Error Records",
            kind="TRANSFORM",
            data={"error_table": plan.error_table},
        )
    )
    for source, target, label in (
        ("transform:joined", "transform:valid", "accepted"),
        ("transform:joined", "transform:error", "rejected"),
    ):
        edges.append(
            DagEdge(
                id=f"edge:{source}->{target}",
                source=source,
                target=target,
                label=label,
            )
        )

    valid_table = (
        plan.shadow_table if plan.write_mode == "SHADOW_ATOMIC_SWAP" else plan.target_table
    )
    nodes.append(
        DagNode(
            id="sink:valid",
            label=valid_table,
            kind="SINK",
            data={"table": valid_table, "write_mode": plan.write_mode},
        )
    )
    nodes.append(
        DagNode(
            id="sink:error",
            label=plan.error_table,
            kind="ERROR_SINK",
            data={"table": plan.error_table},
        )
    )
    edges.append(
        DagEdge(
            id="edge:transform:valid->sink:valid",
            source="transform:valid",
            target="sink:valid",
            label="write",
        )
    )
    edges.append(
        DagEdge(
            id="edge:transform:error->sink:error",
            source="transform:error",
            target="sink:error",
            label="write",
        )
    )
    return DagGraph(nodes=nodes, edges=edges)


# ---------------------------------------------------------------------------
# 纯函数：版本 Diff
# ---------------------------------------------------------------------------
def diff_schema_mappings(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> SchemaMappingDiff:
    """按 ``target_column`` 比较两个版本的字段映射。"""
    before_mappings = {
        str(mapping.get("target_column")): dict(mapping)
        for mapping in before.get("field_mappings") or []
        if isinstance(mapping, Mapping)
    }
    after_mappings = {
        str(mapping.get("target_column")): dict(mapping)
        for mapping in after.get("field_mappings") or []
        if isinstance(mapping, Mapping)
    }
    added = [after_mappings[key] for key in sorted(after_mappings.keys() - before_mappings.keys())]
    removed = [
        before_mappings[key] for key in sorted(before_mappings.keys() - after_mappings.keys())
    ]
    changed: list[MappingChange] = []
    for key in sorted(before_mappings.keys() & after_mappings.keys()):
        if before_mappings[key] != after_mappings[key]:
            changed.append(
                MappingChange(
                    target_column=key,
                    before=before_mappings[key],
                    after=after_mappings[key],
                )
            )
    return SchemaMappingDiff(added=added, removed=removed, changed=changed)


def diff_quality_contracts(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> QualityRulesDiff:
    """按 ``rule_id`` 比较两个版本的质量规则。"""
    before_rules = {
        str(rule.get("rule_id")): dict(rule)
        for rule in before.get("rules") or []
        if isinstance(rule, Mapping)
    }
    after_rules = {
        str(rule.get("rule_id")): dict(rule)
        for rule in after.get("rules") or []
        if isinstance(rule, Mapping)
    }
    added = [after_rules[key] for key in sorted(after_rules.keys() - before_rules.keys())]
    removed = [before_rules[key] for key in sorted(before_rules.keys() - after_rules.keys())]
    changed: list[QualityRuleChange] = []
    for key in sorted(before_rules.keys() & after_rules.keys()):
        if before_rules[key] != after_rules[key]:
            changed.append(
                QualityRuleChange(
                    rule_id=key,
                    before=before_rules[key],
                    after=after_rules[key],
                )
            )
    return QualityRulesDiff(added=added, removed=removed, changed=changed)


def diff_hocon(before: str, after: str) -> list[str]:
    """生成两个版本 HOCON 的 unified diff（不含凭据，仅占位符）。"""
    before_lines = normalize_hocon_text(before).split("\n")
    after_lines = normalize_hocon_text(after).split("\n")
    return list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile="v1",
            tofile="v2",
            lineterm="",
        )
    )
