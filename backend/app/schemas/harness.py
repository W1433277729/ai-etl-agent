"""Agent Harness 安全内核的 Pydantic v2 Schema。

覆盖三阶段执行协议（``prepare -> approve -> commit``）的全部输入/输出契约：

- 准备单（Preparation）冻结事实、审批槽位、PDP 风险评级理由；
- 四眼审批决策请求；
- Commit 响应与 Ed25519 单次 Capability Token 声明；
- 证据账本（Evidence Ledger）区块视图与全链验真报告。

安全约定：
- 所有 Schema 均 ``extra="forbid"``，禁止客户端夹带未知字段绕过服务端校验；
- **绝不**在任何 Schema 中承载明文密码/Token 私钥；Capability Token 明文只在
  ``TransactionalOutbox`` 的内部投递载荷中出现，不通过 API 返回。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import (
    ApprovalDecisionEnum,
    ApprovalSlotTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    PreparationStatusEnum,
    RiskLevelEnum,
    RoleEnum,
    SensitivityLevelEnum,
)

__all__ = [
    "ApprovalDecisionRequest",
    "ApprovalSlotView",
    "CapabilityTokenClaims",
    "CommitExecutionResponse",
    "CommitRequest",
    "EvidenceLedgerEntryView",
    "LedgerListResponse",
    "LedgerVerificationReport",
    "LedgerVerifyRequest",
    "PdpDecisionView",
    "PreparationListResponse",
    "PreparationView",
    "PrepareRequest",
]

_LEDGER_HASH_PATTERN = r"^[0-9a-f]{64}$"


# ---------------------------------------------------------------------------
# 证据账本
# ---------------------------------------------------------------------------
class LedgerVerificationReport(BaseModel):
    """``verify_tenant_chain`` 的全链验真结果。"""

    model_config = ConfigDict(extra="forbid")

    tenant_id: uuid.UUID
    total_blocks: int = Field(ge=0)
    is_valid: bool
    head_hash: str = Field(pattern=_LEDGER_HASH_PATTERN)
    broken_at_seq_no: int | None = Field(default=None, ge=0)
    error_detail: str | None = None


class EvidenceLedgerEntryView(BaseModel):
    """单条证据账本区块（payload 已从 Canonical JSON 反序列化）。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID | None = None
    tenant_id: uuid.UUID
    seq_no: int = Field(ge=1)
    prev_hash: str
    current_hash: str = Field(pattern=_LEDGER_HASH_PATTERN)
    timestamp_iso: datetime
    timestamp_text: str
    actor_id: uuid.UUID
    event_type: str
    artifact_hash: str
    payload: dict[str, Any] = Field(default_factory=dict)
    ed25519_signature: str


class LedgerListResponse(BaseModel):
    """证据账本链条列表。"""

    model_config = ConfigDict(extra="forbid")

    tenant_id: uuid.UUID
    items: list[EvidenceLedgerEntryView] = Field(default_factory=list)
    total: int = Field(ge=0)


class LedgerVerifyRequest(BaseModel):
    """全链验真请求；省略 ``tenant_id`` 时验真调用者所属租户。"""

    model_config = ConfigDict(extra="forbid")

    tenant_id: uuid.UUID | None = None


# ---------------------------------------------------------------------------
# PDP 风险评级
# ---------------------------------------------------------------------------
class PdpDecisionView(BaseModel):
    """PDP 评级结论：风险等级、必需审批槽位与可解释理由。"""

    model_config = ConfigDict(extra="forbid")

    risk_level: RiskLevelEnum
    required_slot_types: list[ApprovalSlotTypeEnum] = Field(default_factory=list)
    blocked: bool
    rationale: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 准备单与审批
# ---------------------------------------------------------------------------
class ApprovalSlotView(BaseModel):
    """审批槽位视图。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    slot_type: ApprovalSlotTypeEnum
    required_role: RoleEnum
    approver_id: uuid.UUID | None = None
    decision: ApprovalDecisionEnum
    comment: str | None = None
    decided_at: datetime | None = None
    signature_hash: str | None = None


class PreparationView(BaseModel):
    """准备单完整视图（冻结事实 + 审批槽位 + PDP 理由）。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    tenant_id: uuid.UUID
    pipeline_id: uuid.UUID | None = None
    pipeline_version_id: uuid.UUID
    maker_id: uuid.UUID
    status: PreparationStatusEnum
    pdp_risk_level: RiskLevelEnum
    preparation_fingerprint: str = Field(pattern=_LEDGER_HASH_PATTERN)
    environment: EnvironmentEnum
    data_sensitivity_level: SensitivityLevelEnum
    resource_scope: dict[str, Any] = Field(default_factory=dict)
    budget_quota: dict[str, Any] = Field(default_factory=dict)
    rollback_plan: dict[str, Any] = Field(default_factory=dict)
    secret_refs: list[str] = Field(default_factory=list)
    estimated_impact_rows: int = Field(default=0, ge=0)
    pdp_rationale: list[str] = Field(default_factory=list)
    approval_slots: list[ApprovalSlotView] = Field(default_factory=list)
    expires_at: datetime
    created_at: datetime
    can_commit: bool = False


class PreparationListResponse(BaseModel):
    """准备单列表。"""

    model_config = ConfigDict(extra="forbid")

    items: list[PreparationView] = Field(default_factory=list)
    total: int = Field(ge=0)


class PrepareRequest(BaseModel):
    """``POST /harness/prepare`` 请求：提交不可变版本生成准备单。"""

    model_config = ConfigDict(extra="forbid")

    pipeline_version_id: uuid.UUID
    expires_in_minutes: int = Field(default=60, ge=5, le=1440)
    justification: str | None = Field(default=None, max_length=2000)


class ApprovalDecisionRequest(BaseModel):
    """四眼审批决策请求。"""

    model_config = ConfigDict(extra="forbid")

    slot_type: ApprovalSlotTypeEnum
    decision: Literal["APPROVED", "REJECTED"]
    comment: str = Field(min_length=4, max_length=2000)


class CommitRequest(BaseModel):
    """``POST /harness/preparations/{id}/commit`` 可选备注。"""

    model_config = ConfigDict(extra="forbid")

    comment: str | None = Field(default=None, max_length=2000)


# ---------------------------------------------------------------------------
# Capability Token 与 Commit
# ---------------------------------------------------------------------------
class CapabilityTokenClaims(BaseModel):
    """Ed25519 单次 Capability Token 的完整声明。"""

    model_config = ConfigDict(extra="forbid")

    v: int
    jti: str
    iss: str
    sub: str
    tenant_id: str
    tool: str
    env: str
    prep_id: str
    prep_fp: str
    artifact_sha256: str
    scope: dict[str, Any] = Field(default_factory=dict)
    iat: int
    exp: int
    once: bool


class CommitExecutionResponse(BaseModel):
    """Commit 成功响应：运行实例、令牌、Outbox 与账本锚点。"""

    model_config = ConfigDict(extra="forbid")

    execution_run_id: uuid.UUID
    preparation_id: uuid.UUID
    capability_jti: str
    outbox_event_id: uuid.UUID
    ledger_hash: str = Field(pattern=_LEDGER_HASH_PATTERN)
    preparation_fingerprint: str = Field(pattern=_LEDGER_HASH_PATTERN)
    artifact_sha256: str = Field(pattern=_LEDGER_HASH_PATTERN)
    preparation_status: PreparationStatusEnum = PreparationStatusEnum.COMMITTED
    execution_status: ExecutionStatusEnum = ExecutionStatusEnum.QUEUED
    capability_expires_at: datetime
