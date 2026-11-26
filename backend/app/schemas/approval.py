"""轻量审批与审计日志 Pydantic v2 契约。"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.utils import _attr, _enum_value
from app.models.enums import ApprovalStatusEnum, RiskLevelEnum

__all__ = [
    "ApprovalCreateRequest",
    "ApprovalDecisionRequest",
    "ApprovalListResponse",
    "ApprovalView",
    "AuditLogListResponse",
    "AuditLogView",
    "PdpDecisionView",
    "approval_view",
    "audit_log_view",
]


class _ApprovalSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PdpDecisionView(_ApprovalSchema):
    risk_level: RiskLevelEnum
    required_approvals: int = Field(ge=0, le=2)
    blocked: bool
    rationale: list[str] = Field(default_factory=list)


class ApprovalCreateRequest(_ApprovalSchema):
    pipeline_version_id: uuid.UUID
    comment: str | None = Field(default=None, max_length=1024)


class ApprovalDecisionRequest(_ApprovalSchema):
    decision: Literal["APPROVED", "REJECTED"]
    comment: str | None = Field(default=None, max_length=1024)


class ApprovalView(_ApprovalSchema):
    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID | None = None
    pipeline_version_id: uuid.UUID
    requester_id: uuid.UUID
    approver_id: uuid.UUID | None = None
    second_approver_id: uuid.UUID | None = None
    risk_level: RiskLevelEnum
    version_fingerprint: str
    required_approvals: int = Field(ge=1, le=2)
    status: ApprovalStatusEnum
    request_comment: str | None = None
    decision_comment: str | None = None
    decided_at: datetime | None = None
    expires_at: datetime
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ApprovalListResponse(_ApprovalSchema):
    items: list[ApprovalView] = Field(default_factory=list)
    total: int = Field(ge=0)


class AuditLogView(_ApprovalSchema):
    id: uuid.UUID
    tenant_id: uuid.UUID
    actor_id: uuid.UUID
    action: str
    resource_type: str
    resource_id: str | None = None
    artifact_hash: str | None = None
    details_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None


class AuditLogListResponse(_ApprovalSchema):
    items: list[AuditLogView] = Field(default_factory=list)
    total: int = Field(ge=0)


def approval_view(record: Any) -> ApprovalView:
    return ApprovalView(
        id=_attr(record, "id"),
        tenant_id=_attr(record, "tenant_id"),
        project_id=_attr(record, "project_id"),
        pipeline_version_id=_attr(record, "pipeline_version_id"),
        requester_id=_attr(record, "requester_id"),
        approver_id=_attr(record, "approver_id"),
        second_approver_id=_attr(record, "second_approver_id"),
        risk_level=RiskLevelEnum(_enum_value(_attr(record, "risk_level"))),
        version_fingerprint=str(_attr(record, "version_fingerprint")),
        required_approvals=int(_attr(record, "required_approvals", 1)),
        status=ApprovalStatusEnum(_enum_value(_attr(record, "status"))),
        request_comment=_attr(record, "request_comment"),
        decision_comment=_attr(record, "decision_comment"),
        decided_at=_attr(record, "decided_at"),
        expires_at=_attr(record, "expires_at"),
        created_at=_attr(record, "created_at"),
        updated_at=_attr(record, "updated_at"),
    )


def audit_log_view(record: Any) -> AuditLogView:
    return AuditLogView(
        id=_attr(record, "id"),
        tenant_id=_attr(record, "tenant_id"),
        actor_id=_attr(record, "actor_id"),
        action=str(_attr(record, "action")),
        resource_type=str(_attr(record, "resource_type")),
        resource_id=_attr(record, "resource_id"),
        artifact_hash=_attr(record, "artifact_hash"),
        details_json=dict(_attr(record, "details_json", {}) or {}),
        created_at=_attr(record, "created_at"),
    )
