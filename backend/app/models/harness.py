"""轻量审批与不可变审计日志模型：``pipeline_approvals`` 与 ``audit_logs``。"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy import (
    Enum as SAEnum,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import ApprovalStatusEnum, RiskLevelEnum


class PipelineApproval(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """轻量流水线发布审批单（P1/P2 单人审批，P3/PROD 双人审批，数据库级禁止自批）。"""

    __tablename__ = "pipeline_approvals"
    __table_args__ = (
        CheckConstraint(
            "approver_id IS NULL OR approver_id <> requester_id",
            name="ck_pipeline_approvals_no_self_approval",
        ),
        CheckConstraint(
            "second_approver_id IS NULL OR "
            "(second_approver_id <> requester_id AND second_approver_id <> approver_id)",
            name="ck_pipeline_approvals_no_second_self_approval",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("projects.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    pipeline_version_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("pipeline_versions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    requester_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    approver_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    second_approver_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    risk_level: Mapped[RiskLevelEnum] = mapped_column(
        SAEnum(
            RiskLevelEnum,
            name="risk_level_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    version_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    required_approvals: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        server_default=text("1"),
        default=1,
    )
    status: Mapped[ApprovalStatusEnum] = mapped_column(
        SAEnum(
            ApprovalStatusEnum,
            name="approval_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'PENDING'"),
        default=ApprovalStatusEnum.PENDING,
        index=True,
    )
    request_comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    decision_comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AuditLog(UUIDPrimaryKeyMixin, Base):
    """只追加审计日志表（UPDATE/DELETE 由 PostgreSQL 触发器阻断）。"""

    __tablename__ = "audit_logs"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    actor_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    artifact_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )
