"""Harness 安全内核模型：准备单、审批槽位、能力令牌、Outbox 与证据账本。"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CHAR,
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy import (
    Enum as SAEnum,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import (
    ApprovalDecisionEnum,
    ApprovalSlotTypeEnum,
    CapabilityTokenStatusEnum,
    OutboxStatusEnum,
    PreparationStatusEnum,
    RiskLevelEnum,
    RoleEnum,
    SensitivityLevelEnum,
)


class Preparation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """准备单：冻结影响范围、回滚方案与风险等级，等待四眼审批。"""

    __tablename__ = "preparations"
    __table_args__ = (
        Index(
            "uq_preparations_active_fingerprint",
            "preparation_fingerprint",
            unique=True,
            postgresql_where=text(
                "status IN ('FROZEN_PENDING_APPROVAL', 'PARTIALLY_APPROVED', 'FULLY_APPROVED')"
            ),
            sqlite_where=text(
                "status IN ('FROZEN_PENDING_APPROVAL', 'PARTIALLY_APPROVED', 'FULLY_APPROVED')"
            ),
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
    maker_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    pdp_risk_level: Mapped[RiskLevelEnum] = mapped_column(
        SAEnum(
            RiskLevelEnum,
            name="risk_level_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    preparation_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_scope_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    data_sensitivity_level: Mapped[SensitivityLevelEnum] = mapped_column(
        SAEnum(
            SensitivityLevelEnum,
            name="sensitivity_level_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    budget_quota_json: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    rollback_plan_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    status: Mapped[PreparationStatusEnum] = mapped_column(
        SAEnum(
            PreparationStatusEnum,
            name="preparation_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'DRAFT'"),
        default=PreparationStatusEnum.DRAFT,
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    approval_slots: Mapped[list[ApprovalSlot]] = relationship(
        back_populates="preparation",
        cascade="all, delete-orphan",
    )


class ApprovalSlot(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """审批槽位；联合唯一 ``(preparation_id, slot_type)``。"""

    __tablename__ = "approval_slots"
    __table_args__ = (
        UniqueConstraint(
            "preparation_id",
            "slot_type",
            name="uq_approval_slots_preparation_slot_type",
        ),
    )

    preparation_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("preparations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    slot_type: Mapped[ApprovalSlotTypeEnum] = mapped_column(
        SAEnum(
            ApprovalSlotTypeEnum,
            name="approval_slot_type_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    required_role: Mapped[RoleEnum] = mapped_column(
        SAEnum(RoleEnum, name="role_enum", native_enum=False, validate_strings=True),
        nullable=False,
    )
    approver_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    decision: Mapped[ApprovalDecisionEnum] = mapped_column(
        SAEnum(
            ApprovalDecisionEnum,
            name="approval_decision_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'PENDING'"),
        default=ApprovalDecisionEnum.PENDING,
    )
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    signature_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    preparation: Mapped[Preparation] = relationship(back_populates="approval_slots")


class CapabilityToken(Base):
    """Ed25519 单次能力令牌；``jti`` 为主键，同一 ``preparation_id`` 仅允许一枚执行令牌。"""

    __tablename__ = "capability_tokens"
    __table_args__ = (
        Index(
            "uq_capability_tokens_submit_preparation_id",
            "preparation_id",
            unique=True,
            postgresql_where=text("tool_name = 'seatunnel.execute_pipeline'"),
            sqlite_where=text("tool_name = 'seatunnel.execute_pipeline'"),
        ),
    )

    jti: Mapped[str] = mapped_column(String(128), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    preparation_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("preparations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    issued_to_operator_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    ed25519_signature: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[CapabilityTokenStatusEnum] = mapped_column(
        SAEnum(
            CapabilityTokenStatusEnum,
            name="capability_token_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'ISSUED'"),
        default=CapabilityTokenStatusEnum.ISSUED,
        index=True,
    )
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_by_run_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey(
            "execution_runs.id",
            use_alter=True,
            name="fk_capability_tokens_consumed_by_run_id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )


class TransactionalOutbox(UUIDPrimaryKeyMixin, Base):
    """Transactional Outbox 事件；与业务状态在同一事务内写入。"""

    __tablename__ = "transactional_outbox"
    __table_args__ = (
        Index(
            "ix_transactional_outbox_status_created_at",
            "status",
            "created_at",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    aggregate_type: Mapped[str] = mapped_column(String(64), nullable=False)
    aggregate_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    status: Mapped[OutboxStatusEnum] = mapped_column(
        SAEnum(
            OutboxStatusEnum,
            name="outbox_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'PENDING'"),
        default=OutboxStatusEnum.PENDING,
    )
    retry_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0"), default=0
    )
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EvidenceLedger(UUIDPrimaryKeyMixin, Base):
    """不可篡改证据账本；只允许 INSERT，UPDATE/DELETE 由数据库触发器阻断。"""

    __tablename__ = "evidence_ledger"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "seq_no",
            name="uq_evidence_ledger_tenant_seq_no",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    seq_no: Mapped[int] = mapped_column(BigInteger, nullable=False)
    prev_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    current_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, unique=True)
    timestamp_iso: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    artifact_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    payload_canonical_json: Mapped[str] = mapped_column(Text, nullable=False)
    ed25519_signature: Mapped[str] = mapped_column(Text, nullable=False)
