"""执行状态层模型：物理运行实例与质量报告。"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Numeric,
    String,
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
from app.models.enums import ExecutionStatusEnum


class ExecutionRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """一次物理运行实例；与 Preparation、CapabilityToken 严格绑定。"""

    __tablename__ = "execution_runs"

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
    preparation_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("preparations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    capability_jti: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("capability_tokens.jti", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    operator_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    engine_job_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    status: Mapped[ExecutionStatusEnum] = mapped_column(
        SAEnum(
            ExecutionStatusEnum,
            name="execution_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'QUEUED'"),
        default=ExecutionStatusEnum.QUEUED,
        index=True,
    )
    read_rows: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    valid_write_rows: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    error_redirect_rows: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    write_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    avg_throughput_rps: Mapped[Decimal | None] = mapped_column(Numeric(18, 2), nullable=True)
    amplification_ratio: Mapped[Decimal | None] = mapped_column(Numeric(18, 4), nullable=True)
    rejection_rate: Mapped[Decimal | None] = mapped_column(Numeric(9, 6), nullable=True)
    root_cause_diagnosis_json: Mapped[dict[str, object] | None] = mapped_column(
        JSONB, nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    paused: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false"), default=False
    )
    log_tail: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'[]'::jsonb"),
        default=list,
    )

    quality_report: Mapped[QualityReport | None] = relationship(
        back_populates="execution_run",
        cascade="all, delete-orphan",
        uselist=False,
    )


class QualityReport(UUIDPrimaryKeyMixin, Base):
    """质量契约分流汇总；``execution_run_id`` 唯一。"""

    __tablename__ = "quality_reports"

    execution_run_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("execution_runs.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    total_read_rows: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    valid_rows: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    error_rows: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0"), default=0
    )
    rejection_rate: Mapped[Decimal] = mapped_column(
        Numeric(9, 6), nullable=False, server_default=text("0"), default=Decimal("0")
    )
    error_code_distribution: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    violated_samples_masked: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'[]'::jsonb"),
        default=list,
    )
    swap_executed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false"), default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    execution_run: Mapped[ExecutionRun] = relationship(back_populates="quality_report")
