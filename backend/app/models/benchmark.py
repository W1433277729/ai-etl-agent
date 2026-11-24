"""Benchmark 评测与安全策略模型。"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Numeric,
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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import BenchmarkLevelEnum


class BenchmarkCase(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """分层评测用例（L0/L1/L2）。"""

    __tablename__ = "benchmark_cases"

    level: Mapped[BenchmarkLevelEnum] = mapped_column(
        SAEnum(
            BenchmarkLevelEnum,
            name="benchmark_level_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        index=True,
    )
    case_code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    input_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    expected_behavior_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    last_run_passed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    metrics_json: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )

    runs: Mapped[list[BenchmarkRunResult]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
    )


class BenchmarkRunResult(UUIDPrimaryKeyMixin, Base):
    """单次评测结果。"""

    __tablename__ = "benchmark_runs"

    case_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("benchmark_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    execution_run_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("execution_runs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    passed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false"), default=False
    )
    score: Mapped[Decimal | None] = mapped_column(Numeric(6, 3), nullable=True)
    metrics_json: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    details_json: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    case: Mapped[BenchmarkCase] = relationship(back_populates="runs")


class SecurityPolicyRule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """可动态进化的安全策略规则（按租户或全局作用域唯一）。"""

    __tablename__ = "security_policy_rules"
    __table_args__ = (
        Index(
            "uq_security_policy_rules_tenant_rule_code",
            "tenant_id",
            "rule_code",
            unique=True,
            postgresql_where=text("tenant_id IS NOT NULL"),
            sqlite_where=text("tenant_id IS NOT NULL"),
        ),
        Index(
            "uq_security_policy_rules_global_rule_code",
            "rule_code",
            unique=True,
            postgresql_where=text("tenant_id IS NULL"),
            sqlite_where=text("tenant_id IS NULL"),
        ),
    )

    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true"), default=True
    )
