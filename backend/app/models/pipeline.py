"""流水线、不可变版本与对话状态模型。"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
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
    ConversationRoleEnum,
    ConversationWorkflowStatusEnum,
    GateStatusEnum,
    PipelineStatusEnum,
)


class Pipeline(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """流水线定义；``current_version_id`` 指向当前生效的冻结版本。"""

    __tablename__ = "pipelines"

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
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_ds_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("datasources.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    target_ds_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("datasources.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    current_version_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey(
            "pipeline_versions.id",
            use_alter=True,
            name="fk_pipelines_current_version_id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    status: Mapped[PipelineStatusEnum] = mapped_column(
        SAEnum(
            PipelineStatusEnum,
            name="pipeline_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'DRAFT'"),
        default=PipelineStatusEnum.DRAFT,
        index=True,
    )

    versions: Mapped[list[PipelineVersion]] = relationship(
        back_populates="pipeline",
        cascade="all, delete-orphan",
        foreign_keys="PipelineVersion.pipeline_id",
    )


class PipelineVersion(UUIDPrimaryKeyMixin, Base):
    """不可变制品版本；只允许 INSERT，UPDATE/DELETE 由数据库触发器阻断。"""

    __tablename__ = "pipeline_versions"
    __table_args__ = (
        UniqueConstraint(
            "pipeline_id",
            "version_no",
            name="uq_pipeline_versions_pipeline_version_no",
        ),
    )

    pipeline_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("pipelines.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version_no: Mapped[int] = mapped_column(Integer, nullable=False)
    version_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    etl_plan_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    hocon_content: Mapped[str] = mapped_column(Text, nullable=False)
    quality_contract_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    supervision_contract_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    schema_mapping_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    gate_status: Mapped[GateStatusEnum] = mapped_column(
        SAEnum(
            GateStatusEnum,
            name="gate_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    gate_report_json: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    pipeline: Mapped[Pipeline] = relationship(
        back_populates="versions",
        foreign_keys=[pipeline_id],
    )


class ConversationSession(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """对话状态层：与 LangGraph thread 一一对应。"""

    __tablename__ = "conversation_sessions"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    pipeline_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("pipelines.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    langgraph_thread_id: Mapped[str] = mapped_column(
        String(128), nullable=False, unique=True, index=True
    )
    maker_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    workflow_status: Mapped[ConversationWorkflowStatusEnum] = mapped_column(
        SAEnum(
            ConversationWorkflowStatusEnum,
            name="conversation_workflow_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'RUNNING'"),
        default=ConversationWorkflowStatusEnum.RUNNING,
    )
    pending_clarification: Mapped[dict[str, object] | None] = mapped_column(JSONB, nullable=True)

    messages: Mapped[list[ConversationMessage]] = relationship(
        back_populates="session",
        cascade="all, delete-orphan",
    )


class ConversationMessage(UUIDPrimaryKeyMixin, Base):
    """对话消息；``structured_payload`` 保存澄清表单/门禁报告等结构化内容。"""

    __tablename__ = "conversation_messages"

    session_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("conversation_sessions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[ConversationRoleEnum] = mapped_column(
        SAEnum(
            ConversationRoleEnum,
            name="conversation_role_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    structured_payload: Mapped[dict[str, object] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    session: Mapped[ConversationSession] = relationship(back_populates="messages")


class PipelineSchedule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Pipeline 调度配置（Cron）。一期仅保存配置与下次触发时间，自动执行需接入服务账号审批。"""

    __tablename__ = "pipeline_schedules"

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
    pipeline_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("pipelines.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    pipeline_version_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("pipeline_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    cron_expression: Mapped[str] = mapped_column(String(128), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, server_default=text("'UTC'"))
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true"), default=True
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
