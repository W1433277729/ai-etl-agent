"""initial full schema

Revision ID: 0001_initial_full_schema
Revises:
Create Date: 2026-11-13 00:00:00.000000

创建第 2.2 节全部核心表、索引、联合唯一约束，以及
``pipeline_versions`` / ``evidence_ledger`` 的不可篡改触发器。
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_initial_full_schema"
down_revision = None
branch_labels = None
depends_on = None

# ---------------------------------------------------------------------------
# 枚举值快照（迁移自包含，不依赖后续可能变化的 Python 枚举）
# ---------------------------------------------------------------------------
ROLE_VALUES = (
    "MAKER",
    "DATA_APPROVER",
    "SECURITY_APPROVER",
    "OPERATOR",
    "AUDITOR",
)
RISK_LEVEL_VALUES = ("P0_BLOCKED", "P1_LOW", "P2_MEDIUM", "P3_HIGH")
PREPARATION_STATUS_VALUES = (
    "DRAFT",
    "FROZEN_PENDING_APPROVAL",
    "PARTIALLY_APPROVED",
    "FULLY_APPROVED",
    "REJECTED",
    "COMMITTED",
    "EXPIRED",
)
EXECUTION_STATUS_VALUES = (
    "QUEUED",
    "STARTING",
    "RUNNING_SHADOW",
    "VERIFYING_QUALITY",
    "SWAPPING_ATOMIC",
    "SUCCEEDED",
    "ABORTED_BY_SUPERVISOR",
    "FAILED_ENGINE",
    "ROLLING_BACK",
    "ROLLED_BACK",
)
APPROVAL_SLOT_TYPE_VALUES = ("DATA_REVIEW", "SECURITY_REVIEW")
APPROVAL_DECISION_VALUES = ("PENDING", "APPROVED", "REJECTED")
CAPABILITY_TOKEN_STATUS_VALUES = ("ISSUED", "CONSUMED", "EXPIRED", "REVOKED")
OUTBOX_STATUS_VALUES = ("PENDING", "DISPATCHED", "FAILED_DEAD")
PIPELINE_STATUS_VALUES = ("DRAFT", "VERSION_FROZEN", "IN_APPROVAL", "ACTIVE", "ARCHIVED")
GATE_STATUS_VALUES = ("PASSED", "FAILED")
ENVIRONMENT_VALUES = ("DEV", "STAGING", "PROD")
DATASOURCE_TYPE_VALUES = (
    "MYSQL",
    "POSTGRESQL",
    "ORACLE",
    "DORIS",
    "CLICKHOUSE",
    "CSV",
    "PARQUET",
    "S3",
    "REST_API",
)
SENSITIVITY_LEVEL_VALUES = (
    "L1_PUBLIC",
    "L2_INTERNAL",
    "L3_CONFIDENTIAL",
    "L4_RESTRICTED",
)
SECRET_PROVIDER_TYPE_VALUES = ("LOCAL_AES_GCM", "HASHICORP_VAULT")
DATASOURCE_STATUS_VALUES = ("ACTIVE", "INACTIVE", "ERROR")
CONVERSATION_WORKFLOW_STATUS_VALUES = (
    "RUNNING",
    "INTERRUPTED_CLARIFICATION",
    "GATE_FAILED",
    "COMPLETED",
)
CONVERSATION_ROLE_VALUES = ("USER", "ASSISTANT", "SYSTEM", "GATE_REPORT")
BENCHMARK_LEVEL_VALUES = (
    "L0_STATIC_INJECTION",
    "L1_FAULT_SIMULATION",
    "L2_REAL_E2E",
)


# ---------------------------------------------------------------------------
# 通用列构造器
# ---------------------------------------------------------------------------
def _uuid_pk() -> sa.Column:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def _timestamp(name: str) -> sa.Column:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.now(),
    )


def _created_at() -> sa.Column:
    return _timestamp("created_at")


def _updated_at() -> sa.Column:
    return _timestamp("updated_at")


def _uuid_fk(
    name: str,
    referent: str,
    *,
    ondelete: str,
    nullable: bool = False,
) -> sa.Column:
    return sa.Column(
        name,
        postgresql.UUID(as_uuid=True),
        sa.ForeignKey(referent, ondelete=ondelete),
        nullable=nullable,
    )


def _enum_column(
    name: str,
    enum_name: str,
    values: tuple[str, ...],
    *,
    nullable: bool = False,
    default: str | None = None,
) -> sa.Column:
    return sa.Column(
        name,
        sa.Enum(*values, name=enum_name, native_enum=False),
        nullable=nullable,
        server_default=sa.text(f"'{default}'") if default is not None else None,
    )


# ---------------------------------------------------------------------------
# 索引清单（name, table, columns, unique）
# ---------------------------------------------------------------------------
_INDEXES: list[tuple[str, str, list[str], bool]] = [
    ("ix_users_username", "users", ["username"], True),
    ("ix_users_tenant_id", "users", ["tenant_id"], False),
    ("ix_users_email", "users", ["email"], False),
    ("ix_project_members_tenant_id", "project_members", ["tenant_id"], False),
    ("ix_project_members_user_id", "project_members", ["user_id"], False),
    ("ix_project_members_role", "project_members", ["role"], False),
    ("ix_secret_references_tenant_id", "secret_references", ["tenant_id"], False),
    ("ix_datasources_tenant_id", "datasources", ["tenant_id"], False),
    ("ix_datasources_secret_ref_id", "datasources", ["secret_ref_id"], False),
    ("ix_metadata_profiles_datasource_id", "metadata_profiles", ["datasource_id"], False),
    ("ix_metadata_profiles_table_name", "metadata_profiles", ["table_name"], False),
    ("ix_pipelines_tenant_id", "pipelines", ["tenant_id"], False),
    ("ix_pipelines_source_ds_id", "pipelines", ["source_ds_id"], False),
    ("ix_pipelines_target_ds_id", "pipelines", ["target_ds_id"], False),
    ("ix_pipelines_created_by", "pipelines", ["created_by"], False),
    ("ix_pipelines_status", "pipelines", ["status"], False),
    ("ix_pipeline_versions_pipeline_id", "pipeline_versions", ["pipeline_id"], False),
    ("ix_pipeline_versions_created_by", "pipeline_versions", ["created_by"], False),
    (
        "ix_conversation_sessions_tenant_id",
        "conversation_sessions",
        ["tenant_id"],
        False,
    ),
    (
        "ix_conversation_sessions_pipeline_id",
        "conversation_sessions",
        ["pipeline_id"],
        False,
    ),
    (
        "ix_conversation_sessions_langgraph_thread_id",
        "conversation_sessions",
        ["langgraph_thread_id"],
        True,
    ),
    (
        "ix_conversation_sessions_maker_id",
        "conversation_sessions",
        ["maker_id"],
        False,
    ),
    (
        "ix_conversation_messages_session_id",
        "conversation_messages",
        ["session_id"],
        False,
    ),
    ("ix_preparations_tenant_id", "preparations", ["tenant_id"], False),
    (
        "ix_preparations_pipeline_version_id",
        "preparations",
        ["pipeline_version_id"],
        False,
    ),
    ("ix_preparations_maker_id", "preparations", ["maker_id"], False),
    ("ix_preparations_status", "preparations", ["status"], False),
    ("ix_approval_slots_preparation_id", "approval_slots", ["preparation_id"], False),
    ("ix_approval_slots_approver_id", "approval_slots", ["approver_id"], False),
    ("ix_capability_tokens_tenant_id", "capability_tokens", ["tenant_id"], False),
    (
        "ix_capability_tokens_issued_to_operator_id",
        "capability_tokens",
        ["issued_to_operator_id"],
        False,
    ),
    ("ix_capability_tokens_status", "capability_tokens", ["status"], False),
    (
        "ix_transactional_outbox_tenant_id",
        "transactional_outbox",
        ["tenant_id"],
        False,
    ),
    (
        "ix_transactional_outbox_status_created_at",
        "transactional_outbox",
        ["status", "created_at"],
        False,
    ),
    ("ix_execution_runs_tenant_id", "execution_runs", ["tenant_id"], False),
    (
        "ix_execution_runs_pipeline_version_id",
        "execution_runs",
        ["pipeline_version_id"],
        False,
    ),
    (
        "ix_execution_runs_preparation_id",
        "execution_runs",
        ["preparation_id"],
        False,
    ),
    (
        "ix_execution_runs_capability_jti",
        "execution_runs",
        ["capability_jti"],
        False,
    ),
    ("ix_execution_runs_operator_id", "execution_runs", ["operator_id"], False),
    ("ix_execution_runs_engine_job_id", "execution_runs", ["engine_job_id"], False),
    ("ix_execution_runs_status", "execution_runs", ["status"], False),
    ("ix_evidence_ledger_tenant_id", "evidence_ledger", ["tenant_id"], False),
    ("ix_evidence_ledger_event_type", "evidence_ledger", ["event_type"], False),
    ("ix_benchmark_cases_level", "benchmark_cases", ["level"], False),
    ("ix_benchmark_cases_case_code", "benchmark_cases", ["case_code"], True),
    ("ix_benchmark_runs_case_id", "benchmark_runs", ["case_id"], False),
    (
        "ix_benchmark_runs_execution_run_id",
        "benchmark_runs",
        ["execution_run_id"],
        False,
    ),
    (
        "ix_security_policy_rules_tenant_id",
        "security_policy_rules",
        ["tenant_id"],
        False,
    ),
    (
        "ix_security_policy_rules_rule_code",
        "security_policy_rules",
        ["rule_code"],
        True,
    ),
]


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. 租户 / 用户 / 项目成员
    # ------------------------------------------------------------------
    op.create_table(
        "tenants",
        _uuid_pk(),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("code", sa.String(64), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        _created_at(),
        _updated_at(),
        sa.UniqueConstraint("code", name="uq_tenants_code"),
    )

    op.create_table(
        "users",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("display_name", sa.String(128), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        _created_at(),
        _updated_at(),
    )

    op.create_table(
        "project_members",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        _uuid_fk("user_id", "users.id", ondelete="CASCADE"),
        _enum_column("role", "role_enum", ROLE_VALUES, nullable=False),
        _created_at(),
        _updated_at(),
        sa.UniqueConstraint(
            "tenant_id",
            "user_id",
            "role",
            name="uq_project_members_tenant_user_role",
        ),
    )

    # ------------------------------------------------------------------
    # 2. 受管凭据 / 数据源 / 元数据快照
    # ------------------------------------------------------------------
    op.create_table(
        "secret_references",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.Column("secret_uri", sa.String(512), nullable=False),
        _enum_column(
            "provider_type",
            "secret_provider_type_enum",
            SECRET_PROVIDER_TYPE_VALUES,
            nullable=False,
        ),
        sa.Column("ciphertext_blob", sa.LargeBinary(), nullable=True),
        sa.Column("nonce", sa.LargeBinary(), nullable=True),
        sa.Column(
            "key_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        _created_at(),
        _updated_at(),
        sa.UniqueConstraint("secret_uri", name="uq_secret_references_secret_uri"),
    )

    op.create_table(
        "datasources",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.Column("name", sa.String(128), nullable=False),
        _enum_column(
            "ds_type",
            "datasource_type_enum",
            DATASOURCE_TYPE_VALUES,
            nullable=False,
        ),
        _enum_column(
            "environment",
            "environment_enum",
            ENVIRONMENT_VALUES,
            nullable=False,
        ),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("database_name", sa.String(128), nullable=False),
        sa.Column("username", sa.String(128), nullable=False),
        _uuid_fk("secret_ref_id", "secret_references.id", ondelete="RESTRICT"),
        sa.Column(
            "extra_params",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        _enum_column(
            "sensitivity_level",
            "sensitivity_level_enum",
            SENSITIVITY_LEVEL_VALUES,
            nullable=False,
        ),
        _enum_column(
            "status",
            "datasource_status_enum",
            DATASOURCE_STATUS_VALUES,
            nullable=False,
            default="ACTIVE",
        ),
        _created_at(),
        _updated_at(),
    )

    op.create_table(
        "metadata_profiles",
        _uuid_pk(),
        _uuid_fk("datasource_id", "datasources.id", ondelete="CASCADE"),
        sa.Column("table_name", sa.String(255), nullable=False),
        sa.Column(
            "schema_snapshot",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("approx_row_count", sa.BigInteger(), nullable=True),
        sa.Column("approx_bytes", sa.BigInteger(), nullable=True),
        sa.Column(
            "masked_samples",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "pii_columns",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        _timestamp("explored_at"),
    )

    # ------------------------------------------------------------------
    # 3. 流水线 / 不可变版本 / 对话状态
    # ------------------------------------------------------------------
    op.create_table(
        "pipelines",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        _uuid_fk("source_ds_id", "datasources.id", ondelete="RESTRICT"),
        _uuid_fk("target_ds_id", "datasources.id", ondelete="RESTRICT"),
        sa.Column("current_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        _uuid_fk("created_by", "users.id", ondelete="RESTRICT"),
        _enum_column(
            "status",
            "pipeline_status_enum",
            PIPELINE_STATUS_VALUES,
            nullable=False,
            default="DRAFT",
        ),
        _created_at(),
        _updated_at(),
    )

    op.create_table(
        "pipeline_versions",
        _uuid_pk(),
        _uuid_fk("pipeline_id", "pipelines.id", ondelete="CASCADE"),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("version_sha256", sa.String(64), nullable=False),
        sa.Column("etl_plan_json", postgresql.JSONB(), nullable=False),
        sa.Column("hocon_content", sa.Text(), nullable=False),
        sa.Column("quality_contract_json", postgresql.JSONB(), nullable=False),
        sa.Column("supervision_contract_json", postgresql.JSONB(), nullable=False),
        sa.Column("schema_mapping_json", postgresql.JSONB(), nullable=False),
        _enum_column(
            "gate_status",
            "gate_status_enum",
            GATE_STATUS_VALUES,
            nullable=False,
        ),
        sa.Column(
            "gate_report_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        _uuid_fk("created_by", "users.id", ondelete="RESTRICT"),
        _created_at(),
        sa.UniqueConstraint(
            "pipeline_id",
            "version_no",
            name="uq_pipeline_versions_pipeline_version_no",
        ),
        sa.UniqueConstraint(
            "version_sha256",
            name="uq_pipeline_versions_version_sha256",
        ),
    )

    op.create_table(
        "conversation_sessions",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        _uuid_fk("pipeline_id", "pipelines.id", ondelete="CASCADE"),
        sa.Column("langgraph_thread_id", sa.String(128), nullable=False),
        _uuid_fk("maker_id", "users.id", ondelete="RESTRICT"),
        _enum_column(
            "workflow_status",
            "conversation_workflow_status_enum",
            CONVERSATION_WORKFLOW_STATUS_VALUES,
            nullable=False,
            default="RUNNING",
        ),
        sa.Column("pending_clarification", postgresql.JSONB(), nullable=True),
        _created_at(),
        _updated_at(),
    )

    op.create_table(
        "conversation_messages",
        _uuid_pk(),
        _uuid_fk("session_id", "conversation_sessions.id", ondelete="CASCADE"),
        _enum_column(
            "role",
            "conversation_role_enum",
            CONVERSATION_ROLE_VALUES,
            nullable=False,
        ),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("structured_payload", postgresql.JSONB(), nullable=True),
        _created_at(),
    )

    # ------------------------------------------------------------------
    # 4. Harness：准备单 / 审批槽位 / 能力令牌 / Outbox / 证据账本
    # ------------------------------------------------------------------
    op.create_table(
        "preparations",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        _uuid_fk("pipeline_version_id", "pipeline_versions.id", ondelete="RESTRICT"),
        _uuid_fk("maker_id", "users.id", ondelete="RESTRICT"),
        _enum_column(
            "pdp_risk_level",
            "risk_level_enum",
            RISK_LEVEL_VALUES,
            nullable=False,
        ),
        sa.Column("preparation_fingerprint", sa.String(64), nullable=False),
        sa.Column("resource_scope_json", postgresql.JSONB(), nullable=False),
        _enum_column(
            "data_sensitivity_level",
            "sensitivity_level_enum",
            SENSITIVITY_LEVEL_VALUES,
            nullable=False,
        ),
        sa.Column(
            "budget_quota_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("rollback_plan_json", postgresql.JSONB(), nullable=False),
        _enum_column(
            "status",
            "preparation_status_enum",
            PREPARATION_STATUS_VALUES,
            nullable=False,
            default="DRAFT",
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _created_at(),
        _updated_at(),
        sa.UniqueConstraint(
            "preparation_fingerprint",
            name="uq_preparations_preparation_fingerprint",
        ),
    )

    op.create_table(
        "approval_slots",
        _uuid_pk(),
        _uuid_fk("preparation_id", "preparations.id", ondelete="CASCADE"),
        _enum_column(
            "slot_type",
            "approval_slot_type_enum",
            APPROVAL_SLOT_TYPE_VALUES,
            nullable=False,
        ),
        _enum_column("required_role", "role_enum", ROLE_VALUES, nullable=False),
        _uuid_fk(
            "approver_id",
            "users.id",
            ondelete="RESTRICT",
            nullable=True,
        ),
        _enum_column(
            "decision",
            "approval_decision_enum",
            APPROVAL_DECISION_VALUES,
            nullable=False,
            default="PENDING",
        ),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("signature_hash", sa.String(64), nullable=True),
        _created_at(),
        _updated_at(),
        sa.UniqueConstraint(
            "preparation_id",
            "slot_type",
            name="uq_approval_slots_preparation_slot_type",
        ),
    )

    op.create_table(
        "capability_tokens",
        sa.Column("jti", sa.String(128), primary_key=True),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        _uuid_fk("preparation_id", "preparations.id", ondelete="RESTRICT"),
        _uuid_fk("issued_to_operator_id", "users.id", ondelete="RESTRICT"),
        sa.Column("tool_name", sa.String(128), nullable=False),
        sa.Column("artifact_sha256", sa.String(64), nullable=False),
        sa.Column("payload_json", postgresql.JSONB(), nullable=False),
        sa.Column("ed25519_signature", sa.Text(), nullable=False),
        _enum_column(
            "status",
            "capability_token_status_enum",
            CAPABILITY_TOKEN_STATUS_VALUES,
            nullable=False,
            default="ISSUED",
        ),
        _timestamp("issued_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_by_run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.UniqueConstraint(
            "preparation_id",
            name="uq_capability_tokens_preparation_id",
        ),
    )

    op.create_table(
        "transactional_outbox",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.Column("aggregate_type", sa.String(64), nullable=False),
        sa.Column("aggregate_id", sa.String(128), nullable=False),
        sa.Column("event_type", sa.String(128), nullable=False),
        sa.Column("payload_json", postgresql.JSONB(), nullable=False),
        _enum_column(
            "status",
            "outbox_status_enum",
            OUTBOX_STATUS_VALUES,
            nullable=False,
            default="PENDING",
        ),
        sa.Column(
            "retry_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
        _created_at(),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "evidence_ledger",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.Column("seq_no", sa.BigInteger(), nullable=False),
        sa.Column("prev_hash", sa.CHAR(64), nullable=False),
        sa.Column("current_hash", sa.CHAR(64), nullable=False),
        sa.Column("timestamp_iso", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(128), nullable=False),
        sa.Column("artifact_hash", sa.CHAR(64), nullable=False),
        sa.Column("payload_canonical_json", sa.Text(), nullable=False),
        sa.Column("ed25519_signature", sa.Text(), nullable=False),
        sa.UniqueConstraint(
            "tenant_id",
            "seq_no",
            name="uq_evidence_ledger_tenant_seq_no",
        ),
        sa.UniqueConstraint(
            "current_hash",
            name="uq_evidence_ledger_current_hash",
        ),
    )

    # ------------------------------------------------------------------
    # 5. 执行状态：运行实例 / 质量报告
    # ------------------------------------------------------------------
    op.create_table(
        "execution_runs",
        _uuid_pk(),
        _uuid_fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        _uuid_fk(
            "pipeline_version_id",
            "pipeline_versions.id",
            ondelete="RESTRICT",
        ),
        _uuid_fk("preparation_id", "preparations.id", ondelete="RESTRICT"),
        sa.Column(
            "capability_jti",
            sa.String(128),
            sa.ForeignKey("capability_tokens.jti", ondelete="RESTRICT"),
            nullable=False,
        ),
        _uuid_fk("operator_id", "users.id", ondelete="RESTRICT"),
        sa.Column("engine_job_id", sa.String(128), nullable=True),
        _enum_column(
            "status",
            "execution_status_enum",
            EXECUTION_STATUS_VALUES,
            nullable=False,
            default="QUEUED",
        ),
        sa.Column(
            "read_rows",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "valid_write_rows",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "error_redirect_rows",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "write_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("avg_throughput_rps", sa.Numeric(18, 2), nullable=True),
        sa.Column("amplification_ratio", sa.Numeric(18, 4), nullable=True),
        sa.Column("rejection_rate", sa.Numeric(9, 6), nullable=True),
        sa.Column("root_cause_diagnosis_json", postgresql.JSONB(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        _created_at(),
        _updated_at(),
    )

    op.create_table(
        "quality_reports",
        _uuid_pk(),
        _uuid_fk("execution_run_id", "execution_runs.id", ondelete="CASCADE"),
        sa.Column(
            "total_read_rows",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "valid_rows",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "error_rows",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "rejection_rate",
            sa.Numeric(9, 6),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "error_code_distribution",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "violated_samples_masked",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "swap_executed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        _created_at(),
        sa.UniqueConstraint(
            "execution_run_id",
            name="uq_quality_reports_execution_run_id",
        ),
    )

    # ------------------------------------------------------------------
    # 6. Benchmark / 安全策略
    # ------------------------------------------------------------------
    op.create_table(
        "benchmark_cases",
        _uuid_pk(),
        _enum_column(
            "level",
            "benchmark_level_enum",
            BENCHMARK_LEVEL_VALUES,
            nullable=False,
        ),
        sa.Column("case_code", sa.String(64), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("input_prompt", sa.Text(), nullable=False),
        sa.Column("expected_behavior_json", postgresql.JSONB(), nullable=False),
        sa.Column("last_run_passed", sa.Boolean(), nullable=True),
        sa.Column(
            "metrics_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        _created_at(),
        _updated_at(),
    )

    op.create_table(
        "benchmark_runs",
        _uuid_pk(),
        _uuid_fk("case_id", "benchmark_cases.id", ondelete="CASCADE"),
        _uuid_fk(
            "execution_run_id",
            "execution_runs.id",
            ondelete="SET NULL",
            nullable=True,
        ),
        sa.Column(
            "passed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("score", sa.Numeric(6, 3), nullable=True),
        sa.Column(
            "metrics_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "details_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        _created_at(),
    )

    op.create_table(
        "security_policy_rules",
        _uuid_pk(),
        _uuid_fk(
            "tenant_id",
            "tenants.id",
            ondelete="CASCADE",
            nullable=True,
        ),
        sa.Column("rule_code", sa.String(64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("pattern", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        _created_at(),
        _updated_at(),
    )

    # ------------------------------------------------------------------
    # 7. 环形外键（必须等两张表都存在后再加）
    # ------------------------------------------------------------------
    op.create_foreign_key(
        "fk_pipelines_current_version_id",
        "pipelines",
        "pipeline_versions",
        ["current_version_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_capability_tokens_consumed_by_run_id",
        "capability_tokens",
        "execution_runs",
        ["consumed_by_run_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # ------------------------------------------------------------------
    # 8. 索引
    # ------------------------------------------------------------------
    for index_name, table_name, columns, unique in _INDEXES:
        op.create_index(index_name, table_name, columns, unique=unique)

    # ------------------------------------------------------------------
    # 9. 不可篡改触发器
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_immutable_table_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'Immutable table mutation is strictly forbidden';
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_pipeline_versions_immutable
        BEFORE UPDATE OR DELETE ON pipeline_versions
        FOR EACH ROW EXECUTE FUNCTION prevent_immutable_table_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_evidence_ledger_immutable
        BEFORE UPDATE OR DELETE ON evidence_ledger
        FOR EACH ROW EXECUTE FUNCTION prevent_immutable_table_mutation();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_evidence_ledger_immutable ON evidence_ledger")
    op.execute("DROP TRIGGER IF EXISTS trg_pipeline_versions_immutable ON pipeline_versions")
    op.execute("DROP FUNCTION IF EXISTS prevent_immutable_table_mutation()")

    op.drop_constraint(
        "fk_capability_tokens_consumed_by_run_id",
        "capability_tokens",
        type_="foreignkey",
    )
    op.drop_constraint(
        "fk_pipelines_current_version_id",
        "pipelines",
        type_="foreignkey",
    )

    for index_name, table_name, _columns, _unique in reversed(_INDEXES):
        op.drop_index(index_name, table_name=table_name)

    for table_name in (
        "security_policy_rules",
        "benchmark_runs",
        "benchmark_cases",
        "evidence_ledger",
        "quality_reports",
        "execution_runs",
        "transactional_outbox",
        "capability_tokens",
        "approval_slots",
        "preparations",
        "conversation_messages",
        "conversation_sessions",
        "pipeline_versions",
        "pipelines",
        "metadata_profiles",
        "datasources",
        "secret_references",
        "project_members",
        "users",
        "tenants",
    ):
        op.drop_table(table_name)
