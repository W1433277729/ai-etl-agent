"""lightweight architecture: 3-role RBAC, pipeline_approvals, audit_logs, drop 9 legacy tables

Revision ID: 0005_lightweight_architecture
Revises: 0004_audit_schema_fixes
Create Date: 2026-11-25 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005_lightweight_architecture"
down_revision = "0004_audit_schema_fixes"
branch_labels = None
depends_on = None

NEW_ROLES = ("DEVELOPER", "APPROVER", "ADMIN")
NEW_DS_TYPES = ("MYSQL", "POSTGRESQL", "DORIS", "CSV", "PARQUET")
NEW_SECRET_PROVIDERS = ("LOCAL_AES_GCM",)
APPROVAL_STATUS_VALUES = ("PENDING", "PARTIALLY_APPROVED", "APPROVED", "REJECTED", "EXPIRED")
RISK_LEVEL_VALUES = ("P0_BLOCKED", "P1_LOW", "P2_MEDIUM", "P3_HIGH")


def _in_clause(column: str, values: tuple[str, ...]) -> str:
    quoted = ", ".join(f"'{item}'" for item in values)
    return f"{column} IN ({quoted})"


def upgrade() -> None:
    # 1. 新建 pipeline_approvals 与 audit_logs
    op.create_table(
        "pipeline_approvals",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "pipeline_version_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("pipeline_versions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "requester_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "approver_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "second_approver_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "risk_level",
            sa.String(32),
            sa.CheckConstraint(_in_clause("risk_level", RISK_LEVEL_VALUES), name="risk_level_enum"),
            nullable=False,
        ),
        sa.Column("version_fingerprint", sa.String(64), nullable=False),
        sa.Column(
            "required_approvals",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "status",
            sa.String(32),
            sa.CheckConstraint(
                _in_clause("status", APPROVAL_STATUS_VALUES), name="approval_status_enum"
            ),
            nullable=False,
            server_default=sa.text("'PENDING'"),
        ),
        sa.Column("request_comment", sa.Text(), nullable=True),
        sa.Column("decision_comment", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "approver_id IS NULL OR approver_id <> requester_id",
            name="ck_pipeline_approvals_no_self_approval",
        ),
        sa.CheckConstraint(
            "second_approver_id IS NULL OR "
            "(second_approver_id <> requester_id AND second_approver_id <> approver_id)",
            name="ck_pipeline_approvals_no_second_self_approval",
        ),
    )
    op.create_index("ix_pipeline_approvals_tenant_id", "pipeline_approvals", ["tenant_id"])
    op.create_index("ix_pipeline_approvals_project_id", "pipeline_approvals", ["project_id"])
    op.create_index(
        "ix_pipeline_approvals_pipeline_version_id",
        "pipeline_approvals",
        ["pipeline_version_id"],
    )
    op.create_index("ix_pipeline_approvals_requester_id", "pipeline_approvals", ["requester_id"])
    op.create_index("ix_pipeline_approvals_approver_id", "pipeline_approvals", ["approver_id"])
    op.create_index(
        "ix_pipeline_approvals_second_approver_id",
        "pipeline_approvals",
        ["second_approver_id"],
    )
    op.create_index(
        "ix_pipeline_approvals_version_fingerprint",
        "pipeline_approvals",
        ["version_fingerprint"],
    )
    op.create_index("ix_pipeline_approvals_status", "pipeline_approvals", ["status"])

    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(128), nullable=True),
        sa.Column("artifact_hash", sa.String(64), nullable=True),
        sa.Column(
            "details_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_audit_logs_tenant_id", "audit_logs", ["tenant_id"])
    op.create_index("ix_audit_logs_actor_id", "audit_logs", ["actor_id"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_resource_type", "audit_logs", ["resource_type"])
    op.create_index("ix_audit_logs_resource_id", "audit_logs", ["resource_id"])
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    op.execute(
        """
        CREATE TRIGGER trg_audit_logs_immutable
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION prevent_immutable_table_mutation();
        """
    )

    # 2. 存量角色映射与去重，重建 CHECK 约束
    op.execute("ALTER TABLE project_members DROP CONSTRAINT IF EXISTS ck_project_members_role_enum")
    op.execute("ALTER TABLE project_members DROP CONSTRAINT IF EXISTS role_enum")
    op.execute(
        """
        DELETE FROM project_members a
        USING project_members b
        WHERE a.id < b.id
          AND COALESCE(a.project_id::text, '') = COALESCE(b.project_id::text, '')
          AND a.user_id = b.user_id
          AND (
            CASE
              WHEN a.role = 'MAKER' THEN 'DEVELOPER'
              WHEN a.role IN ('DATA_APPROVER', 'SECURITY_APPROVER') THEN 'APPROVER'
              WHEN a.role IN ('OPERATOR', 'AUDITOR') THEN 'ADMIN'
              ELSE a.role
            END
          ) = (
            CASE
              WHEN b.role = 'MAKER' THEN 'DEVELOPER'
              WHEN b.role IN ('DATA_APPROVER', 'SECURITY_APPROVER') THEN 'APPROVER'
              WHEN b.role IN ('OPERATOR', 'AUDITOR') THEN 'ADMIN'
              ELSE b.role
            END
          )
        """
    )
    op.execute(
        """
        UPDATE project_members
        SET role = CASE
            WHEN role = 'MAKER' THEN 'DEVELOPER'
            WHEN role IN ('DATA_APPROVER', 'SECURITY_APPROVER') THEN 'APPROVER'
            WHEN role IN ('OPERATOR', 'AUDITOR') THEN 'ADMIN'
            ELSE role
        END
        """
    )
    op.create_check_constraint(
        "role_enum",
        "project_members",
        sa.text(_in_clause("role", NEW_ROLES)),
    )

    op.execute(
        "ALTER TABLE datasources DROP CONSTRAINT IF EXISTS ck_datasources_datasource_type_enum"
    )
    op.execute("ALTER TABLE datasources DROP CONSTRAINT IF EXISTS datasource_type_enum")
    op.execute(
        f"ALTER TABLE datasources ADD CONSTRAINT datasource_type_enum "
        f"CHECK ({_in_clause('ds_type', NEW_DS_TYPES)}) NOT VALID"
    )

    op.execute(
        "ALTER TABLE secret_references DROP CONSTRAINT IF EXISTS "
        "ck_secret_references_secret_provider_type_enum"
    )
    op.execute("ALTER TABLE secret_references DROP CONSTRAINT IF EXISTS secret_provider_type_enum")
    op.execute(
        "UPDATE secret_references SET provider_type = 'LOCAL_AES_GCM' "
        "WHERE provider_type <> 'LOCAL_AES_GCM'"
    )
    op.create_check_constraint(
        "secret_provider_type_enum",
        "secret_references",
        sa.text(_in_clause("provider_type", NEW_SECRET_PROVIDERS)),
    )

    # 3. 解除 execution_runs 旧外键并新增 approval_id
    op.execute(
        "ALTER TABLE capability_tokens DROP CONSTRAINT IF EXISTS "
        "fk_capability_tokens_consumed_by_run_id"
    )
    op.drop_column("execution_runs", "capability_jti")
    op.drop_column("execution_runs", "preparation_id")
    op.add_column(
        "execution_runs",
        sa.Column(
            "approval_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("pipeline_approvals.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_execution_runs_approval_id", "execution_runs", ["approval_id"])

    # 4. 先 DROP TRIGGER 再删除 9 张旧表
    op.execute("DROP TRIGGER IF EXISTS trg_evidence_ledger_immutable ON evidence_ledger")
    for table_name in (
        "approval_slots",
        "capability_tokens",
        "preparations",
        "transactional_outbox",
        "evidence_ledger",
        "pipeline_schedules",
        "benchmark_runs",
        "benchmark_cases",
        "security_policy_rules",
    ):
        op.execute(f"DROP TABLE IF EXISTS {table_name} CASCADE")


def downgrade() -> None:
    raise NotImplementedError("0005_lightweight_architecture 为不可逆瘦身迁移")
