"""execution logs, pause flag and pipeline schedules

Revision ID: 0003_ops_control_and_schedules
Revises: 0002_projects_project_scope
Create Date: 2026-11-16 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_ops_control_and_schedules"
down_revision = "0002_projects_project_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "execution_runs",
        sa.Column("paused", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "execution_runs",
        sa.Column(
            "log_tail",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )

    op.create_table(
        "pipeline_schedules",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("pipeline_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("pipeline_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("cron_expression", sa.String(length=128), nullable=False),
        sa.Column(
            "timezone",
            sa.String(length=64),
            server_default=sa.text("'UTC'"),
            nullable=False,
        ),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["pipeline_id"], ["pipelines.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["pipeline_version_id"], ["pipeline_versions.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_pipeline_schedules_tenant_id", "pipeline_schedules", ["tenant_id"], unique=False
    )
    op.create_index(
        "ix_pipeline_schedules_project_id", "pipeline_schedules", ["project_id"], unique=False
    )
    op.create_index(
        "ix_pipeline_schedules_pipeline_id", "pipeline_schedules", ["pipeline_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_pipeline_schedules_pipeline_id", table_name="pipeline_schedules")
    op.drop_index("ix_pipeline_schedules_project_id", table_name="pipeline_schedules")
    op.drop_index("ix_pipeline_schedules_tenant_id", table_name="pipeline_schedules")
    op.drop_table("pipeline_schedules")
    op.drop_column("execution_runs", "log_tail")
    op.drop_column("execution_runs", "paused")
