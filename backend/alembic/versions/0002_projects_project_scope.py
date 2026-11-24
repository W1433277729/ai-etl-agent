"""projects and project scoping

Revision ID: 0002_projects_project_scope
Revises: 0001_initial_full_schema
Create Date: 2026-11-16 00:00:00.000000

新增租户内项目、项目成员绑定，以及数据源 / Pipeline / Preparation /
ExecutionRun 的 ``project_id`` 归属字段。已有租户自动获得一个默认项目，
历史数据归入默认项目，保证升级后资源仍然可见。
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002_projects_project_scope"
down_revision = "0001_initial_full_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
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
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "code", name="uq_projects_tenant_code"),
    )
    op.create_index("ix_projects_tenant_id", "projects", ["tenant_id"], unique=False)

    # 项目成员增加项目归属；保留 tenant_id 兼容既有审计与查询。
    op.add_column(
        "project_members",
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_project_members_project_id",
        "project_members",
        "projects",
        ["project_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_index(
        "ix_project_members_project_id",
        "project_members",
        ["project_id"],
        unique=False,
    )

    for table in ("datasources", "pipelines", "preparations", "execution_runs"):
        op.add_column(
            table,
            sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=True),
        )
        op.create_foreign_key(
            f"fk_{table}_project_id",
            table,
            "projects",
            ["project_id"],
            ["id"],
            ondelete="SET NULL",
        )
        op.create_index(
            f"ix_{table}_project_id",
            table,
            ["project_id"],
            unique=False,
        )

    # 每个租户生成一个默认项目。
    op.execute(
        """
        INSERT INTO projects (id, tenant_id, name, code, description, is_active)
        SELECT gen_random_uuid(), t.id, '默认项目', 'default', '升级自动生成', true
        FROM tenants t
        WHERE NOT EXISTS (
            SELECT 1 FROM projects p WHERE p.tenant_id = t.id AND p.code = 'default'
        )
        """
    )
    op.execute(
        """
        UPDATE project_members pm
        SET project_id = p.id
        FROM projects p
        WHERE p.tenant_id = pm.tenant_id AND p.code = 'default' AND pm.project_id IS NULL
        """
    )
    for table in ("datasources", "pipelines", "preparations", "execution_runs"):
        op.execute(
            f"""
            UPDATE {table} r
            SET project_id = p.id
            FROM projects p
            WHERE p.tenant_id = r.tenant_id AND p.code = 'default' AND r.project_id IS NULL
            """
        )

    # 角色唯一约束改为项目维度。
    op.drop_constraint(
        "uq_project_members_tenant_user_role",
        "project_members",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_project_members_project_user_role",
        "project_members",
        ["project_id", "user_id", "role"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_project_members_project_user_role",
        "project_members",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_project_members_tenant_user_role",
        "project_members",
        ["tenant_id", "user_id", "role"],
    )
    for table in ("execution_runs", "preparations", "pipelines", "datasources"):
        op.drop_index(f"ix_{table}_project_id", table_name=table)
        op.drop_constraint(f"fk_{table}_project_id", table, type_="foreignkey")
        op.drop_column(table, "project_id")
    op.drop_index("ix_project_members_project_id", table_name="project_members")
    op.drop_constraint("fk_project_members_project_id", "project_members", type_="foreignkey")
    op.drop_column("project_members", "project_id")
    op.drop_index("ix_projects_tenant_id", table_name="projects")
    op.drop_table("projects")
