"""audit schema fixes: datasource enum, capability/preparation partial unique, policy tenant scope

Revision ID: 0004_audit_schema_fixes
Revises: 0003_ops_control_and_schedules
Create Date: 2026-11-24 00:00:00.000000

修复后端审计发现的四项数据库模式/约束漂移：
- T1-05：重建 ``datasources.ds_type`` 的 ``datasource_type_enum`` CHECK 约束，
  补全 ``JSON`` / ``EXCEL``；
- X-02 ：将 ``capability_tokens`` 从全局 ``uq_capability_tokens_preparation_id`` 改为仅对
  ``tool_name = 'seatunnel.execute_pipeline'`` 唯一的部分唯一索引，
  允许同准备单额外签发受管回滚令牌；
- T3-04：将 ``preparations.preparation_fingerprint`` 改为仅覆盖活跃状态
  （``FROZEN_PENDING_APPROVAL`` / ``PARTIALLY_APPROVED`` / ``FULLY_APPROVED``）的部分唯一索引；
- T1-02：将 ``security_policy_rules`` 从全局唯一 ``ix_security_policy_rules_rule_code``
  改为租户作用域与全局（``tenant_id IS NULL``）互补部分唯一索引（兼容 PostgreSQL 与 SQLite）。
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_audit_schema_fixes"
down_revision = "0003_ops_control_and_schedules"
branch_labels = None
depends_on = None

LEGACY_DATASOURCE_TYPE_VALUES = (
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

UPDATED_DATASOURCE_TYPE_VALUES = (
    "MYSQL",
    "POSTGRESQL",
    "ORACLE",
    "DORIS",
    "CLICKHOUSE",
    "CSV",
    "JSON",
    "PARQUET",
    "EXCEL",
    "S3",
    "REST_API",
)

_ACTIVE_PREPARATION_FILTER = (
    "status IN ('FROZEN_PENDING_APPROVAL', 'PARTIALLY_APPROVED', 'FULLY_APPROVED')"
)
_SUBMIT_CAPABILITY_FILTER = "tool_name = 'seatunnel.execute_pipeline'"


def _is_sqlite() -> bool:
    bind = op.get_bind()
    return bind is not None and bind.dialect.name == "sqlite"


def _sql_in_list(values: tuple[str, ...]) -> str:
    quoted = ", ".join(f"'{item}'" for item in values)
    return f"ds_type IN ({quoted})"


def upgrade() -> None:
    is_sqlite = _is_sqlite()

    # 1) T1-05: datasources.ds_type CHECK 约束补全 JSON / EXCEL
    if is_sqlite:
        with op.batch_alter_table("datasources") as batch_op:
            batch_op.create_check_constraint(
                "datasource_type_enum",
                sa.text(_sql_in_list(UPDATED_DATASOURCE_TYPE_VALUES)),
            )
    else:
        op.execute("ALTER TABLE datasources DROP CONSTRAINT IF EXISTS datasource_type_enum")
        op.create_check_constraint(
            "datasource_type_enum",
            "datasources",
            sa.text(_sql_in_list(UPDATED_DATASOURCE_TYPE_VALUES)),
        )

    # 2) X-02: capability_tokens 取消 preparation_id 全局唯一，改为仅限制执行令牌唯一
    if is_sqlite:
        with op.batch_alter_table("capability_tokens") as batch_op:
            batch_op.drop_constraint("uq_capability_tokens_preparation_id", type_="unique")
    else:
        op.drop_constraint(
            "uq_capability_tokens_preparation_id",
            "capability_tokens",
            type_="unique",
        )
    op.create_index(
        "ix_capability_tokens_preparation_id",
        "capability_tokens",
        ["preparation_id"],
        unique=False,
    )
    op.create_index(
        "uq_capability_tokens_submit_preparation_id",
        "capability_tokens",
        ["preparation_id"],
        unique=True,
        postgresql_where=sa.text(_SUBMIT_CAPABILITY_FILTER),
        sqlite_where=sa.text(_SUBMIT_CAPABILITY_FILTER),
    )

    # 3) T3-04: preparations.preparation_fingerprint 改为活跃状态部分唯一
    if is_sqlite:
        with op.batch_alter_table("preparations") as batch_op:
            batch_op.drop_constraint("uq_preparations_preparation_fingerprint", type_="unique")
    else:
        op.drop_constraint(
            "uq_preparations_preparation_fingerprint",
            "preparations",
            type_="unique",
        )
    op.create_index(
        "ix_preparations_preparation_fingerprint",
        "preparations",
        ["preparation_fingerprint"],
        unique=False,
    )
    op.create_index(
        "uq_preparations_active_fingerprint",
        "preparations",
        ["preparation_fingerprint"],
        unique=True,
        postgresql_where=sa.text(_ACTIVE_PREPARATION_FILTER),
        sqlite_where=sa.text(_ACTIVE_PREPARATION_FILTER),
    )

    # 4) T1-02: security_policy_rules 改为租户作用域 + 全局互补部分唯一
    op.drop_index("ix_security_policy_rules_rule_code", table_name="security_policy_rules")
    op.create_index(
        "ix_security_policy_rules_rule_code",
        "security_policy_rules",
        ["rule_code"],
        unique=False,
    )
    op.create_index(
        "uq_security_policy_rules_tenant_rule_code",
        "security_policy_rules",
        ["tenant_id", "rule_code"],
        unique=True,
        postgresql_where=sa.text("tenant_id IS NOT NULL"),
        sqlite_where=sa.text("tenant_id IS NOT NULL"),
    )
    op.create_index(
        "uq_security_policy_rules_global_rule_code",
        "security_policy_rules",
        ["rule_code"],
        unique=True,
        postgresql_where=sa.text("tenant_id IS NULL"),
        sqlite_where=sa.text("tenant_id IS NULL"),
    )


def downgrade() -> None:
    is_sqlite = _is_sqlite()

    # 4) 恢复 security_policy_rules 全局唯一索引
    op.drop_index(
        "uq_security_policy_rules_global_rule_code",
        table_name="security_policy_rules",
    )
    op.drop_index(
        "uq_security_policy_rules_tenant_rule_code",
        table_name="security_policy_rules",
    )
    op.drop_index("ix_security_policy_rules_rule_code", table_name="security_policy_rules")
    op.create_index(
        "ix_security_policy_rules_rule_code",
        "security_policy_rules",
        ["rule_code"],
        unique=True,
    )

    # 3) 恢复 preparations.preparation_fingerprint 全局唯一约束
    op.drop_index("uq_preparations_active_fingerprint", table_name="preparations")
    op.drop_index("ix_preparations_preparation_fingerprint", table_name="preparations")
    if is_sqlite:
        with op.batch_alter_table("preparations") as batch_op:
            batch_op.create_unique_constraint(
                "uq_preparations_preparation_fingerprint",
                ["preparation_fingerprint"],
            )
    else:
        op.create_unique_constraint(
            "uq_preparations_preparation_fingerprint",
            "preparations",
            ["preparation_fingerprint"],
        )

    # 2) 恢复 capability_tokens.preparation_id 全局唯一约束
    op.drop_index("uq_capability_tokens_submit_preparation_id", table_name="capability_tokens")
    op.drop_index("ix_capability_tokens_preparation_id", table_name="capability_tokens")
    if is_sqlite:
        with op.batch_alter_table("capability_tokens") as batch_op:
            batch_op.create_unique_constraint(
                "uq_capability_tokens_preparation_id",
                ["preparation_id"],
            )
    else:
        op.create_unique_constraint(
            "uq_capability_tokens_preparation_id",
            "capability_tokens",
            ["preparation_id"],
        )

    # 1) 恢复 datasources.ds_type 旧版 CHECK 约束
    if is_sqlite:
        with op.batch_alter_table("datasources") as batch_op:
            batch_op.drop_constraint("datasource_type_enum", type_="check")
            batch_op.create_check_constraint(
                "datasource_type_enum",
                sa.text(_sql_in_list(LEGACY_DATASOURCE_TYPE_VALUES)),
            )
    else:
        op.execute("ALTER TABLE datasources DROP CONSTRAINT IF EXISTS datasource_type_enum")
        op.create_check_constraint(
            "datasource_type_enum",
            "datasources",
            sa.text(_sql_in_list(LEGACY_DATASOURCE_TYPE_VALUES)),
        )
