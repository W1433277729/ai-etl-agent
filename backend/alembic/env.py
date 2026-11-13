"""Alembic 迁移运行环境（AsyncEngine 版）。

设计约定：

- **连接串只从配置读取**：``Settings.control_database_url``（``backend/.env`` 或环境变量
  ``CONTROL_DATABASE_URL``），``alembic.ini`` 中的 ``sqlalchemy.url`` 仅为占位符，
  严禁在版本库中留下任何明文凭据；
- **模型全量注册**：显式导入 6 个模型模块，保证 ``Base.metadata`` 完整（离线
  ``--sql`` 生成也依赖这一点）；
- 在线迁移使用 ``async_engine_from_config`` + ``connection.run_sync``，与生产
  ``asyncpg`` 驱动保持一致；离线模式输出带字面量的 SQL 便于审计。

用法（在 ``backend/`` 下执行）::

    alembic upgrade head
    alembic current
    alembic downgrade base
"""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.core.config import get_settings
from app.core.database import Base

# 显式注册全部模型（避免自动发现依赖 import 顺序导致 metadata 缺失表）
from app.models import (  # noqa: F401  # isort: skip
    benchmark,
    datasource,
    execution,
    harness,
    pipeline,
    tenant_user,
)

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

_SETTINGS = get_settings()
# ``%`` 在 configparser 中是插值标记，必须转义，否则包含 % 的密码会解析失败。
config.set_main_option(
    "sqlalchemy.url",
    str(_SETTINGS.control_database_url).replace("%", "%%"),
)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """离线模式：不连接数据库，直接渲染 SQL（供 DBA 审计/手工执行）。"""
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def _run_async_migrations() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(_do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(_run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
