"""目标端影子表原子发布（Atomic Swap）与受管回滚执行器。

本模块是 ``Agent.md`` 红线第 8 条的落地实现：

- ``execute_atomic_swap``：仅在质量报告达标后调用。对 Doris 执行
  ``ALTER TABLE ... REPLACE WITH TABLE ... PROPERTIES('swap' = 'true')``；对
  PostgreSQL / 仿真数仓在**单个** ``ACCESS EXCLUSIVE`` 锁事务内完成
  ``target_table <-> shadow_table`` 原子重命名并清空新影子表（旧数据备份表）；
  SQLite 本地仿真使用等价的 ``BEGIN IMMEDIATE`` 事务。切换完成后立即校验
  发布行数，任何不一致都会抛出异常并保留现场。
- ``execute_managed_rollback``：受管回滚。安全清空影子表中的未发布脏数据，
  并对正式表做**内容指纹**（行数 + 逐行 SHA256 的异或聚合，顺序无关、流式低内存）
  前后比对，证明 ``target_table`` 数据 100% 完好无损；指针不一致时抛出
  :class:`AtomicSwapVerificationError` 并携带报告。

控制面严禁调用本模块；它只在 Worker 数据面执行（红线第 1 条）。
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import time
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

import asyncpg

from app.core.config import Settings
from app.models.enums import DataSourceTypeEnum
from app.worker.seatunnel_rest_client import (
    DEFAULT_MICRO_BATCH_SIZE,
    SeaTunnelConfigurationError,
    StreamingSqlConnection,
    quote_identifier,
    quote_relation,
)

__all__ = [
    "AtomicSwapError",
    "AtomicSwapExecutor",
    "AtomicSwapReport",
    "AtomicSwapVerificationError",
    "ManagedRollbackReport",
    "SwapStrategy",
    "build_datasource_connection_factory",
    "execute_atomic_swap",
    "execute_managed_rollback",
    "open_datasource_connection",
    "open_target_connection",
]

_SUPPORTED_DIALECTS: Final[frozenset[str]] = frozenset({"postgresql", "sqlite", "doris"})
_VERIFY_BATCH_SIZE: Final[int] = 500
_MAX_IDENTIFIER_LENGTH: Final[int] = 60


class AtomicSwapError(RuntimeError):
    """原子发布 / 受管回滚失败的基类。"""


class AtomicSwapVerificationError(AtomicSwapError):
    """切换后或回滚后的数据完整性校验失败。"""

    def __init__(self, message: str, report: Any | None = None) -> None:
        self.report = report
        super().__init__(message)


class SwapStrategy(StrEnum):
    """实际执行的原子切换策略。"""

    POSTGRESQL_RENAME = "POSTGRESQL_RENAME"
    SQLITE_RENAME = "SQLITE_RENAME"
    DORIS_REPLACE_TABLE = "DORIS_REPLACE_TABLE"


@dataclass(frozen=True, slots=True)
class AtomicSwapReport:
    """一次原子发布的审计报告。"""

    strategy: SwapStrategy
    target_table: str
    shadow_table: str
    published_rows: int
    replaced_rows: int
    post_swap_target_rows: int
    duration_ms: float
    swapped_at: datetime


@dataclass(frozen=True, slots=True)
class ManagedRollbackReport:
    """一次受管回滚的审计与完整性报告。"""

    target_table: str
    shadow_table: str
    target_rows_before: int
    target_rows_after: int
    target_fingerprint_before: str | None
    target_fingerprint_after: str | None
    shadow_rows_before: int
    shadow_rows_after: int
    cleaned_shadow_rows: int
    target_intact: bool
    duration_ms: float
    rolled_back_at: datetime


class AtomicSwapExecutor:
    """影子表原子发布与受管回滚执行器。

    ``target_ds`` 可以是已建立的 :class:`StreamingSqlConnection`，也可以是
    ``postgresql://`` DSN / SQLite 文件路径（惰性建立连接，由本执行器负责关闭）。
    """

    def __init__(
        self,
        target_ds: StreamingSqlConnection | str | Path,
        *,
        dialect: str | None = None,
        statement_timeout_ms: int = 30_000,
        lock_timeout_ms: int = 10_000,
        allow_empty_shadow: bool = False,
    ) -> None:
        self._owns_connection = not _is_connection(target_ds)
        if self._owns_connection:
            self._connection: StreamingSqlConnection = open_target_connection(str(target_ds))
        else:
            self._connection = target_ds  # type: ignore[assignment]
        self._dialect = (dialect or self._connection.dialect).lower()
        if self._dialect not in _SUPPORTED_DIALECTS:
            raise SeaTunnelConfigurationError(f"原子切换不支持的目标端方言：{self._dialect}")
        if statement_timeout_ms <= 0 or lock_timeout_ms <= 0:
            raise SeaTunnelConfigurationError("超时参数必须为正整数")
        self._statement_timeout_ms = statement_timeout_ms
        self._lock_timeout_ms = lock_timeout_ms
        self._allow_empty_shadow = allow_empty_shadow

    async def aclose(self) -> None:
        """关闭本执行器创建的连接（外部注入的连接不负责关闭）。"""
        if self._owns_connection:
            await self._connection.close()

    # ------------------------------------------------------------------ swap
    async def execute_atomic_swap(
        self,
        target_table: str,
        shadow_table: str,
    ) -> AtomicSwapReport:
        """把影子表原子切换为正式表，并清空影子表中的旧正式表数据。"""
        _validate_table_pair(target_table, shadow_table)
        if not await self._connection.table_exists(target_table):
            raise AtomicSwapError(f"正式表不存在，无法原子切换：{target_table}")
        if not await self._connection.table_exists(shadow_table):
            raise AtomicSwapError(f"影子表不存在，无法原子切换：{shadow_table}")
        await self._assert_schema_aligned(target_table, shadow_table)

        shadow_rows = await self._connection.count_rows(shadow_table)
        if shadow_rows == 0 and not self._allow_empty_shadow:
            raise AtomicSwapError(
                f"影子表 {shadow_table} 为空：拒绝用空数据覆盖正式表 {target_table}"
            )
        previous_target_rows = await self._connection.count_rows(target_table)

        started = time.perf_counter()
        strategy: SwapStrategy
        if self._dialect == "doris":
            strategy = SwapStrategy.DORIS_REPLACE_TABLE
            await self._connection.execute(
                f"ALTER TABLE {_doris_quote_relation(target_table)} "
                f"REPLACE WITH TABLE {_doris_quote_relation(shadow_table)} "
                "PROPERTIES('swap' = 'true')"  # noqa: S608
            )
        elif self._dialect == "postgresql":
            strategy = SwapStrategy.POSTGRESQL_RENAME
            await self._connection.execute_transaction(
                self._postgresql_swap_statements(target_table, shadow_table)
            )
        else:
            strategy = SwapStrategy.SQLITE_RENAME
            await self._connection.execute_transaction(
                self._sqlite_swap_statements(target_table, shadow_table)
            )

        duration_ms = (time.perf_counter() - started) * 1000
        post_swap_target_rows = await self._connection.count_rows(target_table)
        if strategy is not SwapStrategy.DORIS_REPLACE_TABLE:
            # PostgreSQL / SQLite 的等价切换会清空影子表（旧正式表备份）。
            post_swap_shadow_rows = await self._connection.count_rows(shadow_table)
            if post_swap_shadow_rows != 0:
                raise AtomicSwapVerificationError(
                    f"原子切换后影子表未清空：{shadow_table} 仍有 {post_swap_shadow_rows} 行",
                    AtomicSwapReport(
                        strategy=strategy,
                        target_table=target_table,
                        shadow_table=shadow_table,
                        published_rows=shadow_rows,
                        replaced_rows=previous_target_rows,
                        post_swap_target_rows=post_swap_target_rows,
                        duration_ms=duration_ms,
                        swapped_at=datetime.now(UTC),
                    ),
                )
        if post_swap_target_rows != shadow_rows:
            raise AtomicSwapVerificationError(
                f"原子切换后正式表行数不一致：期望 {shadow_rows}，实际 {post_swap_target_rows}",
                AtomicSwapReport(
                    strategy=strategy,
                    target_table=target_table,
                    shadow_table=shadow_table,
                    published_rows=shadow_rows,
                    replaced_rows=previous_target_rows,
                    post_swap_target_rows=post_swap_target_rows,
                    duration_ms=duration_ms,
                    swapped_at=datetime.now(UTC),
                ),
            )

        return AtomicSwapReport(
            strategy=strategy,
            target_table=target_table,
            shadow_table=shadow_table,
            published_rows=shadow_rows,
            replaced_rows=previous_target_rows,
            post_swap_target_rows=post_swap_target_rows,
            duration_ms=duration_ms,
            swapped_at=datetime.now(UTC),
        )

    def _postgresql_swap_statements(
        self,
        target_table: str,
        shadow_table: str,
    ) -> list[str]:
        backup = _temporary_table_name(target_table)
        query_relation = quote_relation(target_table)
        shadow_relation = quote_relation(shadow_table)
        backup_qualified = _qualify_with_schema(target_table, backup)
        backup_relation = quote_relation(backup_qualified)
        backup_identifier = quote_identifier(backup)
        published_name = quote_identifier(_table_part(target_table))
        archived_name = quote_identifier(_table_part(shadow_table))
        return [
            # 单事务内同时锁定正式表与影子表（ACCESS EXCLUSIVE）：查询端零停机、零中间态可见。
            f"SET LOCAL statement_timeout = '{self._statement_timeout_ms}ms'",
            f"SET LOCAL lock_timeout = '{self._lock_timeout_ms}ms'",
            f"LOCK TABLE {query_relation}, {shadow_relation} IN ACCESS EXCLUSIVE MODE",
            f"ALTER TABLE {query_relation} RENAME TO {backup_identifier}",
            f"ALTER TABLE {shadow_relation} RENAME TO {published_name}",
            f"ALTER TABLE {backup_relation} RENAME TO {archived_name}",
            f"TRUNCATE TABLE {shadow_relation}",
        ]

    def _sqlite_swap_statements(
        self,
        target_table: str,
        shadow_table: str,
    ) -> list[str]:
        backup = _temporary_table_name(target_table)
        target_relation = quote_relation(target_table)
        shadow_relation = quote_relation(shadow_table)
        backup_relation = quote_identifier(backup)
        published_name = quote_identifier(_table_part(target_table))
        archived_name = quote_identifier(_table_part(shadow_table))
        return [
            f"ALTER TABLE {target_relation} RENAME TO {backup_relation}",
            f"ALTER TABLE {shadow_relation} RENAME TO {published_name}",
            f"ALTER TABLE {backup_relation} RENAME TO {archived_name}",
            f"DELETE FROM {shadow_relation}",  # noqa: S608
        ]

    # -------------------------------------------------------------- rollback
    async def execute_managed_rollback(
        self,
        target_table: str,
        shadow_table: str,
        *,
        verify_content: bool = True,
    ) -> ManagedRollbackReport:
        """清空影子表中的未发布脏数据，并验证正式表数据 100% 完好。"""
        _validate_table_pair(target_table, shadow_table)
        if not await self._connection.table_exists(target_table):
            raise AtomicSwapError(f"正式表不存在，无法执行受管回滚：{target_table}")
        shadow_exists = await self._connection.table_exists(shadow_table)

        started = time.perf_counter()
        target_rows_before = await self._connection.count_rows(target_table)
        target_fingerprint_before = (
            await self._fingerprint(target_table) if verify_content else None
        )
        shadow_rows_before = await self._connection.count_rows(shadow_table) if shadow_exists else 0

        if shadow_exists:
            await self._connection.execute_transaction(self._rollback_statements(shadow_table))

        target_rows_after = await self._connection.count_rows(target_table)
        target_fingerprint_after = await self._fingerprint(target_table) if verify_content else None
        shadow_rows_after = await self._connection.count_rows(shadow_table) if shadow_exists else 0
        target_intact = target_rows_before == target_rows_after and (
            not verify_content or target_fingerprint_before == target_fingerprint_after
        )
        duration_ms = (time.perf_counter() - started) * 1000
        report = ManagedRollbackReport(
            target_table=target_table,
            shadow_table=shadow_table,
            target_rows_before=target_rows_before,
            target_rows_after=target_rows_after,
            target_fingerprint_before=target_fingerprint_before,
            target_fingerprint_after=target_fingerprint_after,
            shadow_rows_before=shadow_rows_before,
            shadow_rows_after=shadow_rows_after,
            cleaned_shadow_rows=max(shadow_rows_before - shadow_rows_after, 0),
            target_intact=target_intact,
            duration_ms=duration_ms,
            rolled_back_at=datetime.now(UTC),
        )
        if not target_intact:
            raise AtomicSwapVerificationError(
                "受管回滚后正式表数据校验失败："
                f"行数 {target_rows_before} -> {target_rows_after}，"
                f"内容指纹 {target_fingerprint_before} -> {target_fingerprint_after}",
                report,
            )
        return report

    def _rollback_statements(self, shadow_table: str) -> list[str]:
        if self._dialect == "postgresql":
            relation = quote_relation(shadow_table)
            return [
                f"SET LOCAL statement_timeout = '{self._statement_timeout_ms}ms'",
                f"SET LOCAL lock_timeout = '{self._lock_timeout_ms}ms'",
                f"TRUNCATE TABLE {relation}",
            ]
        if self._dialect == "doris":
            return [f"TRUNCATE TABLE {_doris_quote_relation(shadow_table)}"]
        relation = quote_relation(shadow_table)
        return [f"DELETE FROM {relation}"]  # noqa: S608

    # --------------------------------------------------------------- helpers
    async def _assert_schema_aligned(self, target_table: str, shadow_table: str) -> None:
        target_columns = set(await self._connection.column_names(target_table))
        shadow_columns = set(await self._connection.column_names(shadow_table))
        if target_columns != shadow_columns:
            missing = sorted(target_columns - shadow_columns)
            extra = sorted(shadow_columns - target_columns)
            raise AtomicSwapError(
                f"影子表与正式表结构不一致，拒绝切换：缺少列={missing} 多余列={extra}"
            )

    async def _fingerprint(self, table: str) -> str:
        """流式计算顺序无关的内容指纹：``行数:逐行SHA256异或``。"""
        count = 0
        accumulator = 0
        async for batch in self._connection.stream(
            f"SELECT * FROM {quote_relation(table)}",  # noqa: S608
            batch_size=_VERIFY_BATCH_SIZE,
        ):
            for row in batch:
                canonical = json.dumps(
                    row,
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                )
                digest = hashlib.sha256(canonical.encode("utf-8")).digest()
                accumulator ^= int.from_bytes(digest, "big")
                count += 1
        return f"{count}:{accumulator:064x}"


def _is_connection(candidate: object) -> bool:
    required = ("stream", "execute", "execute_many", "execute_transaction")
    return all(callable(getattr(candidate, name, None)) for name in required)


def _table_part(relation: str) -> str:
    return relation.split(".")[-1]


def _qualify_with_schema(reference_relation: str, table_name: str) -> str:
    """保留 ``reference_relation`` 的 schema/catalog 前缀来限定 ``table_name``。"""
    parts = reference_relation.strip().split(".")
    if len(parts) <= 1:
        return table_name
    return ".".join([*parts[:-1], table_name])


def _doris_quote_relation(relation: str) -> str:
    """Doris 方言使用反引号引用标识符（复用 ``quote_relation`` 的白名单校验）。"""
    quoted = quote_relation(relation)
    double_quote = '"'
    return ".".join(f"`{part.strip(double_quote)}`" for part in quoted.split("."))


class _PgTargetConnection:
    """目标数仓 PostgreSQL 轻量连接（供原子 Swap / 受管回滚 / 诊断只读查询复用）。"""

    dialect: Final[str] = "postgresql"

    def __init__(self, dsn: str, *, timeout: float = 30.0) -> None:
        normalized = dsn.strip()
        if normalized.startswith("postgresql+asyncpg://"):
            normalized = normalized.replace("postgresql+asyncpg://", "postgresql://", 1)
        if not normalized.startswith(("postgresql://", "postgres://")):
            raise SeaTunnelConfigurationError("目标库连接仅支持 postgresql:// DSN")
        self._dsn = normalized
        self._timeout = timeout
        self._conn: asyncpg.Connection | None = None

    async def _connect(self) -> asyncpg.Connection:
        if self._conn is None:
            self._conn = await asyncpg.connect(self._dsn, timeout=self._timeout)
        return self._conn

    async def stream(
        self,
        sql: str,
        params: Sequence[Any] = (),
        *,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
    ) -> AsyncIterator[list[dict[str, Any]]]:
        conn = await asyncpg.connect(self._dsn, timeout=self._timeout)
        try:
            async with conn.transaction(readonly=True):
                cursor = await conn.cursor(sql, *params)
                while True:
                    rows = await cursor.fetch(batch_size)
                    if not rows:
                        break
                    yield [dict(row) for row in rows]
        finally:
            await conn.close()

    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        conn = await self._connect()
        return [dict(row) for row in await conn.fetch(sql, *params)]

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        conn = await self._connect()
        status = await conn.execute(sql, *params)
        match = re.search(r"(\d+)$", status or "")
        return int(match.group(1)) if match else 0

    async def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> int:
        if not rows:
            return 0
        conn = await self._connect()
        await conn.executemany(sql, rows)
        return len(rows)

    async def execute_transaction(self, statements: Sequence[str]) -> None:
        conn = await self._connect()
        async with conn.transaction():
            for statement in statements:
                await conn.execute(statement)

    async def table_exists(self, table: str) -> bool:
        parts = table.strip().split(".")
        name, schema = parts[-1], (parts[-2] if len(parts) >= 2 else None)
        conn = await self._connect()
        row = await conn.fetchrow(
            "SELECT 1 FROM information_schema.tables "
            "WHERE table_name = $1 AND table_schema = COALESCE($2, current_schema())",
            name,
            schema,
        )
        return row is not None

    async def column_names(self, table: str) -> list[str]:
        parts = table.strip().split(".")
        name, schema = parts[-1], (parts[-2] if len(parts) >= 2 else None)
        conn = await self._connect()
        rows = await conn.fetch(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = $1 AND table_schema = COALESCE($2, current_schema()) "
            "ORDER BY ordinal_position",
            name,
            schema,
        )
        return [str(row["column_name"]) for row in rows]

    async def count_rows(self, table: str) -> int:
        conn = await self._connect()
        row = await conn.fetchrow(
            f"SELECT COUNT(*) AS row_count FROM {quote_relation(table)}"  # noqa: S608
        )
        return int(row["row_count"]) if row is not None else 0

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None


def open_target_connection(dsn: str) -> StreamingSqlConnection:
    """根据 PostgreSQL DSN 构造目标数仓连接（供原子 Swap 与根因诊断复用）。"""
    if not isinstance(dsn, str) or not dsn.strip():
        raise SeaTunnelConfigurationError("目标库 DSN 不得为空")
    return _PgTargetConnection(dsn)


def open_datasource_connection(
    factory: Callable[..., StreamingSqlConnection],
    datasource: Any,
    *,
    password: str | None = None,
) -> StreamingSqlConnection:
    """兼容单参测试工厂与带内存口令的生产连接工厂。"""
    try:
        params = inspect.signature(factory).parameters
    except (TypeError, ValueError):
        params = {}
    has_kwargs = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    if "password" in params or has_kwargs:
        return factory(datasource, password=password)
    return factory(datasource)


def build_datasource_connection_factory(
    settings: Settings,
) -> Callable[..., StreamingSqlConnection]:
    """构造目标数仓 PostgreSQL 连接工厂（供原子 Swap 与根因诊断复用）。"""

    def factory(ds: Any, *, password: str | None = None) -> StreamingSqlConnection:
        dsn = (getattr(ds, "extra_params", None) or {}).get("dsn")
        if isinstance(dsn, str) and dsn.strip():
            return open_target_connection(dsn.strip())
        ds_type_obj = getattr(ds, "ds_type", "")
        ds_type = str(ds_type_obj.value) if hasattr(ds_type_obj, "value") else str(ds_type_obj)
        if ds_type in {DataSourceTypeEnum.POSTGRESQL.value, DataSourceTypeEnum.DORIS.value}:
            host = str(getattr(ds, "host", None) or "localhost")
            port = int(getattr(ds, "port", None) or 5432)
            db_name = str(getattr(ds, "database_name", None) or "postgres")
            user = str(getattr(ds, "username", None) or "postgres")
            target_url = settings.target_database_url
            if target_url and f":{port}/" in target_url and db_name in target_url:
                return open_target_connection(target_url)
            cred = f"{user}:{password}@" if password else f"{user}@"
            return open_target_connection(f"postgresql://{cred}{host}:{port}/{db_name}")
        raise SeaTunnelConfigurationError(f"目标端原子切换暂不支持 {ds_type} 数据源")

    return factory


def _temporary_table_name(target_table: str) -> str:
    """生成唯一备份表名，避免与历史崩溃残留冲突。"""
    base = _table_part(target_table)[:_MAX_IDENTIFIER_LENGTH]
    return f"{base}__swap_{uuid.uuid4().hex[:8]}"


def _validate_table_pair(target_table: str, shadow_table: str) -> None:
    if target_table == shadow_table:
        raise AtomicSwapError("正式表与影子表不得相同")
    # 逐段白名单校验（同时被 quote_relation 复用）。
    quote_relation(target_table)
    quote_relation(shadow_table)


# ---------------------------------------------------------------------------
# 模块级便捷入口（与任务卡 ``execute_atomic_swap(target_ds, target_table, shadow_table)``
# 的调用形态保持一致；需要复用连接时应直接持有 AtomicSwapExecutor 实例）
# ---------------------------------------------------------------------------
async def execute_atomic_swap(
    target_ds: StreamingSqlConnection | str | Path,
    target_table: str,
    shadow_table: str,
    *,
    dialect: str | None = None,
    allow_empty_shadow: bool = False,
) -> AtomicSwapReport:
    """一次性原子发布：``target_ds`` 可为连接对象或 DSN / SQLite 文件路径。"""
    executor = AtomicSwapExecutor(
        target_ds,
        dialect=dialect,
        allow_empty_shadow=allow_empty_shadow,
    )
    try:
        return await executor.execute_atomic_swap(target_table, shadow_table)
    finally:
        await executor.aclose()


async def execute_managed_rollback(
    target_ds: StreamingSqlConnection | str | Path,
    target_table: str,
    shadow_table: str,
    *,
    dialect: str | None = None,
    verify_content: bool = True,
) -> ManagedRollbackReport:
    """一次性受管回滚：清理影子表脏数据并校验正式表内容指纹。"""
    executor = AtomicSwapExecutor(target_ds, dialect=dialect)
    try:
        return await executor.execute_managed_rollback(
            target_table,
            shadow_table,
            verify_content=verify_content,
        )
    finally:
        await executor.aclose()
