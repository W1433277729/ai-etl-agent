"""SQL 数据源只读会话与方言适配器（仅支持 MySQL / PostgreSQL / Doris）。"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final, Protocol

from app.models.enums import DataSourceTypeEnum, EnvironmentEnum
from app.schemas.datasource import ColumnMeta

DEFAULT_POSTGRES_SCHEMA: Final[str] = "public"
_IDENTIFIER_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,127}$")


class MetadataExplorerError(Exception):
    """元数据探查基类异常（不含明文凭据/PII）。"""
class ExplorerConfigurationError(MetadataExplorerError):
    """探查配置缺失或非法。"""
class ExplorerUnsupportedSourceError(MetadataExplorerError):
    """不支持的数据源类型、方言或文件格式。"""
class ExplorerDependencyError(MetadataExplorerError):
    """可选数据库驱动 / pyarrow 未安装。"""
class ExplorerConnectionError(MetadataExplorerError):
    """建立只读连接失败。"""
class ExplorerSourceError(MetadataExplorerError):
    """本地文件不存在、不可读或格式非法。"""
class ExplorerTableNotFoundError(MetadataExplorerError):
    """目标表不存在或当前账号无可见元数据。"""

class SqlDialect(StrEnum):
    """数据库方言枚举（精简版仅保留 MySQL/Doris 与 PostgreSQL）。"""
    POSTGRESQL = "POSTGRESQL"
    MYSQL = "MYSQL"


_SQL_DIALECT_BY_DS_TYPE: Final[dict[DataSourceTypeEnum, SqlDialect]] = {
    DataSourceTypeEnum.MYSQL: SqlDialect.MYSQL,
    DataSourceTypeEnum.DORIS: SqlDialect.MYSQL,
    DataSourceTypeEnum.POSTGRESQL: SqlDialect.POSTGRESQL,
}
_FILE_DS_TYPES: Final[frozenset[DataSourceTypeEnum]] = frozenset(
    {DataSourceTypeEnum.CSV, DataSourceTypeEnum.PARQUET}
)


@dataclass(frozen=True, slots=True)
class DataSourceTarget:
    """只读探查所需的数据源连接元数据（不含任何凭据）。"""

    ds_type: DataSourceTypeEnum
    host: str = ""
    port: int | None = None
    database_name: str = ""
    username: str = ""
    environment: EnvironmentEnum = EnvironmentEnum.DEV
    extra_params: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_datasource(cls, datasource: Any) -> DataSourceTarget:
        """从 ``DataSource`` ORM 实体构建探查目标。"""
        raw_extra = getattr(datasource, "extra_params", None) or {}
        if not isinstance(raw_extra, Mapping):
            raise ExplorerConfigurationError("DATASOURCE_EXTRA_PARAMS_INVALID")
        try:
            ds_type = DataSourceTypeEnum(str(getattr(datasource, "ds_type", None)))
        except ValueError:
            raise ExplorerUnsupportedSourceError("DATASOURCE_TYPE_UNSUPPORTED") from None
        if ds_type not in _SQL_DIALECT_BY_DS_TYPE and ds_type not in _FILE_DS_TYPES:
            raise ExplorerUnsupportedSourceError(f"DATASOURCE_TYPE_UNSUPPORTED {ds_type.value}")
        try:
            env = EnvironmentEnum(str(getattr(datasource, "environment", EnvironmentEnum.DEV)))
        except ValueError:
            env = EnvironmentEnum.DEV
        raw_port = getattr(datasource, "port", None)
        try:
            port = int(raw_port) if raw_port is not None else None
        except (TypeError, ValueError):
            raise ExplorerConfigurationError("DATASOURCE_PORT_INVALID") from None
        return cls(
            ds_type=ds_type,
            host=str(getattr(datasource, "host", "") or ""),
            port=port,
            database_name=str(getattr(datasource, "database_name", "") or ""),
            username=str(getattr(datasource, "username", "") or ""),
            environment=env,
            extra_params=dict(raw_extra),
        )

    @property
    def is_file_source(self) -> bool:
        return self.ds_type in _FILE_DS_TYPES

    @property
    def dialect(self) -> SqlDialect:
        dialect = _SQL_DIALECT_BY_DS_TYPE.get(self.ds_type)
        if dialect is None:
            raise ExplorerUnsupportedSourceError(
                f"DATASOURCE_TYPE_UNSUPPORTED {self.ds_type.value}"
            )
        return dialect


def validate_identifier(value: str, *, kind: str) -> str:
    """严格校验库名 / 表名，只允许 ``[A-Za-z_][A-Za-z0-9_$]{0,127}``。"""
    if not isinstance(value, str):
        raise ExplorerConfigurationError(f"INVALID_IDENTIFIER {kind}")
    candidate = value.strip()
    if not _IDENTIFIER_PATTERN.match(candidate):
        raise ExplorerConfigurationError(f"INVALID_IDENTIFIER {kind}")
    return candidate


def quote_literal(value: str) -> str:
    """把已校验的标识符转成单引号字面量。"""
    return "'" + value.replace("'", "''") + "'"


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return value is not None and str(value).strip().upper() in {"YES", "Y", "TRUE", "T", "1"}


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class ReadOnlySession(Protocol):
    """已建立连接的只读会话协议。"""

    @property
    def dialect(self) -> SqlDialect: ...
    async def execute(self, sql: str) -> None: ...
    async def fetch_all(self, sql: str) -> list[Sequence[Any]]: ...
    async def close(self) -> None: ...


class SessionFactory(Protocol):
    """会话工厂协议；测试可注入进程内会话。"""

    def __call__(
        self, target: DataSourceTarget, password: str, *, timeout_seconds: float
    ) -> AbstractAsyncContextManager[ReadOnlySession]: ...


@dataclass(frozen=True, slots=True)
class _DialectSpec:
    quote_char: str
    ro_builder: Callable[[int], list[str]]
    columns_builder: Callable[[str, str], str]
    size_builder: Callable[[str, str], str]
    pk_checker: Callable[[Any], bool]
    clamp_negative_rows: bool


def _mysql_columns_sql(schema: str, table: str) -> str:
    return (
        "SELECT column_name, column_type, is_nullable, ordinal_position, column_key "  # noqa: S608
        f"FROM information_schema.columns WHERE table_schema = {quote_literal(schema)} "
        f"AND table_name = {quote_literal(table)} ORDER BY ordinal_position"
    )


def _pg_columns_sql(schema: str, table: str) -> str:
    return (
        "SELECT c.column_name, c.data_type, c.is_nullable, c.ordinal_position, "  # noqa: S608
        "CASE WHEN EXISTS (SELECT 1 FROM information_schema.table_constraints tc "
        "JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name "
        "AND tc.constraint_schema = kcu.constraint_schema "
        "WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = c.table_schema "
        "AND tc.table_name = c.table_name AND kcu.column_name = c.column_name) "
        "THEN 1 ELSE 0 END AS is_primary_key "
        f"FROM information_schema.columns c WHERE c.table_schema = {quote_literal(schema)} "
        f"AND c.table_name = {quote_literal(table)} ORDER BY c.ordinal_position"
    )


_DIALECT_SPECS: Final[dict[SqlDialect, _DialectSpec]] = {
    SqlDialect.MYSQL: _DialectSpec(
        quote_char="`",
        ro_builder=lambda ms: [
            "SET SESSION TRANSACTION READ ONLY",
            f"SET SESSION max_execution_time={ms}",
        ],
        columns_builder=_mysql_columns_sql,
        size_builder=lambda s, t: (
            "SELECT table_rows, data_length FROM information_schema.tables "  # noqa: S608
            f"WHERE table_schema = {quote_literal(s)} AND table_name = {quote_literal(t)}"
        ),
        pk_checker=lambda raw: str(raw or "").strip().upper() == "PRI",
        clamp_negative_rows=False,
    ),
    SqlDialect.POSTGRESQL: _DialectSpec(
        quote_char='"',
        ro_builder=lambda ms: [
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
            f"SET statement_timeout = '{ms}ms'",
        ],
        columns_builder=_pg_columns_sql,
        size_builder=lambda s, t: (
            "SELECT c.reltuples::bigint, pg_total_relation_size(c.oid) "  # noqa: S608
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {quote_literal(s)} AND c.relname = {quote_literal(t)} "
            "AND c.relkind IN ('r', 'p', 'm')"
        ),
        pk_checker=_as_bool,
        clamp_negative_rows=True,
    ),
}


class DialectAdapter:
    """表驱动 SQL 方言适配器（MySQL / Doris 与 PostgreSQL）。"""

    def __init__(self, dialect: SqlDialect, *, timeout_ms: int) -> None:
        if not isinstance(timeout_ms, int) or timeout_ms <= 0:
            raise ExplorerConfigurationError("TIMEOUT_INVALID")
        spec = _DIALECT_SPECS.get(dialect)
        if spec is None:
            raise ExplorerUnsupportedSourceError(f"DIALECT_UNSUPPORTED {dialect}")
        self.dialect, self._timeout_ms, self._spec = dialect, timeout_ms, spec

    def read_only_statements(self) -> list[str]: return self._spec.ro_builder(self._timeout_ms)
    def qualify(self, schema: str, table: str) -> str:
        q = self._spec.quote_char
        return f"{q}{schema}{q}.{q}{table}{q}"
    def columns_query(self, schema: str, table: str) -> str:
        return self._spec.columns_builder(schema, table)
    def size_query(self, schema: str, table: str) -> str:
        return self._spec.size_builder(schema, table)
    def sample_query(self, schema: str, table: str, limit: int) -> str:
        return f"SELECT * FROM {self.qualify(schema, table)} LIMIT {limit}"  # noqa: S608
    def list_tables_query(self, schema: str) -> str:
        return (
            "SELECT table_name FROM information_schema.tables "  # noqa: S608
            f"WHERE table_schema = {quote_literal(schema)} "
            "AND table_type = 'BASE TABLE' ORDER BY table_name"
        )
    def parse_tables(self, rows: Sequence[Sequence[Any]]) -> list[str]:
        return [str(row[0]) for row in rows if row and row[0] is not None]
    def version_query(self) -> str: return "SELECT version()"

    def parse_columns(self, rows: Sequence[Sequence[Any]]) -> tuple[list[ColumnMeta], list[str]]:
        columns, primary_keys = [], []
        for row in rows:
            if not row or row[0] is None:
                continue
            name, is_pk = str(row[0]), self._spec.pk_checker(row[4])
            columns.append(ColumnMeta(
                name=name, data_type=str(row[1] or "UNKNOWN")[:128],
                nullable=_as_bool(row[2]), is_primary_key=is_pk, ordinal_position=_as_int(row[3]),
            ))
            if is_pk:
                primary_keys.append(name)
        return columns, primary_keys

    def parse_size(self, rows: Sequence[Sequence[Any]]) -> tuple[int | None, int | None]:
        if not rows:
            return None, None
        approx_rows = _as_int(rows[0][0])
        if self._spec.clamp_negative_rows and approx_rows is not None and approx_rows < 0:
            approx_rows = None
        return approx_rows, _as_int(rows[0][1])


def get_dialect_adapter(dialect: SqlDialect, *, timeout_ms: int) -> DialectAdapter:
    """按方言构造适配器实例。"""
    return DialectAdapter(dialect, timeout_ms=timeout_ms)


class _AsyncpgSession:
    dialect: SqlDialect = SqlDialect.POSTGRESQL
    def __init__(self, conn: Any) -> None: self._conn = conn
    async def execute(self, sql: str) -> None: await self._conn.execute(sql)
    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        return [tuple(r) for r in await self._conn.fetch(sql)]
    async def close(self) -> None: await self._conn.close()


class _AiomysqlSession:
    dialect: SqlDialect = SqlDialect.MYSQL
    def __init__(self, conn: Any) -> None: self._conn = conn

    async def execute(self, sql: str) -> None:
        cur = await self._conn.cursor()
        try:
            await cur.execute(sql)
        finally:
            await cur.close()

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        cur = await self._conn.cursor()
        try:
            await cur.execute(sql)
            return [tuple(row) for row in await cur.fetchall()]
        finally:
            await cur.close()

    async def close(self) -> None: self._conn.close()


async def _open_driver_session(
    target: DataSourceTarget, password: str, *, timeout_seconds: float
) -> ReadOnlySession:
    if target.dialect is SqlDialect.POSTGRESQL:
        try:
            import asyncpg
        except ImportError:
            raise ExplorerDependencyError("DRIVER_UNAVAILABLE asyncpg") from None
        try:
            return _AsyncpgSession(
                await asyncpg.connect(
                    host=target.host or "127.0.0.1", port=target.port or 5432,
                    user=target.username or "postgres", password=password,
                    database=target.database_name or "postgres",
                    timeout=timeout_seconds, command_timeout=timeout_seconds,
                )
            )
        except Exception as exc:
            raise ExplorerConnectionError("POSTGRESQL_CONNECT_FAILED") from exc
    try:
        import aiomysql
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE aiomysql") from None
    try:
        return _AiomysqlSession(
            await aiomysql.connect(
                host=target.host or "127.0.0.1", port=target.port or 3306,
                user=target.username or "root", password=password,
                db=target.database_name or None, connect_timeout=timeout_seconds, autocommit=True,
            )
        )
    except Exception as exc:
        raise ExplorerConnectionError("MYSQL_CONNECT_FAILED") from exc


@asynccontextmanager
async def open_read_only_session(
    target: DataSourceTarget, password: str, *, timeout_seconds: float = 5.0
) -> AsyncIterator[ReadOnlySession]:
    """按数据源类型建立只读 SQL 连接，退出时必定关闭。"""
    if not isinstance(target, DataSourceTarget):
        raise ExplorerConfigurationError("TARGET_INVALID")
    if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ExplorerConfigurationError("TIMEOUT_INVALID")
    session = await _open_driver_session(target, password, timeout_seconds=timeout_seconds)
    try:
        yield session
    finally:
        await session.close()
