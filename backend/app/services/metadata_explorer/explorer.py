"""异构数据源只读元数据安全探查器。

安全设计（Agent.md 红线第 2 条）：

1. **会话级只读锁定优先**：任何业务查询之前，必须先按方言执行只读事务锁定与
   语句超时设置，且顺序被硬编码在方言适配器中，绝不允许先查后锁；
2. **绝不扫描业务表**：行数 / 字节数只读取数据库统计信息
   （``information_schema.tables``、``pg_class.reltuples``、``system.parts``、
   ``all_tables``），严禁 ``SELECT COUNT(*)``；
3. **标识符白名单**：库名 / 表名先经严格正则校验再拼入 SQL，另带值字面量转义，
   杜绝探查接口被用作 SQL 注入入口；
4. **样本即脱敏**：``LIMIT 10`` 抽出的样本立刻交给 :class:`DataMasker`
   在内存中脱敏，返回的 :class:`MetadataProfilePayload` 中不存在任何 PII 原文；
5. **凭据只在受控上下文物化**：通过 ``secret_access_scope(CONNECTIVITY_PROBE)``
   调用 ``SecretProvider.resolve_secret_for_worker_only`` 取密码，异常信息禁止回显。

支持 MySQL / PostgreSQL / Doris（MySQL 协议）/ ClickHouse / Oracle 以及本地
CSV / JSON / JSONL / Parquet 文件。数据库驱动与 ``pyarrow`` 均为惰性导入，缺失时
抛出可诊断的 :class:`ExplorerDependencyError`，不影响其他数据源类型。
"""

from __future__ import annotations

import asyncio
import csv
import ipaddress
import json
import re
import socket
import tempfile
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Final, Protocol
from urllib.parse import urlparse

from app.core.config import Settings, get_settings
from app.core.secret_provider import (
    MASKED_SECRET,
    BaseSecretProvider,
    SecretAccessPurpose,
    secret_access_scope,
)
from app.models.enums import DataSourceTypeEnum, EnvironmentEnum
from app.schemas.datasource import (
    ColumnMeta,
    ConnectionTestResponse,
    MetadataProfilePayload,
)
from app.services.metadata_explorer.masker import (
    DataMasker,
    detect_pii_type_from_value,
    mask_value_for_pii_type,
)

__all__ = [
    "DataSourceTarget",
    "ExplorerConfigurationError",
    "ExplorerConnectionError",
    "ExplorerDependencyError",
    "ExplorerSourceError",
    "ExplorerTableNotFoundError",
    "ExplorerUnsupportedSourceError",
    "FileFormat",
    "MetadataExplorerError",
    "ReadOnlyMetadataExplorer",
    "ReadOnlySession",
    "SessionFactory",
    "SqlDialect",
    "get_dialect_adapter",
    "open_read_only_session",
    "resolve_managed_file_path",
]

MAX_SAMPLE_ROWS: Final[int] = 10
MAX_TABLES_PER_EXPLORATION: Final[int] = 100
MAX_FILE_BYTES: Final[int] = 64 * 1024 * 1024
MAX_FILE_SCAN_ROWS: Final[int] = 1_000_000
MAX_FETCH_TIMEOUT_SECONDS: Final[float] = 15.0
_ALLOWED_REMOTE_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})
DEFAULT_POSTGRES_SCHEMA: Final[str] = "public"
DEFAULT_CLICKHOUSE_DATABASE: Final[str] = "default"

_IDENTIFIER_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,127}$")
_INTEGER_TEXT_PATTERN: Final[re.Pattern[str]] = re.compile(r"^-?\d+$")
_FLOAT_TEXT_PATTERN: Final[re.Pattern[str]] = re.compile(r"^-?\d+\.\d+$")
_ISO_DATETIME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?"
)
_ISO_DATE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SECRET_ASSIGNMENT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret)\b\s*=\s*[^\s;&,]+"
)
_INLINE_CREDENTIAL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|pwd|token|secret|api_key|apikey|private_key|master_key))\b\s*([:=])\s*([^\s;&,]+)"
)
_INLINE_EMAIL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+\-*])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
_INLINE_ID_CARD_PATTERN: Final[re.Pattern[str]] = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
_INLINE_PHONE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d{9}(?!\d)"
)
_INLINE_BANK_CARD_PATTERN: Final[re.Pattern[str]] = re.compile(r"(?<!\d)\d{16,19}(?!\d)")
_URI_SCHEME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,}:")


# ---------------------------------------------------------------------------
# 异常体系
# ---------------------------------------------------------------------------
class MetadataExplorerError(Exception):
    """元数据探查基类异常；消息中不得出现明文凭据或 PII 原文。"""


class ExplorerConfigurationError(MetadataExplorerError):
    """探查配置缺失或非法（缺 secret_uri / tenant / 表名等）。"""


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


# ---------------------------------------------------------------------------
# 方言与数据源目标
# ---------------------------------------------------------------------------
class SqlDialect(StrEnum):
    """数据库方言枚举。"""

    POSTGRESQL = "POSTGRESQL"
    MYSQL = "MYSQL"
    CLICKHOUSE = "CLICKHOUSE"
    ORACLE = "ORACLE"


class FileFormat(StrEnum):
    """本地文件格式枚举。"""

    CSV = "CSV"
    JSON = "JSON"
    JSONL = "JSONL"
    PARQUET = "PARQUET"
    EXCEL = "EXCEL"


_SQL_DIALECT_BY_DS_TYPE: Final[dict[DataSourceTypeEnum, SqlDialect]] = {
    DataSourceTypeEnum.MYSQL: SqlDialect.MYSQL,
    DataSourceTypeEnum.DORIS: SqlDialect.MYSQL,
    DataSourceTypeEnum.POSTGRESQL: SqlDialect.POSTGRESQL,
    DataSourceTypeEnum.CLICKHOUSE: SqlDialect.CLICKHOUSE,
    DataSourceTypeEnum.ORACLE: SqlDialect.ORACLE,
}
_FILE_DS_TYPES: Final[frozenset[DataSourceTypeEnum]] = frozenset(
    {
        DataSourceTypeEnum.CSV,
        DataSourceTypeEnum.JSON,
        DataSourceTypeEnum.PARQUET,
        DataSourceTypeEnum.EXCEL,
    }
)
_FILE_FORMAT_BY_NAME: Final[dict[str, FileFormat]] = {
    "csv": FileFormat.CSV,
    "json": FileFormat.JSON,
    "jsonl": FileFormat.JSONL,
    "ndjson": FileFormat.JSONL,
    "parquet": FileFormat.PARQUET,
    "xlsx": FileFormat.EXCEL,
    "xlsm": FileFormat.EXCEL,
}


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
        """从 ``DataSource`` ORM 实体（或同构对象）构建探查目标。"""
        raw_extra = getattr(datasource, "extra_params", None) or {}
        if not isinstance(raw_extra, Mapping):
            raise ExplorerConfigurationError("DATASOURCE_EXTRA_PARAMS_INVALID")

        raw_ds_type = getattr(datasource, "ds_type", None)
        try:
            ds_type = DataSourceTypeEnum(str(raw_ds_type))
        except ValueError:
            raise ExplorerUnsupportedSourceError("DATASOURCE_TYPE_UNSUPPORTED") from None

        raw_environment = getattr(datasource, "environment", EnvironmentEnum.DEV)
        try:
            environment = EnvironmentEnum(str(raw_environment))
        except ValueError:
            environment = EnvironmentEnum.DEV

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
            environment=environment,
            extra_params=dict(raw_extra),
        )

    @property
    def is_file_source(self) -> bool:
        return self.ds_type in _FILE_DS_TYPES

    @property
    def is_s3_source(self) -> bool:
        return self.ds_type is DataSourceTypeEnum.S3

    @property
    def is_rest_source(self) -> bool:
        return self.ds_type is DataSourceTypeEnum.REST_API

    @property
    def dialect(self) -> SqlDialect:
        dialect = _SQL_DIALECT_BY_DS_TYPE.get(self.ds_type)
        if dialect is None:
            raise ExplorerUnsupportedSourceError(
                f"DATASOURCE_TYPE_UNSUPPORTED {self.ds_type.value}"
            )
        return dialect


def _validate_identifier(value: str, *, kind: str) -> str:
    """严格校验库名 / 表名，只允许 ``[A-Za-z_][A-Za-z0-9_$]{0,127}``。"""
    if not isinstance(value, str):
        raise ExplorerConfigurationError(f"INVALID_IDENTIFIER {kind}")
    candidate = value.strip()
    if not _IDENTIFIER_PATTERN.match(candidate):
        raise ExplorerConfigurationError(f"INVALID_IDENTIFIER {kind}")
    return candidate


def _quote_literal(value: str) -> str:
    """把已校验的标识符转成单引号字面量（转义单引号，防御性）。"""
    return "'" + value.replace("'", "''") + "'"


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().upper() in {"YES", "Y", "TRUE", "T", "1"}


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# 会话协议
# ---------------------------------------------------------------------------
class ReadOnlySession(Protocol):
    """已建立连接的只读会话；由会话工厂负责关闭。"""

    @property
    def dialect(self) -> SqlDialect:
        """会话对应的数据库方言。"""
        ...

    async def execute(self, sql: str) -> None:
        """执行不返回结果集的语句（只读锁定 / 超时设置）。"""
        ...

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        """执行查询并按行返回元组序列。"""
        ...

    async def close(self) -> None:
        """释放连接。"""
        ...


class SessionFactory(Protocol):
    """会话工厂协议；测试可注入实现同一协议的进程内会话。"""

    def __call__(
        self,
        target: DataSourceTarget,
        password: str,
        *,
        timeout_seconds: float,
    ) -> AbstractAsyncContextManager[ReadOnlySession]:
        """返回一个异步上下文管理器。"""
        ...


# ---------------------------------------------------------------------------
# 方言适配器：SQL 文本、只读锁定、结果解析
# ---------------------------------------------------------------------------
class _DialectAdapter(ABC):
    """把方言差异（SQL 文本 / 占位符 / 结果解析）收敛到适配器内部。"""

    dialect: ClassVar[SqlDialect]

    def __init__(self, *, timeout_ms: int) -> None:
        if not isinstance(timeout_ms, int) or timeout_ms <= 0:
            raise ExplorerConfigurationError("TIMEOUT_INVALID")
        self._timeout_ms = timeout_ms

    @property
    def timeout_ms(self) -> int:
        return self._timeout_ms

    @abstractmethod
    def read_only_statements(self) -> list[str]:
        """返回必须最先执行的只读锁定语句（按顺序）。"""

    @abstractmethod
    def qualify(self, schema: str, table: str) -> str:
        """返回带方言引号的 ``schema.table``。"""

    @abstractmethod
    def columns_query(self, schema: str, table: str) -> str:
        """返回列元数据查询 SQL。"""

    @abstractmethod
    def parse_columns(
        self,
        rows: Sequence[Sequence[Any]],
    ) -> tuple[list[ColumnMeta], list[str]]:
        """解析列元数据查询结果。"""

    def primary_keys_query(self, schema: str, table: str) -> str | None:
        """返回主键查询 SQL；列查询已带主键标识时返回 ``None``。"""
        return None

    def parse_primary_keys(self, rows: Sequence[Sequence[Any]]) -> list[str]:
        """解析主键查询结果。"""
        return []

    @abstractmethod
    def size_query(self, schema: str, table: str) -> str:
        """返回近似行数 / 字节数查询 SQL（禁止全表扫描）。"""

    @abstractmethod
    def parse_size(self, rows: Sequence[Sequence[Any]]) -> tuple[int | None, int | None]:
        """解析近似行数与字节数。"""

    @abstractmethod
    def sample_query(self, schema: str, table: str, limit: int) -> str:
        """返回带 LIMIT 的样本查询 SQL。"""

    @abstractmethod
    def list_tables_query(self, schema: str) -> str:
        """返回库内表清单查询 SQL。"""

    def parse_tables(self, rows: Sequence[Sequence[Any]]) -> list[str]:
        names: list[str] = []
        for row in rows:
            if row and row[0] is not None:
                names.append(str(row[0]))
        return names

    @abstractmethod
    def version_query(self) -> str:
        """返回服务端版本查询 SQL。"""


class _MySQLAdapter(_DialectAdapter):
    """MySQL 8.0 / Doris（MySQL 协议）适配器。"""

    dialect: ClassVar[SqlDialect] = SqlDialect.MYSQL

    def read_only_statements(self) -> list[str]:
        return [
            "SET SESSION TRANSACTION READ ONLY",
            f"SET SESSION max_execution_time={self._timeout_ms}",
        ]

    def qualify(self, schema: str, table: str) -> str:
        return f"`{schema}`.`{table}`"

    def columns_query(self, schema: str, table: str) -> str:
        return (
            "SELECT column_name, column_type, is_nullable, ordinal_position, column_key "  # noqa: S608
            "FROM information_schema.columns "
            f"WHERE table_schema = {_quote_literal(schema)} "
            f"AND table_name = {_quote_literal(table)} "
            "ORDER BY ordinal_position"
        )

    def parse_columns(
        self,
        rows: Sequence[Sequence[Any]],
    ) -> tuple[list[ColumnMeta], list[str]]:
        columns: list[ColumnMeta] = []
        primary_keys: list[str] = []
        for row in rows:
            if not row or row[0] is None:
                continue
            name = str(row[0])
            is_primary_key = str(row[4] or "").strip().upper() == "PRI"
            columns.append(
                ColumnMeta(
                    name=name,
                    data_type=str(row[1] or "UNKNOWN")[:128],
                    nullable=_as_bool(row[2]),
                    is_primary_key=is_primary_key,
                    ordinal_position=_as_int(row[3]),
                )
            )
            if is_primary_key:
                primary_keys.append(name)
        return columns, primary_keys

    def size_query(self, schema: str, table: str) -> str:
        return (
            "SELECT table_rows, data_length FROM information_schema.tables "  # noqa: S608
            f"WHERE table_schema = {_quote_literal(schema)} "
            f"AND table_name = {_quote_literal(table)}"
        )

    def parse_size(self, rows: Sequence[Sequence[Any]]) -> tuple[int | None, int | None]:
        if not rows:
            return None, None
        row = rows[0]
        return _as_int(row[0]), _as_int(row[1])

    def sample_query(self, schema: str, table: str, limit: int) -> str:
        return f"SELECT * FROM {self.qualify(schema, table)} LIMIT {limit}"  # noqa: S608

    def list_tables_query(self, schema: str) -> str:
        return (
            "SELECT table_name FROM information_schema.tables "  # noqa: S608
            f"WHERE table_schema = {_quote_literal(schema)} "
            "AND table_type = 'BASE TABLE' ORDER BY table_name"
        )

    def version_query(self) -> str:
        return "SELECT version()"


class _PostgresAdapter(_DialectAdapter):
    """PostgreSQL 16 适配器。"""

    dialect: ClassVar[SqlDialect] = SqlDialect.POSTGRESQL

    def read_only_statements(self) -> list[str]:
        return [
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
            f"SET statement_timeout = '{self._timeout_ms}ms'",
        ]

    def qualify(self, schema: str, table: str) -> str:
        return f'"{schema}"."{table}"'

    def columns_query(self, schema: str, table: str) -> str:
        return (
            "SELECT c.column_name, c.data_type, c.is_nullable, c.ordinal_position, "  # noqa: S608
            "CASE WHEN EXISTS ("
            "SELECT 1 FROM information_schema.table_constraints tc "
            "JOIN information_schema.key_column_usage kcu "
            "ON tc.constraint_name = kcu.constraint_name "
            "AND tc.constraint_schema = kcu.constraint_schema "
            "WHERE tc.constraint_type = 'PRIMARY KEY' "
            "AND tc.table_schema = c.table_schema "
            "AND tc.table_name = c.table_name "
            "AND kcu.column_name = c.column_name"
            ") THEN 1 ELSE 0 END AS is_primary_key "
            "FROM information_schema.columns c "
            f"WHERE c.table_schema = {_quote_literal(schema)} "
            f"AND c.table_name = {_quote_literal(table)} "
            "ORDER BY c.ordinal_position"
        )

    def parse_columns(
        self,
        rows: Sequence[Sequence[Any]],
    ) -> tuple[list[ColumnMeta], list[str]]:
        columns: list[ColumnMeta] = []
        primary_keys: list[str] = []
        for row in rows:
            if not row or row[0] is None:
                continue
            name = str(row[0])
            is_primary_key = _as_bool(row[4])
            columns.append(
                ColumnMeta(
                    name=name,
                    data_type=str(row[1] or "UNKNOWN")[:128],
                    nullable=_as_bool(row[2]),
                    is_primary_key=is_primary_key,
                    ordinal_position=_as_int(row[3]),
                )
            )
            if is_primary_key:
                primary_keys.append(name)
        return columns, primary_keys

    def size_query(self, schema: str, table: str) -> str:
        return (
            "SELECT c.reltuples::bigint, pg_total_relation_size(c.oid) "  # noqa: S608
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_quote_literal(schema)} "
            f"AND c.relname = {_quote_literal(table)} "
            "AND c.relkind IN ('r', 'p', 'm')"
        )

    def parse_size(self, rows: Sequence[Sequence[Any]]) -> tuple[int | None, int | None]:
        if not rows:
            return None, None
        row = rows[0]
        approx_row_count = _as_int(row[0])
        if approx_row_count is not None and approx_row_count < 0:
            # reltuples = -1 表示该表从未被 ANALYZE，不能当成 0 行。
            approx_row_count = None
        return approx_row_count, _as_int(row[1])

    def sample_query(self, schema: str, table: str, limit: int) -> str:
        return f"SELECT * FROM {self.qualify(schema, table)} LIMIT {limit}"  # noqa: S608

    def list_tables_query(self, schema: str) -> str:
        return (
            "SELECT table_name FROM information_schema.tables "  # noqa: S608
            f"WHERE table_schema = {_quote_literal(schema)} "
            "AND table_type = 'BASE TABLE' ORDER BY table_name"
        )

    def version_query(self) -> str:
        return "SELECT version()"


class _ClickHouseAdapter(_DialectAdapter):
    """ClickHouse 适配器。"""

    dialect: ClassVar[SqlDialect] = SqlDialect.CLICKHOUSE

    def read_only_statements(self) -> list[str]:
        max_seconds = max(1, self._timeout_ms // 1000)
        return ["SET readonly = 1", f"SET max_execution_time = {max_seconds}"]

    def qualify(self, schema: str, table: str) -> str:
        return f'"{schema}"."{table}"'

    def columns_query(self, schema: str, table: str) -> str:
        return (
            "SELECT name, type, position FROM system.columns "  # noqa: S608
            f"WHERE database = {_quote_literal(schema)} "
            f"AND table = {_quote_literal(table)} "
            "ORDER BY position"
        )

    def parse_columns(
        self,
        rows: Sequence[Sequence[Any]],
    ) -> tuple[list[ColumnMeta], list[str]]:
        columns: list[ColumnMeta] = []
        for row in rows:
            if not row or row[0] is None:
                continue
            data_type = str(row[1] or "UNKNOWN")[:128]
            columns.append(
                ColumnMeta(
                    name=str(row[0]),
                    data_type=data_type,
                    nullable="nullable(" in data_type.lower(),
                    is_primary_key=False,
                    ordinal_position=_as_int(row[2]),
                )
            )
        return columns, []

    def primary_keys_query(self, schema: str, table: str) -> str | None:
        return (
            "SELECT primary_key FROM system.tables "  # noqa: S608
            f"WHERE database = {_quote_literal(schema)} "
            f"AND name = {_quote_literal(table)}"
        )

    def parse_primary_keys(self, rows: Sequence[Sequence[Any]]) -> list[str]:
        if not rows or not rows[0] or rows[0][0] is None:
            return []
        keys: list[str] = []
        for part in str(rows[0][0]).split(","):
            key = part.strip().strip('"').strip("`").strip()
            if key:
                keys.append(key)
        return keys

    def size_query(self, schema: str, table: str) -> str:
        return (
            "SELECT sum(rows), sum(bytes_on_disk) FROM system.parts "  # noqa: S608
            f"WHERE database = {_quote_literal(schema)} "
            f"AND table = {_quote_literal(table)} AND active = 1"
        )

    def parse_size(self, rows: Sequence[Sequence[Any]]) -> tuple[int | None, int | None]:
        if not rows:
            return None, None
        row = rows[0]
        return _as_int(row[0]), _as_int(row[1])

    def sample_query(self, schema: str, table: str, limit: int) -> str:
        return f"SELECT * FROM {self.qualify(schema, table)} LIMIT {limit}"  # noqa: S608

    def list_tables_query(self, schema: str) -> str:
        return (
            "SELECT name FROM system.tables "  # noqa: S608
            f"WHERE database = {_quote_literal(schema)} ORDER BY name"
        )

    def version_query(self) -> str:
        return "SELECT version()"


class _OracleAdapter(_DialectAdapter):
    """Oracle 适配器。"""

    dialect: ClassVar[SqlDialect] = SqlDialect.ORACLE

    def read_only_statements(self) -> list[str]:
        # Oracle 的只读锁定是事务级；语句超时由驱动 ``call_timeout`` 控制。
        return ["SET TRANSACTION READ ONLY"]

    def qualify(self, schema: str, table: str) -> str:
        return f'"{schema}"."{table}"'

    def columns_query(self, schema: str, table: str) -> str:
        return (
            "SELECT c.column_name, c.data_type, c.nullable, c.column_id, "  # noqa: S608
            "CASE WHEN EXISTS ("
            "SELECT 1 FROM all_constraints ac "
            "JOIN all_cons_columns acc "
            "ON ac.owner = acc.owner AND ac.constraint_name = acc.constraint_name "
            "WHERE ac.constraint_type = 'P' "
            f"AND ac.owner = {_quote_literal(schema)} "
            f"AND ac.table_name = {_quote_literal(table)} "
            "AND acc.column_name = c.column_name"
            ") THEN 1 ELSE 0 END "
            "FROM all_tab_columns c "
            f"WHERE c.owner = {_quote_literal(schema)} "
            f"AND c.table_name = {_quote_literal(table)} "
            "ORDER BY c.column_id"
        )

    def parse_columns(
        self,
        rows: Sequence[Sequence[Any]],
    ) -> tuple[list[ColumnMeta], list[str]]:
        columns: list[ColumnMeta] = []
        primary_keys: list[str] = []
        for row in rows:
            if not row or row[0] is None:
                continue
            name = str(row[0])
            is_primary_key = _as_bool(row[4])
            columns.append(
                ColumnMeta(
                    name=name,
                    data_type=str(row[1] or "UNKNOWN")[:128],
                    nullable=_as_bool(row[2]),
                    is_primary_key=is_primary_key,
                    ordinal_position=_as_int(row[3]),
                )
            )
            if is_primary_key:
                primary_keys.append(name)
        return columns, primary_keys

    def size_query(self, schema: str, table: str) -> str:
        return (
            "SELECT num_rows, blocks * 8192 FROM all_tables "  # noqa: S608
            f"WHERE owner = {_quote_literal(schema)} "
            f"AND table_name = {_quote_literal(table)}"
        )

    def parse_size(self, rows: Sequence[Sequence[Any]]) -> tuple[int | None, int | None]:
        if not rows:
            return None, None
        row = rows[0]
        return _as_int(row[0]), _as_int(row[1])

    def sample_query(self, schema: str, table: str, limit: int) -> str:
        return f"SELECT * FROM {self.qualify(schema, table)} FETCH FIRST {limit} ROWS ONLY"  # noqa: S608

    def list_tables_query(self, schema: str) -> str:
        return (
            "SELECT table_name FROM all_tables "  # noqa: S608
            f"WHERE owner = {_quote_literal(schema)} ORDER BY table_name"
        )

    def version_query(self) -> str:
        return "SELECT banner FROM v$version WHERE ROWNUM = 1"


_ADAPTER_CLASSES: Final[dict[SqlDialect, type[_DialectAdapter]]] = {
    SqlDialect.MYSQL: _MySQLAdapter,
    SqlDialect.POSTGRESQL: _PostgresAdapter,
    SqlDialect.CLICKHOUSE: _ClickHouseAdapter,
    SqlDialect.ORACLE: _OracleAdapter,
}


def get_dialect_adapter(dialect: SqlDialect, *, timeout_ms: int) -> _DialectAdapter:
    """按方言构造适配器实例。"""
    adapter_class = _ADAPTER_CLASSES.get(dialect)
    if adapter_class is None:
        raise ExplorerUnsupportedSourceError(f"DIALECT_UNSUPPORTED {dialect}")
    return adapter_class(timeout_ms=timeout_ms)


# ---------------------------------------------------------------------------
# 真实会话实现（asyncpg / aiomysql / ClickHouse / Oracle）
# ---------------------------------------------------------------------------
class _AsyncpgSession:
    """基于 ``asyncpg`` 的 PostgreSQL 只读会话。"""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    @property
    def dialect(self) -> SqlDialect:
        return SqlDialect.POSTGRESQL

    async def execute(self, sql: str) -> None:
        await self._connection.execute(sql)

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        records = await self._connection.fetch(sql)
        return [tuple(record) for record in records]

    async def close(self) -> None:
        await self._connection.close()


class _AiomysqlSession:
    """基于 ``aiomysql`` 的 MySQL / Doris 只读会话。"""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    @property
    def dialect(self) -> SqlDialect:
        return SqlDialect.MYSQL

    async def execute(self, sql: str) -> None:
        cursor = await self._connection.cursor()
        try:
            await cursor.execute(sql)
        finally:
            await cursor.close()

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        cursor = await self._connection.cursor()
        try:
            await cursor.execute(sql)
            rows = await cursor.fetchall()
        finally:
            await cursor.close()
        return [tuple(row) for row in rows]

    async def close(self) -> None:
        self._connection.close()


class _ClickHouseSyncClient:
    """把同步 ``clickhouse_driver.Client`` 适配成统一的 ``run`` 接口。"""

    def __init__(self, client: Any) -> None:
        self._client = client

    def run(self, sql: str) -> list[Sequence[Any]]:
        rows = self._client.execute(sql)
        return [tuple(row) for row in rows]

    def close(self) -> None:
        self._client.disconnect()


class _OracleSyncClient:
    """把同步 ``oracledb`` 连接适配成统一的 ``run`` 接口。"""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def run(self, sql: str) -> list[Sequence[Any]]:
        cursor = self._connection.cursor()
        try:
            cursor.execute(sql)
            if cursor.description is None:
                return []
            return [tuple(row) for row in cursor.fetchall()]
        finally:
            cursor.close()

    def close(self) -> None:
        self._connection.close()


class _ThreadedSession:
    """在线程池中执行同步驱动的只读会话，避免阻塞事件循环。"""

    def __init__(self, client: Any, *, dialect: SqlDialect) -> None:
        self._client = client
        self._dialect = dialect

    @property
    def dialect(self) -> SqlDialect:
        return self._dialect

    async def execute(self, sql: str) -> None:
        await asyncio.to_thread(self._client.run, sql)

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        return await asyncio.to_thread(self._client.run, sql)

    async def close(self) -> None:
        await asyncio.to_thread(self._client.close)


async def _connect_postgres(
    target: DataSourceTarget,
    password: str,
    *,
    timeout_seconds: float,
) -> ReadOnlySession:
    try:
        import asyncpg
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE asyncpg") from None
    try:
        connection = await asyncpg.connect(
            host=target.host or "127.0.0.1",
            port=target.port or 5432,
            user=target.username or "postgres",
            password=password,
            database=target.database_name or "postgres",
            timeout=timeout_seconds,
            command_timeout=timeout_seconds,
        )
    except Exception as exc:
        raise ExplorerConnectionError("POSTGRESQL_CONNECT_FAILED") from exc
    return _AsyncpgSession(connection)


async def _connect_mysql(
    target: DataSourceTarget,
    password: str,
    *,
    timeout_seconds: float,
) -> ReadOnlySession:
    try:
        import aiomysql
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE aiomysql") from None
    try:
        connection = await aiomysql.connect(
            host=target.host or "127.0.0.1",
            port=target.port or 3306,
            user=target.username or "root",
            password=password,
            db=target.database_name or None,
            connect_timeout=timeout_seconds,
            autocommit=True,
        )
    except Exception as exc:
        raise ExplorerConnectionError("MYSQL_CONNECT_FAILED") from exc
    return _AiomysqlSession(connection)


async def _connect_clickhouse(
    target: DataSourceTarget,
    password: str,
    *,
    timeout_seconds: float,
) -> ReadOnlySession:
    try:
        from clickhouse_driver import Client as ClickHouseClient
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE clickhouse-driver") from None
    try:
        client = ClickHouseClient(
            host=target.host or "127.0.0.1",
            port=target.port or 9000,
            user=target.username or "default",
            password=password,
            database=target.database_name or DEFAULT_CLICKHOUSE_DATABASE,
            connect_timeout=timeout_seconds,
            send_receive_timeout=timeout_seconds,
        )
    except Exception as exc:
        raise ExplorerConnectionError("CLICKHOUSE_CONNECT_FAILED") from exc
    return _ThreadedSession(
        _ClickHouseSyncClient(client),
        dialect=SqlDialect.CLICKHOUSE,
    )


def _open_oracle_connection(
    oracledb: Any,
    target: DataSourceTarget,
    password: str,
    timeout_seconds: float,
) -> Any:
    """在线程中建立同步 Oracle 连接，避免阻塞事件循环。"""
    dsn = f"{target.host or '127.0.0.1'}:{target.port or 1521}/{target.database_name or 'ORCL'}"
    connection = oracledb.connect(
        user=target.username or "system",
        password=password,
        dsn=dsn,
    )
    connection.call_timeout = max(1, int(timeout_seconds * 1000))
    return connection


async def _connect_oracle(
    target: DataSourceTarget,
    password: str,
    *,
    timeout_seconds: float,
) -> ReadOnlySession:
    try:
        import oracledb
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE oracledb") from None
    try:
        connection = await asyncio.to_thread(
            _open_oracle_connection,
            oracledb,
            target,
            password,
            timeout_seconds,
        )
    except Exception as exc:
        raise ExplorerConnectionError("ORACLE_CONNECT_FAILED") from exc
    return _ThreadedSession(
        _OracleSyncClient(connection),
        dialect=SqlDialect.ORACLE,
    )


@asynccontextmanager
async def open_read_only_session(
    target: DataSourceTarget,
    password: str,
    *,
    timeout_seconds: float = 5.0,
) -> AsyncIterator[ReadOnlySession]:
    """按数据源类型建立真实只读连接，退出时必定关闭。"""
    if not isinstance(target, DataSourceTarget):
        raise ExplorerConfigurationError("TARGET_INVALID")
    if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ExplorerConfigurationError("TIMEOUT_INVALID")

    dialect = target.dialect
    if dialect is SqlDialect.POSTGRESQL:
        session = await _connect_postgres(target, password, timeout_seconds=timeout_seconds)
    elif dialect is SqlDialect.MYSQL:
        session = await _connect_mysql(target, password, timeout_seconds=timeout_seconds)
    elif dialect is SqlDialect.CLICKHOUSE:
        session = await _connect_clickhouse(
            target,
            password,
            timeout_seconds=timeout_seconds,
        )
    else:
        session = await _connect_oracle(target, password, timeout_seconds=timeout_seconds)

    try:
        yield session
    finally:
        await session.close()


# ---------------------------------------------------------------------------
# 本地文件读取与沙箱校验
# ---------------------------------------------------------------------------
def _extract_raw_file_path(target: DataSourceTarget) -> str:
    raw_path = target.extra_params.get("path")
    if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
        raw_path = target.extra_params.get("file_path")
    if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
        if target.host and target.database_name:
            raw_path = f"{target.host}/{target.database_name}"
        else:
            raw_path = target.database_name or target.host
    if raw_path is None:
        raise ExplorerConfigurationError("FILE_PATH_MISSING")
    if not isinstance(raw_path, (str, Path)):
        raise ExplorerConfigurationError("FILE_PATH_INVALID")
    raw_str = str(raw_path).strip()
    if not raw_str:
        raise ExplorerConfigurationError("FILE_PATH_MISSING")
    return raw_str


def _resolve_sandbox_root(*, settings: Settings, tenant_id: Any = None) -> Path:
    allowed_root_raw = getattr(settings, "metadata_file_allowed_root", "")
    if not isinstance(allowed_root_raw, str) or not allowed_root_raw.strip():
        raise ExplorerConfigurationError("FILE_ALLOWED_ROOT_MISSING")
    if "\x00" in allowed_root_raw:
        raise ExplorerConfigurationError("FILE_ALLOWED_ROOT_INVALID")
    allowed_root = Path(allowed_root_raw).expanduser().resolve()

    if tenant_id is None:
        return allowed_root

    tenant_str = str(tenant_id).strip()
    if (
        not tenant_str
        or "\x00" in tenant_str
        or tenant_str in {".", ".."}
        or "/" in tenant_str
        or "\\" in tenant_str
    ):
        raise ExplorerConfigurationError("TENANT_ID_INVALID")
    tenant_root = (allowed_root / tenant_str).resolve()
    if tenant_root == allowed_root or not tenant_root.is_relative_to(allowed_root):
        raise ExplorerConfigurationError("TENANT_ROOT_INVALID")
    return tenant_root


def resolve_managed_file_path(
    target: DataSourceTarget,
    *,
    settings: Settings,
    tenant_id: Any = None,
    require_exists: bool = True,
) -> Path:
    """将本地文件数据源路径严格限制在受管根目录（及租户隔离目录）内。"""
    raw_str = _extract_raw_file_path(target)
    if "\x00" in raw_str:
        raise ExplorerConfigurationError("FILE_PATH_INVALID")
    if raw_str.startswith("~") or raw_str.startswith(("\\\\", "//")):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    if _URI_SCHEME_PATTERN.match(raw_str):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    segments = [segment for segment in re.split(r"[/\\]+", raw_str) if segment]
    if ".." in segments:
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")

    candidate = Path(raw_str)
    if (candidate.drive or candidate.root) and not candidate.is_absolute():
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")

    sandbox_root = _resolve_sandbox_root(settings=settings, tenant_id=tenant_id)
    target_path = candidate if candidate.is_absolute() else (sandbox_root / candidate)

    try:
        lexical_resolved = target_path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT") from None

    if lexical_resolved == sandbox_root or not lexical_resolved.is_relative_to(sandbox_root):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")

    if not require_exists:
        return lexical_resolved

    try:
        resolved = target_path.resolve(strict=True)
    except FileNotFoundError:
        raise ExplorerSourceError(f"FILE_NOT_FOUND {candidate.name or target_path.name}") from None
    except (OSError, RuntimeError, ValueError) as exc:
        raise ExplorerSourceError(
            f"FILE_NOT_READABLE {candidate.name or target_path.name}"
        ) from exc

    if resolved == sandbox_root or not resolved.is_relative_to(sandbox_root):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    if not resolved.is_file():
        raise ExplorerSourceError(f"FILE_NOT_REGULAR {resolved.name}")
    return resolved


def _resolve_file_path(
    target: DataSourceTarget,
    *,
    settings: Settings | None = None,
    tenant_id: Any = None,
    require_exists: bool = True,
) -> Path:
    return resolve_managed_file_path(
        target,
        settings=settings or get_settings(),
        tenant_id=tenant_id,
        require_exists=require_exists,
    )


def _sanitize_text_for_pii(text: str) -> str:
    """对单段文本中的直出 PII 与凭据赋值进行确定性脱敏。"""
    if not text:
        return text
    direct_type = detect_pii_type_from_value(text)
    if direct_type is not None:
        return mask_value_for_pii_type(direct_type, text) or MASKED_SECRET

    sanitized = _INLINE_CREDENTIAL_PATTERN.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{MASKED_SECRET}",
        text,
    )
    sanitized = _INLINE_EMAIL_PATTERN.sub(
        lambda match: mask_value_for_pii_type("EMAIL", match.group(0)) or MASKED_SECRET,
        sanitized,
    )
    sanitized = _INLINE_ID_CARD_PATTERN.sub(
        lambda match: mask_value_for_pii_type("ID_CARD", match.group(0)) or MASKED_SECRET,
        sanitized,
    )
    sanitized = _INLINE_PHONE_PATTERN.sub(
        lambda match: mask_value_for_pii_type("PHONE", match.group(0)) or MASKED_SECRET,
        sanitized,
    )
    sanitized = _INLINE_BANK_CARD_PATTERN.sub(
        lambda match: (
            mask_value_for_pii_type("BANK_CARD", match.group(0)) or MASKED_SECRET
            if detect_pii_type_from_value(match.group(0)) == "BANK_CARD"
            else match.group(0)
        ),
        sanitized,
    )
    return sanitized


def _sanitize_header_names(raw_names: Sequence[str]) -> list[str]:
    """脱敏并规范化文件列名，杜绝首行 PII 借 ColumnMeta.name 泄露。"""
    used: set[str] = set()
    result: list[str] = []
    for index, raw in enumerate(raw_names):
        cleaned = _sanitize_text_for_pii(str(raw)).strip()
        if not cleaned:
            cleaned = f"column_{index + 1}"
        cleaned = cleaned[:255]
        candidate = cleaned
        if candidate in used:
            suffix = f"_{index + 1}"
            candidate = f"{cleaned[: 255 - len(suffix)]}{suffix}"
        used.add(candidate)
        result.append(candidate)
    return result


def _sanitize_columns_and_samples(
    columns: list[ColumnMeta],
    samples: list[dict[str, Any]],
) -> tuple[list[ColumnMeta], list[dict[str, Any]]]:
    """同步脱敏列名集合与样本字典键名，保持列契约一致。"""
    if not columns:
        return columns, samples
    sanitized_names = _sanitize_header_names([column.name for column in columns])
    rename_map = {
        column.name: sanitized_names[index]
        for index, column in enumerate(columns)
    }
    updated_columns = [
        column.model_copy(update={"name": rename_map[column.name]})
        for column in columns
    ]
    updated_samples = [
        {
            rename_map.get(str(key), _sanitize_text_for_pii(str(key))[:255] or "column"): value
            for key, value in row.items()
        }
        for row in samples
    ]
    return updated_columns, updated_samples


def _scrub_sample_value(value: Any) -> Any:
    """对样本值做最终兜底脱敏，防止低于列级阈值的零星 PII 原文漏出。"""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Mapping):
        return {
            (
                _sanitize_text_for_pii(str(k)) if isinstance(k, str) else str(k)
            ): _scrub_sample_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_scrub_sample_value(item) for item in value]
    direct_type = detect_pii_type_from_value(value)
    if direct_type is not None:
        return mask_value_for_pii_type(direct_type, value)
    if isinstance(value, str):
        return _sanitize_text_for_pii(value)
    return value


def _scrub_masked_samples(masked_samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            str(key): _scrub_sample_value(value)
            for key, value in row.items()
        }
        for row in masked_samples
    ]


def _resolve_file_format(target: DataSourceTarget, path: Path) -> FileFormat:
    configured = str(target.extra_params.get("format") or "").strip().lower()
    if configured:
        resolved = _FILE_FORMAT_BY_NAME.get(configured)
        if resolved is None:
            raise ExplorerUnsupportedSourceError(f"FILE_FORMAT_UNSUPPORTED {configured}")
        return resolved

    suffix = path.suffix.lower()
    if suffix == ".csv":
        return FileFormat.CSV
    if suffix == ".json":
        return FileFormat.JSON
    if suffix in {".jsonl", ".ndjson"}:
        return FileFormat.JSONL
    if suffix == ".parquet":
        return FileFormat.PARQUET
    if suffix in {".xlsx", ".xlsm"}:
        return FileFormat.EXCEL
    if target.ds_type is DataSourceTypeEnum.PARQUET:
        return FileFormat.PARQUET
    if target.ds_type is DataSourceTypeEnum.EXCEL:
        return FileFormat.EXCEL
    if target.ds_type is DataSourceTypeEnum.JSON:
        return FileFormat.JSON
    if target.ds_type is DataSourceTypeEnum.CSV:
        return FileFormat.CSV
    raise ExplorerUnsupportedSourceError(f"FILE_FORMAT_UNSUPPORTED {suffix or 'unknown'}")


def _ensure_readable(
    path: Path,
    file_format: FileFormat,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> int:
    """校验文件可读并返回字节数；任何 OSError 都转为领域异常。"""
    del file_format  # 所有本地文件格式统一受 max_file_bytes 约束
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ExplorerSourceError(f"FILE_NOT_READABLE {path.name}") from exc
    if size > max_file_bytes:
        raise ExplorerSourceError(f"FILE_TOO_LARGE {path.name}")
    try:
        path.open("rb").close()
    except OSError as exc:
        raise ExplorerSourceError(f"FILE_NOT_READABLE {path.name}") from exc
    return size


def _read_csv_rows(
    path: Path,
    *,
    limit: int,
    encoding: str,
    delimiter: str,
) -> tuple[list[str], list[dict[str, Any]], int | None]:
    if not isinstance(delimiter, str) or len(delimiter) != 1:
        raise ExplorerConfigurationError("CSV_DELIMITER_INVALID")
    try:
        with path.open("r", encoding=encoding, newline="") as handle:
            reader = csv.reader(handle, delimiter=delimiter)
            header = next(reader, None)
            if not header:
                raise ExplorerSourceError(f"FILE_HEADER_MISSING {path.name}")
            fieldnames = _sanitize_header_names([str(cell) for cell in header])
            samples: list[dict[str, Any]] = []
            total = 0
            truncated = False
            for row in reader:
                total += 1
                if len(samples) < limit:
                    samples.append(
                        {
                            name: row[index] if index < len(row) else None
                            for index, name in enumerate(fieldnames)
                        }
                    )
                if total >= MAX_FILE_SCAN_ROWS:
                    truncated = True
                    break
    except (LookupError, UnicodeDecodeError) as exc:
        raise ExplorerSourceError(f"FILE_ENCODING_INVALID {path.name}") from exc
    return fieldnames, samples, None if truncated else total


def _parse_json_records(raw: str, path: Path) -> list[dict[str, Any]]:
    stripped = raw.strip()
    if not stripped:
        raise ExplorerSourceError(f"FILE_EMPTY {path.name}")

    try:
        parsed: Any = json.loads(stripped)
    except json.JSONDecodeError:
        parsed = None

    if parsed is not None:
        if isinstance(parsed, list) and all(isinstance(item, Mapping) for item in parsed):
            return [dict(item) for item in parsed]
        if isinstance(parsed, Mapping):
            for key in ("data", "rows", "records", "items"):
                candidate = parsed.get(key)
                if isinstance(candidate, list) and all(
                    isinstance(item, Mapping) for item in candidate
                ):
                    return [dict(item) for item in candidate]
            return [dict(parsed)]
        raise ExplorerSourceError(f"FILE_FORMAT_INVALID {path.name}")

    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(stripped.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            raise ExplorerSourceError(f"FILE_LINE_INVALID line={line_number}") from None
        if not isinstance(item, Mapping):
            raise ExplorerSourceError(f"FILE_LINE_INVALID line={line_number}")
        records.append(dict(item))
        if len(records) > MAX_FILE_SCAN_ROWS:
            break
    if not records:
        raise ExplorerSourceError(f"FILE_EMPTY {path.name}")
    return records


def _read_json_rows(
    path: Path,
    *,
    limit: int,
    encoding: str,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> tuple[list[dict[str, Any]], int | None]:
    try:
        with path.open("rb") as handle:
            raw_bytes = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise ExplorerSourceError(f"FILE_NOT_READABLE {path.name}") from exc
    if len(raw_bytes) > max_file_bytes:
        raise ExplorerSourceError(f"FILE_TOO_LARGE {path.name}")
    try:
        text = raw_bytes.decode(encoding)
    except (LookupError, UnicodeDecodeError) as exc:
        raise ExplorerSourceError(f"FILE_ENCODING_INVALID {path.name}") from exc
    records = _parse_json_records(text, path)
    total = len(records) if len(records) <= MAX_FILE_SCAN_ROWS else None
    return records[:limit], total


def _read_excel_rows(
    path: Path,
    *,
    limit: int,
) -> tuple[list[dict[str, Any]], int | None]:
    try:
        from openpyxl import load_workbook
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE openpyxl") from None

    try:
        workbook = load_workbook(path, read_only=True, data_only=True)
    except Exception as exc:
        raise ExplorerSourceError(f"FILE_FORMAT_INVALID {path.name}") from exc

    try:
        sheet = workbook.active
        rows = sheet.iter_rows(values_only=True)
        header = next(rows, None)
        if header is None:
            raise ExplorerSourceError(f"FILE_HEADER_MISSING {path.name}")
        names = _sanitize_header_names(
            [str(value) if value is not None else "" for value in header]
        )
        samples: list[dict[str, Any]] = []
        scanned = 0
        for row in rows:
            scanned += 1
            if len(samples) < limit:
                samples.append(
                    {
                        name: row[index] if index < len(row) else None
                        for index, name in enumerate(names)
                    }
                )
            if scanned >= MAX_FILE_SCAN_ROWS:
                break
        total = int(sheet.max_row - 1) if sheet.max_row else 0
        return samples, total
    finally:
        workbook.close()


def _read_parquet_rows(
    path: Path,
    *,
    limit: int,
    size_bytes: int,
) -> tuple[list[dict[str, Any]], int | None, int, list[ColumnMeta]]:
    try:
        import pyarrow.parquet as parquet
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE pyarrow") from None

    try:
        parquet_file = parquet.ParquetFile(path)
    except Exception as exc:
        raise ExplorerSourceError(f"FILE_FORMAT_INVALID {path.name}") from exc

    columns = [
        ColumnMeta(
            name=field.name,
            data_type=str(field.type)[:128],
            nullable=bool(field.nullable),
            is_primary_key=False,
            ordinal_position=index + 1,
        )
        for index, field in enumerate(parquet_file.schema_arrow)
    ]

    samples: list[dict[str, Any]] = []
    for batch in parquet_file.iter_batches(batch_size=max(1, limit)):
        samples.extend(batch.to_pylist())
        if len(samples) >= limit:
            break

    total_rows = int(parquet_file.metadata.num_rows)
    columns, samples = _sanitize_columns_and_samples(columns, samples[:limit])
    return samples, total_rows, size_bytes, columns


def _infer_data_type(values: Sequence[Any]) -> str:
    non_null = [value for value in values if value is not None and value != ""]
    if not non_null:
        return "TEXT"
    if all(isinstance(value, bool) for value in non_null):
        return "BOOLEAN"
    if all(isinstance(value, int) and not isinstance(value, bool) for value in non_null):
        return "BIGINT"
    if all(isinstance(value, (int, float)) and not isinstance(value, bool) for value in non_null):
        return "DOUBLE"
    if all(isinstance(value, datetime) for value in non_null):
        return "TIMESTAMP"
    if all(isinstance(value, date) and not isinstance(value, datetime) for value in non_null):
        return "DATE"

    texts = [str(value).strip() for value in non_null]
    if all(_ISO_DATETIME_PATTERN.match(text) for text in texts):
        return "TIMESTAMP"
    if all(_ISO_DATE_PATTERN.match(text) for text in texts):
        return "DATE"
    if all(_INTEGER_TEXT_PATTERN.match(text) for text in texts):
        return "BIGINT"
    if all(_FLOAT_TEXT_PATTERN.match(text) for text in texts):
        return "DOUBLE"
    return "TEXT"


def _infer_columns(names: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> list[ColumnMeta]:
    columns: list[ColumnMeta] = []
    for index, name in enumerate(names, start=1):
        values = [row.get(name) for row in rows]
        columns.append(
            ColumnMeta(
                name=name,
                data_type=_infer_data_type(values),
                nullable=any(value is None for value in values),
                is_primary_key=False,
                ordinal_position=index,
            )
        )
    return columns


def _collect_keys(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    names: list[str] = []
    for row in rows:
        for key in row:
            name = str(key)
            if name not in names:
                names.append(name)
    return names


def _read_local_file(
    path: Path,
    file_format: FileFormat,
    *,
    limit: int,
    encoding: str = "utf-8-sig",
    delimiter: str = ",",
    max_file_bytes: int = MAX_FILE_BYTES,
) -> tuple[list[dict[str, Any]], int | None, int, list[ColumnMeta]]:
    size_bytes = _ensure_readable(path, file_format, max_file_bytes=max_file_bytes)

    if file_format is FileFormat.PARQUET:
        return _read_parquet_rows(path, limit=limit, size_bytes=size_bytes)

    if file_format is FileFormat.CSV:
        names, samples, total = _read_csv_rows(
            path,
            limit=limit,
            encoding=encoding,
            delimiter=delimiter,
        )
        columns = _infer_columns(names, samples)
        return samples, total, size_bytes, columns

    if file_format is FileFormat.EXCEL:
        samples, total = _read_excel_rows(path, limit=limit)
        columns = _infer_columns(_collect_keys(samples), samples)
        columns, samples = _sanitize_columns_and_samples(columns, samples)
        return samples, total, size_bytes, columns

    samples, total = _read_json_rows(
        path,
        limit=limit,
        encoding=encoding,
        max_file_bytes=max_file_bytes,
    )
    columns = _infer_columns(_collect_keys(samples), samples)
    columns, samples = _sanitize_columns_and_samples(columns, samples)
    return samples, total, size_bytes, columns


# ---------------------------------------------------------------------------
# S3 / REST API 只读探查（含 SSRF 与流式大小上限防护）
# ---------------------------------------------------------------------------
def _validate_ip_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """拦截私有、回环、链路本地、多播、保留及非公网 IP（含 IPv4 映射 IPv6 地址）。"""
    candidate = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    if (
        candidate.is_private
        or candidate.is_loopback
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_reserved
        or candidate.is_unspecified
        or not candidate.is_global
    ):
        raise ExplorerConfigurationError("SSRF_BLOCKED_ADDRESS")


def _validate_remote_url(url: str) -> str:
    """校验远程 URL 仅允许 http/https，且 DNS 解析结果全部为公网地址。"""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_REMOTE_SCHEMES:
        raise ExplorerConfigurationError("REMOTE_SCHEME_NOT_ALLOWED")
    hostname = (parsed.hostname or "").strip()
    if not hostname:
        raise ExplorerConfigurationError("REMOTE_HOST_REQUIRED")

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        _validate_ip_address(literal_ip)
        return cleaned

    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        raise ExplorerConnectionError("DNS_RESOLUTION_FAILED") from None
    if not infos:
        raise ExplorerConnectionError("DNS_RESOLUTION_FAILED")

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise ExplorerConfigurationError("SSRF_BLOCKED_ADDRESS") from None
        _validate_ip_address(addr)
    return cleaned


async def _validate_remote_url_async(url: str) -> str:
    return await asyncio.to_thread(_validate_remote_url, url)


def _s3_config(target: DataSourceTarget) -> tuple[str, str, str | None]:
    extra = target.extra_params or {}
    bucket = str(extra.get("bucket") or target.database_name or "").strip()
    key = str(extra.get("key") or extra.get("prefix") or "").strip()
    endpoint = str(extra.get("endpoint_url") or extra.get("endpoint") or "").strip()
    if not bucket:
        raise ExplorerConfigurationError("S3_BUCKET_REQUIRED")
    validated_endpoint = _validate_remote_url(endpoint) if endpoint else None
    return bucket, key, validated_endpoint


def _s3_client(
    target: DataSourceTarget,
    password: str,
    endpoint: str | None,
    *,
    timeout_seconds: float | None = None,
) -> Any:
    try:
        import boto3
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE boto3") from None
    extra = target.extra_params or {}
    kwargs: dict[str, Any] = {
        "endpoint_url": endpoint,
        "region_name": str(extra.get("region") or "") or None,
        "aws_access_key_id": target.username or None,
        "aws_secret_access_key": password or None,
    }
    if timeout_seconds is not None:
        try:
            from botocore.config import Config as BotoConfig

            bounded = max(0.1, min(float(timeout_seconds), MAX_FETCH_TIMEOUT_SECONDS))
            kwargs["config"] = BotoConfig(
                connect_timeout=bounded,
                read_timeout=bounded,
                retries={"max_attempts": 1},
            )
        except ImportError:
            pass
    return boto3.client("s3", **kwargs)


def _s3_object_bytes(
    target: DataSourceTarget,
    password: str,
    table_name: str | None,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
    timeout_seconds: float | None = None,
) -> tuple[str, bytes, int | None]:
    bucket, prefix, endpoint = _s3_config(target)
    client = _s3_client(target, password, endpoint, timeout_seconds=timeout_seconds)
    key = (table_name or prefix).strip()
    if not key or key.endswith("/") or not Path(key).suffix:
        listing = client.list_objects_v2(Bucket=bucket, Prefix=prefix or key, MaxKeys=50)
        for item in listing.get("Contents", []):
            candidate = str(item.get("Key") or "")
            if candidate.lower().endswith(
                (".csv", ".json", ".jsonl", ".ndjson", ".parquet", ".xlsx", ".xlsm")
            ):
                key = candidate
                break
        if not key:
            raise ExplorerTableNotFoundError("S3_OBJECT_NOT_FOUND")
    response = client.get_object(Bucket=bucket, Key=key)
    content_length = _as_int(response.get("ContentLength"))
    if content_length is not None and content_length > max_file_bytes:
        raise ExplorerSourceError(f"S3_OBJECT_TOO_LARGE {key}")
    body_stream = response["Body"]
    chunks: list[bytes] = []
    total_read = 0
    chunk_size = min(64 * 1024, max_file_bytes + 1)
    try:
        while True:
            chunk = body_stream.read(chunk_size)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_file_bytes:
                raise ExplorerSourceError(f"S3_OBJECT_TOO_LARGE {key}")
            chunks.append(chunk)
    finally:
        close_fn = getattr(body_stream, "close", None)
        if callable(close_fn):
            close_fn()
    body = b"".join(chunks)
    return key, body, content_length if content_length is not None else len(body)


def _rest_url(target: DataSourceTarget) -> str:
    extra = target.extra_params or {}
    host = target.host.strip()
    if not host:
        raise ExplorerConfigurationError("REST_HOST_REQUIRED")
    if "://" in host:
        parsed_host = urlparse(host)
        if parsed_host.scheme.lower() not in _ALLOWED_REMOTE_SCHEMES:
            raise ExplorerConfigurationError("REMOTE_SCHEME_NOT_ALLOWED")
    else:
        scheme = str(extra.get("scheme") or "https").strip().lower()
        if scheme not in _ALLOWED_REMOTE_SCHEMES:
            raise ExplorerConfigurationError("REMOTE_SCHEME_NOT_ALLOWED")
        host = f"{scheme}://{host}"
    if target.port and target.port not in (80, 443):
        scheme_part, _, remainder = host.partition("://")
        if ":" not in remainder.split("/", 1)[0]:
            host = f"{scheme_part}://{remainder}:{target.port}"
    path = str(extra.get("path") or target.database_name or "").strip()
    if path:
        host = f"{host.rstrip('/')}/{path.lstrip('/')}"
    parsed = urlparse(host)
    if parsed.scheme.lower() not in _ALLOWED_REMOTE_SCHEMES or not parsed.hostname:
        raise ExplorerConfigurationError("REMOTE_SCHEME_NOT_ALLOWED")
    return host


async def _rest_fetch(
    target: DataSourceTarget,
    password: str,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_timeout_seconds: float | None = None,
) -> tuple[list[dict[str, Any]], int | None, int]:
    try:
        import httpx
    except ImportError:
        raise ExplorerDependencyError("DRIVER_UNAVAILABLE httpx") from None

    extra = target.extra_params or {}
    headers = {str(key): str(value) for key, value in dict(extra.get("headers") or {}).items()}
    if password:
        headers.setdefault("Authorization", f"Bearer {password}")
    timeout_cap = min(
        float(max_timeout_seconds if max_timeout_seconds is not None else MAX_FETCH_TIMEOUT_SECONDS),
        MAX_FETCH_TIMEOUT_SECONDS,
    )
    raw_timeout = extra.get("timeout_seconds")
    try:
        requested_timeout = float(raw_timeout) if raw_timeout is not None else timeout_cap
    except (TypeError, ValueError):
        raise ExplorerConfigurationError("TIMEOUT_INVALID") from None
    if requested_timeout <= 0:
        raise ExplorerConfigurationError("TIMEOUT_INVALID")
    timeout = min(requested_timeout, timeout_cap)

    url = _rest_url(target)
    await _validate_remote_url_async(url)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            async with client.stream("GET", url, headers=headers) as response:
                if 300 <= response.status_code < 400:
                    raise ExplorerConnectionError("REST_REDIRECT_BLOCKED")
                response.raise_for_status()
                content_length = _as_int(response.headers.get("content-length"))
                if content_length is not None and content_length > max_file_bytes:
                    raise ExplorerSourceError("REST_RESPONSE_TOO_LARGE")
                chunks: list[bytes] = []
                total_bytes = 0
                async for chunk in response.aiter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > max_file_bytes:
                        raise ExplorerSourceError("REST_RESPONSE_TOO_LARGE")
                    chunks.append(chunk)
                raw_text = b"".join(chunks).decode(response.encoding or "utf-8")
                payload = json.loads(raw_text)
    except MetadataExplorerError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ExplorerConnectionError(f"REST_REQUEST_FAILED {type(exc).__name__}") from None

    records_path = str(extra.get("records_path") or "").strip()
    if records_path:
        current: Any = payload
        for part in records_path.split("."):
            current = current.get(part) if isinstance(current, Mapping) else None
            if current is None:
                break
        payload = current
    raw = json.dumps(payload, ensure_ascii=False, default=str)
    records = _parse_json_records(raw, Path("rest-response.json"))
    total = len(records) if len(records) < MAX_FILE_SCAN_ROWS else None
    return records[:MAX_FILE_SCAN_ROWS], total, len(raw.encode("utf-8"))


def _sanitize_error_message(error: BaseException, password: str) -> str:
    """把异常信息压成单行、去凭据、限长的可展示文本。"""
    message = str(error).strip() or error.__class__.__name__
    if password:
        message = message.replace(password, MASKED_SECRET)
    message = _SECRET_ASSIGNMENT_PATTERN.sub(
        lambda match: f"{match.group(1)}={MASKED_SECRET}",
        message,
    )
    message = " ".join(message.split())
    return message[:300]


class ReadOnlyMetadataExplorer:
    """只读元数据探查 + PII 脱敏的编排器。

    依赖注入：
    - ``secret_provider``：解析连接密码（``resolve_secret_for_worker_only``）；
    - ``session_factory``：打开只读会话，默认使用真实驱动实现；
    - ``masker``：PII 识别与脱敏引擎。
    """

    def __init__(
        self,
        *,
        masker: DataMasker | None = None,
        settings: Settings | None = None,
        secret_provider: BaseSecretProvider | None = None,
        session_factory: SessionFactory | None = None,
    ) -> None:
        self._masker = masker or DataMasker()
        self._settings = settings or get_settings()
        self._secret_provider = secret_provider
        self._session_factory = session_factory

    # ------------------------------------------------------------- properties
    @property
    def masker(self) -> DataMasker:
        return self._masker

    @property
    def settings(self) -> Settings:
        return self._settings

    @property
    def max_file_bytes(self) -> int:
        configured = getattr(
            self._settings,
            "metadata_max_file_bytes",
            MAX_FILE_BYTES,
        )
        try:
            resolved = int(configured)
        except (TypeError, ValueError):
            resolved = MAX_FILE_BYTES
        return max(1, resolved)

    @property
    def sample_limit(self) -> int:
        configured = getattr(
            self._settings,
            "metadata_sample_limit",
            MAX_SAMPLE_ROWS,
        )
        try:
            resolved = int(configured)
        except (TypeError, ValueError):
            resolved = MAX_SAMPLE_ROWS
        return max(1, min(resolved, MAX_SAMPLE_ROWS))

    @property
    def timeout_ms(self) -> int:
        configured = getattr(
            self._settings,
            "metadata_query_timeout_seconds",
            5,
        )
        try:
            seconds = int(configured)
        except (TypeError, ValueError):
            seconds = 5
        return max(1, seconds) * 1000

    @property
    def fetch_timeout_seconds(self) -> float:
        configured = getattr(
            self._settings,
            "metadata_fetch_timeout_seconds",
            10.0,
        )
        try:
            seconds = float(configured)
        except (TypeError, ValueError):
            seconds = 10.0
        return max(0.1, min(seconds, MAX_FETCH_TIMEOUT_SECONDS))

    # ---------------------------------------------------------------- explore
    async def explore_table(
        self,
        datasource: Any,
        *,
        secret_uri: str | None = None,
        tenant_id: Any = None,
        table_name: str | None = None,
    ) -> MetadataProfilePayload:
        """探查单表并返回已脱敏的元数据快照。"""
        target = DataSourceTarget.from_datasource(datasource)
        if target.is_file_source:
            return await self._explore_file_target(
                target,
                tenant_id=tenant_id,
                table_name=table_name,
            )
        if target.is_s3_source:
            return await self._explore_s3_target(
                target, secret_uri=secret_uri, tenant_id=tenant_id, table_name=table_name
            )
        if target.is_rest_source:
            return await self._explore_rest_target(
                target, secret_uri=secret_uri, tenant_id=tenant_id, table_name=table_name
            )

        schema, table = self._resolve_qualified_table(target, table_name)
        password = await self._resolve_password(secret_uri, tenant_id)
        adapter = self._adapter(target)
        async with self._session(target, password) as session:
            self._ensure_dialect(session, target)
            await self._enforce_read_only(session, adapter)
            return await self._explore_table_with_session(
                session,
                adapter,
                schema,
                table,
            )

    async def explore_datasource(
        self,
        datasource: Any,
        *,
        secret_uri: str | None = None,
        tenant_id: Any = None,
        table_names: Sequence[str] | None = None,
    ) -> list[MetadataProfilePayload]:
        """探查整库（或指定多个表），返回脱敏后的快照列表。"""
        target = DataSourceTarget.from_datasource(datasource)
        if target.is_file_source:
            return [
                await self._explore_file_target(
                    target,
                    tenant_id=tenant_id,
                    table_name=None,
                )
            ]

        adapter = self._adapter(target)
        password = await self._resolve_password(secret_uri, tenant_id)
        async with self._session(target, password) as session:
            self._ensure_dialect(session, target)
            await self._enforce_read_only(session, adapter)

            if table_names:
                resolved = [self._resolve_qualified_table(target, name) for name in table_names]
            else:
                schema = self._default_schema(target)
                table_rows = await session.fetch_all(adapter.list_tables_query(schema))
                resolved = [
                    (schema, name)
                    for name in adapter.parse_tables(table_rows)[:MAX_TABLES_PER_EXPLORATION]
                ]

            payloads: list[MetadataProfilePayload] = []
            for schema, table in resolved:
                payloads.append(
                    await self._explore_table_with_session(
                        session,
                        adapter,
                        schema,
                        table,
                    )
                )
            return payloads

    async def probe_connection(
        self,
        datasource: Any,
        *,
        secret_uri: str | None = None,
        tenant_id: Any = None,
    ) -> ConnectionTestResponse:
        """只读连通性探测；任何异常都被转换为已脱敏的诊断信息。"""
        target = DataSourceTarget.from_datasource(datasource)
        if target.is_file_source:
            return self._probe_file_target(target, tenant_id=tenant_id)
        if target.is_s3_source:
            return await self._probe_s3_target(
                target, secret_uri=secret_uri, tenant_id=tenant_id
            )
        if target.is_rest_source:
            return await self._probe_rest_target(
                target, secret_uri=secret_uri, tenant_id=tenant_id
            )

        started = time.perf_counter()
        password = ""
        try:
            password = await self._resolve_password(secret_uri, tenant_id)
            adapter = self._adapter(target)
            async with self._session(target, password) as session:
                self._ensure_dialect(session, target)
                await self._enforce_read_only(session, adapter)
                version_rows = await session.fetch_all(adapter.version_query())
            latency_ms = (time.perf_counter() - started) * 1000.0
            server_version = ""
            if version_rows and version_rows[0] and version_rows[0][0] is not None:
                server_version = str(version_rows[0][0])[:200]
            return ConnectionTestResponse(
                reachable=True,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=True,
                server_version=server_version,
                error_message=None,
            )
        except Exception as exc:  # 连通性探测必须收敛所有异常并脱敏后返回
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ConnectionTestResponse(
                reachable=False,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=False,
                server_version="",
                error_message=_sanitize_error_message(exc, password),
            )

    # ---------------------------------------------------------------- helpers
    def _adapter(self, target: DataSourceTarget) -> _DialectAdapter:
        return get_dialect_adapter(target.dialect, timeout_ms=self.timeout_ms)

    def _default_schema(self, target: DataSourceTarget) -> str:
        configured = target.extra_params.get("schema")
        if configured:
            return _validate_identifier(str(configured), kind="schema")

        dialect = target.dialect
        if dialect is SqlDialect.POSTGRESQL:
            return DEFAULT_POSTGRES_SCHEMA
        if dialect is SqlDialect.ORACLE:
            return _validate_identifier(
                (target.username or "SYSTEM").upper(),
                kind="schema",
            )
        if dialect is SqlDialect.CLICKHOUSE:
            return _validate_identifier(
                target.database_name or DEFAULT_CLICKHOUSE_DATABASE,
                kind="schema",
            )
        return _validate_identifier(target.database_name, kind="schema")

    def _resolve_qualified_table(
        self,
        target: DataSourceTarget,
        table_name: str | None,
    ) -> tuple[str, str]:
        if not isinstance(table_name, str) or not table_name.strip():
            raise ExplorerConfigurationError("TABLE_NAME_REQUIRED")

        raw = table_name.strip()
        if "." in raw:
            schema_part, _, table_part = raw.partition(".")
            schema = _validate_identifier(schema_part, kind="schema")
            table = _validate_identifier(table_part, kind="table")
        else:
            schema = self._default_schema(target)
            table = _validate_identifier(raw, kind="table")

        if target.dialect is SqlDialect.ORACLE:
            # Oracle 未加引号的标识符一律折叠为大写，这里显式归一避免大小写歧义。
            return schema.upper(), table.upper()
        return schema, table

    async def _resolve_password(
        self,
        secret_uri: str | None,
        tenant_id: Any,
    ) -> str:
        if self._secret_provider is None:
            raise ExplorerConfigurationError("SECRET_PROVIDER_REQUIRED")
        if not isinstance(secret_uri, str) or not secret_uri.strip():
            raise ExplorerConfigurationError("SECRET_URI_REQUIRED")
        if tenant_id is None:
            raise ExplorerConfigurationError("TENANT_ID_REQUIRED")
        with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
            return await self._secret_provider.resolve_secret_for_worker_only(
                secret_uri,
                tenant_id,
            )

    def _ensure_dialect(self, session: ReadOnlySession, target: DataSourceTarget) -> None:
        session_dialect = getattr(session, "dialect", None)
        if session_dialect is None:
            raise ExplorerConfigurationError("SESSION_DIALECT_MISSING")
        if session_dialect != target.dialect:
            raise ExplorerConfigurationError(
                f"SESSION_DIALECT_MISMATCH expected={target.dialect.value}"
            )

    async def _enforce_read_only(
        self,
        session: ReadOnlySession,
        adapter: _DialectAdapter,
    ) -> None:
        statements = adapter.read_only_statements()
        if not statements:
            raise ExplorerConfigurationError("READ_ONLY_STATEMENTS_MISSING")
        for statement in statements:
            if not isinstance(statement, str) or not statement.strip():
                raise ExplorerConfigurationError("READ_ONLY_STATEMENT_INVALID")
            await session.execute(statement)

    @asynccontextmanager
    async def _session(
        self,
        target: DataSourceTarget,
        password: str,
    ) -> AsyncIterator[ReadOnlySession]:
        factory = self._session_factory or open_read_only_session
        timeout_seconds = float(self.timeout_ms) / 1000.0
        async with factory(
            target,
            password,
            timeout_seconds=timeout_seconds,
        ) as session:
            yield session

    async def _explore_table_with_session(
        self,
        session: ReadOnlySession,
        adapter: _DialectAdapter,
        schema: str,
        table: str,
    ) -> MetadataProfilePayload:
        column_rows = await session.fetch_all(adapter.columns_query(schema, table))
        columns, primary_keys = adapter.parse_columns(column_rows)
        if not columns:
            raise ExplorerTableNotFoundError(f"TABLE_NOT_FOUND {schema}.{table}")

        primary_key_query = adapter.primary_keys_query(schema, table)
        if primary_key_query is not None:
            primary_keys = adapter.parse_primary_keys(await session.fetch_all(primary_key_query))

        size_rows = await session.fetch_all(adapter.size_query(schema, table))
        approx_row_count, approx_bytes = adapter.parse_size(size_rows)

        sample_rows = await session.fetch_all(
            adapter.sample_query(schema, table, self.sample_limit)
        )
        column_names = [column.name for column in columns]
        samples = [dict(zip(column_names, row, strict=False)) for row in sample_rows]

        pii_columns = self._masker.detect_pii_columns(columns, samples)
        masked_samples = _scrub_masked_samples(
            self._masker.mask_rows(
                samples,
                columns=columns,
                pii_columns=pii_columns,
            )
        )
        return MetadataProfilePayload(
            table_name=f"{schema}.{table}",
            columns=columns,
            primary_keys=primary_keys,
            approx_row_count=approx_row_count,
            approx_bytes=approx_bytes,
            detected_pii_columns=pii_columns,
            inferred_sensitivity=self._masker.infer_table_sensitivity(pii_columns),
            masked_samples=masked_samples,
        )

    # ----------------------------------------------------------- S3 / REST API
    async def _explore_s3_target(
        self,
        target: DataSourceTarget,
        *,
        secret_uri: str | None,
        tenant_id: Any,
        table_name: str | None,
    ) -> MetadataProfilePayload:
        password = await self._resolve_password(secret_uri, tenant_id)
        key, body, size_bytes = await asyncio.to_thread(
            _s3_object_bytes,
            target,
            password,
            table_name,
            max_file_bytes=self.max_file_bytes,
            timeout_seconds=self.fetch_timeout_seconds,
        )
        suffix = Path(key).suffix or ".json"
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as handle:
            handle.write(body)
            temp_path = Path(handle.name)
        try:
            file_format = _resolve_file_format(target, temp_path)
            samples, approx_row_count, approx_bytes, columns = await asyncio.to_thread(
                _read_local_file,
                temp_path,
                file_format,
                limit=self.sample_limit,
                encoding=str(target.extra_params.get("encoding") or "utf-8-sig"),
                delimiter=str(target.extra_params.get("delimiter") or ","),
                max_file_bytes=self.max_file_bytes,
            )
        finally:
            await asyncio.to_thread(temp_path.unlink, missing_ok=True)

        pii_columns = self._masker.detect_pii_columns(columns, samples)
        masked_samples = _scrub_masked_samples(
            self._masker.mask_rows(samples, columns=columns, pii_columns=pii_columns)
        )
        return MetadataProfilePayload(
            table_name=key,
            columns=columns,
            primary_keys=[],
            approx_row_count=approx_row_count,
            approx_bytes=int(size_bytes or approx_bytes or 0),
            detected_pii_columns=pii_columns,
            inferred_sensitivity=self._masker.infer_table_sensitivity(pii_columns),
            masked_samples=masked_samples,
        )

    async def _explore_rest_target(
        self,
        target: DataSourceTarget,
        *,
        secret_uri: str | None,
        tenant_id: Any,
        table_name: str | None,
    ) -> MetadataProfilePayload:
        password = await self._resolve_password(secret_uri, tenant_id)
        records, total, size_bytes = await _rest_fetch(
            target,
            password,
            max_file_bytes=self.max_file_bytes,
            max_timeout_seconds=self.fetch_timeout_seconds,
        )
        samples = records[: self.sample_limit]
        columns = _infer_columns(_collect_keys(samples), samples)
        columns, samples = _sanitize_columns_and_samples(columns, samples)
        pii_columns = self._masker.detect_pii_columns(columns, samples)
        masked_samples = _scrub_masked_samples(
            self._masker.mask_rows(samples, columns=columns, pii_columns=pii_columns)
        )
        return MetadataProfilePayload(
            table_name=table_name or target.database_name or "rest_response",
            columns=columns,
            primary_keys=[],
            approx_row_count=total,
            approx_bytes=size_bytes,
            detected_pii_columns=pii_columns,
            inferred_sensitivity=self._masker.infer_table_sensitivity(pii_columns),
            masked_samples=masked_samples,
        )

    async def _probe_s3_target(
        self,
        target: DataSourceTarget,
        *,
        secret_uri: str | None,
        tenant_id: Any,
    ) -> ConnectionTestResponse:
        started = time.perf_counter()
        password = ""
        try:
            password = await self._resolve_password(secret_uri, tenant_id)
            bucket, _prefix, endpoint = _s3_config(target)
            client = _s3_client(
                target,
                password,
                endpoint,
                timeout_seconds=self.fetch_timeout_seconds,
            )
            await asyncio.to_thread(client.head_bucket, Bucket=bucket)
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ConnectionTestResponse(
                reachable=True,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=True,
                server_version=f"S3:{bucket}",
                error_message=None,
            )
        except Exception as exc:  # noqa: BLE001
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ConnectionTestResponse(
                reachable=False,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=False,
                server_version="",
                error_message=_sanitize_error_message(exc, password),
            )

    async def _probe_rest_target(
        self,
        target: DataSourceTarget,
        *,
        secret_uri: str | None,
        tenant_id: Any,
    ) -> ConnectionTestResponse:
        started = time.perf_counter()
        password = ""
        try:
            password = await self._resolve_password(secret_uri, tenant_id)
            records, _total, _size = await _rest_fetch(
                target,
                password,
                max_file_bytes=self.max_file_bytes,
                max_timeout_seconds=self.fetch_timeout_seconds,
            )
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ConnectionTestResponse(
                reachable=True,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=True,
                server_version=f"REST:records={len(records)}",
                error_message=None,
            )
        except Exception as exc:  # noqa: BLE001
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ConnectionTestResponse(
                reachable=False,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=False,
                server_version="",
                error_message=_sanitize_error_message(exc, password),
            )

    # -------------------------------------------------------------- file path
    async def _explore_file_target(
        self,
        target: DataSourceTarget,
        *,
        tenant_id: Any = None,
        table_name: str | None,
    ) -> MetadataProfilePayload:
        path = resolve_managed_file_path(
            target,
            settings=self._settings,
            tenant_id=tenant_id,
            require_exists=True,
        )
        file_format = _resolve_file_format(target, path)
        encoding = str(target.extra_params.get("encoding") or "utf-8-sig")
        delimiter = str(target.extra_params.get("delimiter") or ",")

        samples, approx_row_count, approx_bytes, columns = await asyncio.to_thread(
            _read_local_file,
            path,
            file_format,
            limit=self.sample_limit,
            encoding=encoding,
            delimiter=delimiter,
            max_file_bytes=self.max_file_bytes,
        )

        columns, samples = _sanitize_columns_and_samples(columns, samples)
        pii_columns = self._masker.detect_pii_columns(columns, samples)
        masked_samples = _scrub_masked_samples(
            self._masker.mask_rows(
                samples,
                columns=columns,
                pii_columns=pii_columns,
            )
        )
        label = (
            table_name.strip() if isinstance(table_name, str) and table_name.strip() else path.name
        )
        return MetadataProfilePayload(
            table_name=label,
            columns=columns,
            primary_keys=[],
            approx_row_count=approx_row_count,
            approx_bytes=approx_bytes,
            detected_pii_columns=pii_columns,
            inferred_sensitivity=self._masker.infer_table_sensitivity(pii_columns),
            masked_samples=masked_samples,
        )

    def _probe_file_target(
        self,
        target: DataSourceTarget,
        *,
        tenant_id: Any = None,
    ) -> ConnectionTestResponse:
        started = time.perf_counter()
        try:
            path = resolve_managed_file_path(
                target,
                settings=self._settings,
                tenant_id=tenant_id,
                require_exists=True,
            )
            file_format = _resolve_file_format(target, path)
            _ensure_readable(path, file_format, max_file_bytes=self.max_file_bytes)
        except MetadataExplorerError as exc:
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ConnectionTestResponse(
                reachable=False,
                latency_ms=round(latency_ms, 3),
                readonly_enforced=False,
                server_version="",
                error_message=_sanitize_error_message(exc, ""),
            )

        latency_ms = (time.perf_counter() - started) * 1000.0
        return ConnectionTestResponse(
            reachable=True,
            latency_ms=round(latency_ms, 3),
            readonly_enforced=True,
            server_version=f"LOCAL_FILE:{file_format.value}",
            error_message=None,
        )
