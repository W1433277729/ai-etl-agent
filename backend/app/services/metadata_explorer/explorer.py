"""只读元数据安全探查编排入口（仅支持 MySQL / PostgreSQL / Doris / CSV / Parquet）。"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Any, Final

from app.core.config import Settings, get_settings
from app.core.secret_provider import BaseSecretProvider, SecretAccessPurpose, secret_access_scope
from app.schemas.datasource import ConnectionTestResponse, MetadataProfilePayload
from app.services.metadata_explorer.file_adapter import (
    MAX_FILE_BYTES,
    MAX_FILE_SCAN_ROWS,
    FileFormat,
    ensure_file_readable,
    read_managed_file,
    resolve_file_format,
    resolve_managed_file_path,
)
from app.services.metadata_explorer.masker import DataMasker, sanitize_error_message
from app.services.metadata_explorer.sql_adapters import (
    DEFAULT_POSTGRES_SCHEMA,
    DataSourceTarget,
    DialectAdapter,
    ExplorerConfigurationError,
    ExplorerConnectionError,
    ExplorerDependencyError,
    ExplorerSourceError,
    ExplorerTableNotFoundError,
    ExplorerUnsupportedSourceError,
    MetadataExplorerError,
    ReadOnlySession,
    SessionFactory,
    SqlDialect,
    get_dialect_adapter,
    open_read_only_session,
    validate_identifier,
)

__all__ = [
    "DataSourceTarget", "ExplorerConfigurationError", "ExplorerConnectionError",
    "ExplorerDependencyError", "ExplorerSourceError", "ExplorerTableNotFoundError",
    "ExplorerUnsupportedSourceError", "FileFormat", "MAX_FILE_BYTES",
    "MAX_FILE_SCAN_ROWS", "MAX_SAMPLE_ROWS", "MAX_TABLES_PER_EXPLORATION",
    "MetadataExplorerError", "ReadOnlyMetadataExplorer", "ReadOnlySession",
    "SessionFactory", "SqlDialect", "get_dialect_adapter",
    "open_read_only_session", "resolve_managed_file_path",
]

MAX_SAMPLE_ROWS: Final[int] = 10
MAX_TABLES_PER_EXPLORATION: Final[int] = 100

def _probe_result(
    started: float, *, reachable: bool, server_version: str = "", error_message: str | None = None
) -> ConnectionTestResponse:
    return ConnectionTestResponse(
        reachable=reachable, latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
        readonly_enforced=reachable, server_version=server_version, error_message=error_message,
    )

class ReadOnlyMetadataExplorer:
    """只读元数据探查 + PII 脱敏统一编排器。"""

    def __init__(
        self, *, masker: DataMasker | None = None, settings: Settings | None = None,
        secret_provider: BaseSecretProvider | None = None,
        session_factory: SessionFactory | None = None,
    ) -> None:
        self.masker, self.settings = masker or DataMasker(), settings or get_settings()
        self._secret_provider, self._session_factory = secret_provider, session_factory

    def _int_setting(self, attr: str, default: int) -> int:
        try:
            return int(getattr(self.settings, attr, default))
        except (TypeError, ValueError):
            return default

    @property
    def max_file_bytes(self) -> int:
        return max(1, self._int_setting("metadata_max_file_bytes", MAX_FILE_BYTES))
    @property
    def sample_limit(self) -> int:
        return max(1, min(self._int_setting("metadata_sample_limit", 10), MAX_SAMPLE_ROWS))
    @property
    def timeout_ms(self) -> int:
        return max(1, self._int_setting("metadata_query_timeout_seconds", 5)) * 1000

    async def explore_table(
        self, datasource: Any, *, secret_uri: str | None = None,
        tenant_id: Any = None, table_name: str | None = None,
    ) -> MetadataProfilePayload:
        """探查单表或受管文件并返回已脱敏的元数据快照。"""
        target = DataSourceTarget.from_datasource(datasource)
        if target.is_file_source:
            return await self._explore_file_target(
                target, tenant_id=tenant_id, table_name=table_name
            )
        schema, table = self._resolve_qualified_table(target, table_name)
        password = await self._resolve_password(secret_uri, tenant_id)
        adapter = get_dialect_adapter(target.dialect, timeout_ms=self.timeout_ms)
        async with self._session(target, password) as session:
            await self._prepare_session(session, target, adapter)
            return await self._explore_table_with_session(session, adapter, schema, table)

    async def explore_datasource(
        self, datasource: Any, *, secret_uri: str | None = None,
        tenant_id: Any = None, table_names: Sequence[str] | None = None,
    ) -> list[MetadataProfilePayload]:
        """探查整库（或指定多个表）及受管文件，返回脱敏后的快照列表。"""
        target = DataSourceTarget.from_datasource(datasource)
        if target.is_file_source:
            return [await self._explore_file_target(target, tenant_id=tenant_id, table_name=None)]
        adapter = get_dialect_adapter(target.dialect, timeout_ms=self.timeout_ms)
        password = await self._resolve_password(secret_uri, tenant_id)
        async with self._session(target, password) as session:
            await self._prepare_session(session, target, adapter)
            if table_names:
                resolved = [self._resolve_qualified_table(target, name) for name in table_names]
            else:
                schema = self._default_schema(target)
                rows = await session.fetch_all(adapter.list_tables_query(schema))
                resolved = [
                    (schema, name)
                    for name in adapter.parse_tables(rows)[:MAX_TABLES_PER_EXPLORATION]
                ]
            return [
                await self._explore_table_with_session(session, adapter, schema, table)
                for schema, table in resolved
            ]

    async def probe_connection(
        self, datasource: Any, *, secret_uri: str | None = None, tenant_id: Any = None
    ) -> ConnectionTestResponse:
        """只读连通性探测；任何异常都被转换为已脱敏的诊断信息。"""
        target = DataSourceTarget.from_datasource(datasource)
        if target.is_file_source:
            return self._probe_file_target(target, tenant_id=tenant_id)
        started, password = time.perf_counter(), ""
        try:
            password = await self._resolve_password(secret_uri, tenant_id)
            adapter = get_dialect_adapter(target.dialect, timeout_ms=self.timeout_ms)
            async with self._session(target, password) as session:
                await self._prepare_session(session, target, adapter)
                rows = await session.fetch_all(adapter.version_query())
            ver = str(rows[0][0])[:200] if rows and rows[0] and rows[0][0] is not None else ""
            return _probe_result(started, reachable=True, server_version=ver)
        except Exception as exc:  # noqa: BLE001
            return _probe_result(
                started, reachable=False, error_message=sanitize_error_message(exc, password)
            )

    def _default_schema(self, target: DataSourceTarget) -> str:
        configured = target.extra_params.get("schema")
        if configured:
            return validate_identifier(str(configured), kind="schema")
        if target.dialect is SqlDialect.POSTGRESQL:
            return DEFAULT_POSTGRES_SCHEMA
        return validate_identifier(target.database_name, kind="schema")

    def _resolve_qualified_table(
        self, target: DataSourceTarget, table_name: str | None
    ) -> tuple[str, str]:
        if not isinstance(table_name, str) or not table_name.strip():
            raise ExplorerConfigurationError("TABLE_NAME_REQUIRED")
        raw = table_name.strip()
        if "." in raw:
            schema_part, _, table_part = raw.partition(".")
            return (
                validate_identifier(schema_part, kind="schema"),
                validate_identifier(table_part, kind="table"),
            )
        return self._default_schema(target), validate_identifier(raw, kind="table")

    async def _resolve_password(self, secret_uri: str | None, tenant_id: Any) -> str:
        if self._secret_provider is None:
            raise ExplorerConfigurationError("SECRET_PROVIDER_REQUIRED")
        if not isinstance(secret_uri, str) or not secret_uri.strip():
            raise ExplorerConfigurationError("SECRET_URI_REQUIRED")
        if tenant_id is None:
            raise ExplorerConfigurationError("TENANT_ID_REQUIRED")
        with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
            return await self._secret_provider.resolve_secret_for_worker_only(secret_uri, tenant_id)

    async def _prepare_session(
        self, session: ReadOnlySession, target: DataSourceTarget, adapter: DialectAdapter
    ) -> None:
        session_dialect = getattr(session, "dialect", None)
        if session_dialect is None:
            raise ExplorerConfigurationError("SESSION_DIALECT_MISSING")
        if session_dialect != target.dialect:
            raise ExplorerConfigurationError(
                f"SESSION_DIALECT_MISMATCH expected={target.dialect.value}"
            )
        statements = adapter.read_only_statements()
        if not statements:
            raise ExplorerConfigurationError("READ_ONLY_STATEMENTS_MISSING")
        for statement in statements:
            if not isinstance(statement, str) or not statement.strip():
                raise ExplorerConfigurationError("READ_ONLY_STATEMENT_INVALID")
            await session.execute(statement)

    @asynccontextmanager
    async def _session(
        self, target: DataSourceTarget, password: str
    ) -> AsyncIterator[ReadOnlySession]:
        factory = self._session_factory or open_read_only_session
        timeout_sec = float(self.timeout_ms) / 1000.0
        async with factory(target, password, timeout_seconds=timeout_sec) as session:
            yield session

    def _build_profile(
        self, *, table_name: str, columns: list[Any], primary_keys: list[str],
        approx_row_count: int | None, approx_bytes: int | None, samples: list[dict[str, Any]],
    ) -> MetadataProfilePayload:
        clean_cols, pii_cols, masked = self.masker.mask_profile_samples(columns, samples)
        return MetadataProfilePayload(
            table_name=table_name, columns=clean_cols, primary_keys=primary_keys,
            approx_row_count=approx_row_count, approx_bytes=approx_bytes,
            detected_pii_columns=pii_cols,
            inferred_sensitivity=self.masker.infer_table_sensitivity(pii_cols),
            masked_samples=masked,
        )

    async def _explore_table_with_session(
        self, session: ReadOnlySession, adapter: DialectAdapter, schema: str, table: str
    ) -> MetadataProfilePayload:
        columns, primary_keys = adapter.parse_columns(
            await session.fetch_all(adapter.columns_query(schema, table))
        )
        if not columns:
            raise ExplorerTableNotFoundError(f"TABLE_NOT_FOUND {schema}.{table}")
        approx_rows, approx_bytes = adapter.parse_size(
            await session.fetch_all(adapter.size_query(schema, table))
        )
        sample_sql = adapter.sample_query(schema, table, self.sample_limit)
        sample_rows = await session.fetch_all(sample_sql)
        col_names = [col.name for col in columns]
        return self._build_profile(
            table_name=f"{schema}.{table}", columns=columns, primary_keys=primary_keys,
            approx_row_count=approx_rows, approx_bytes=approx_bytes,
            samples=[dict(zip(col_names, row, strict=False)) for row in sample_rows],
        )

    def _resolve_file(self, target: DataSourceTarget, tenant_id: Any) -> tuple[Any, FileFormat]:
        path = resolve_managed_file_path(
            target, settings=self.settings, tenant_id=tenant_id, require_exists=True
        )
        return path, resolve_file_format(target, path)

    async def _explore_file_target(
        self, target: DataSourceTarget, *, tenant_id: Any = None, table_name: str | None
    ) -> MetadataProfilePayload:
        path, file_format = self._resolve_file(target, tenant_id)
        samples, approx_rows, approx_bytes, columns = await asyncio.to_thread(
            read_managed_file, path, file_format, limit=self.sample_limit,
            encoding=str(target.extra_params.get("encoding") or "utf-8-sig"),
            delimiter=str(target.extra_params.get("delimiter") or ","),
            max_file_bytes=self.max_file_bytes,
        )
        label = table_name.strip() if isinstance(table_name, str) else ""
        return self._build_profile(
            table_name=label or path.name, columns=columns, primary_keys=[],
            approx_row_count=approx_rows, approx_bytes=approx_bytes, samples=samples,
        )

    def _probe_file_target(
        self, target: DataSourceTarget, *, tenant_id: Any = None
    ) -> ConnectionTestResponse:
        started = time.perf_counter()
        try:
            path, file_format = self._resolve_file(target, tenant_id)
            ensure_file_readable(path, file_format, max_file_bytes=self.max_file_bytes)
        except MetadataExplorerError as exc:
            err = sanitize_error_message(exc)
            return _probe_result(started, reachable=False, error_message=err)
        ver = f"LOCAL_FILE:{file_format.value}"
        return _probe_result(started, reachable=True, server_version=ver)
