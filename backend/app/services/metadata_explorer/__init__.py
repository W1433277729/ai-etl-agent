"""只读元数据安全探查包导出。"""

from __future__ import annotations

from app.services.metadata_explorer.explorer import (
    MAX_FILE_BYTES,
    MAX_FILE_SCAN_ROWS,
    MAX_SAMPLE_ROWS,
    MAX_TABLES_PER_EXPLORATION,
    DataSourceTarget,
    ExplorerConfigurationError,
    ExplorerConnectionError,
    ExplorerDependencyError,
    ExplorerSourceError,
    ExplorerTableNotFoundError,
    ExplorerUnsupportedSourceError,
    FileFormat,
    MetadataExplorerError,
    ReadOnlyMetadataExplorer,
    ReadOnlySession,
    SessionFactory,
    SqlDialect,
    get_dialect_adapter,
    open_read_only_session,
    resolve_managed_file_path,
)
from app.services.metadata_explorer.masker import DataMasker

__all__ = [
    "DataMasker",
    "DataSourceTarget",
    "ExplorerConfigurationError",
    "ExplorerConnectionError",
    "ExplorerDependencyError",
    "ExplorerSourceError",
    "ExplorerTableNotFoundError",
    "ExplorerUnsupportedSourceError",
    "FileFormat",
    "MAX_FILE_BYTES",
    "MAX_FILE_SCAN_ROWS",
    "MAX_SAMPLE_ROWS",
    "MAX_TABLES_PER_EXPLORATION",
    "MetadataExplorerError",
    "ReadOnlyMetadataExplorer",
    "ReadOnlySession",
    "SessionFactory",
    "SqlDialect",
    "get_dialect_adapter",
    "open_read_only_session",
    "resolve_managed_file_path",
]
