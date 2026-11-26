"""受限本地文件探查适配器（仅支持受管目录内 CSV / Parquet，含 T2-01 沙箱校验）。"""

from __future__ import annotations

import csv
import re
from collections.abc import Sequence
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from app.core.config import Settings
from app.models.enums import DataSourceTypeEnum
from app.schemas.datasource import ColumnMeta
from app.services.metadata_explorer.masker import sanitize_header_names
from app.services.metadata_explorer.sql_adapters import (
    DataSourceTarget,
    ExplorerConfigurationError,
    ExplorerDependencyError,
    ExplorerSourceError,
    ExplorerUnsupportedSourceError,
)

MAX_FILE_BYTES: Final[int] = 64 * 1024 * 1024
MAX_FILE_SCAN_ROWS: Final[int] = 1_000_000

_URI_SCHEME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,}:")
_TYPE_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?"), "TIMESTAMP"),
    (re.compile(r"^\d{4}-\d{2}-\d{2}$"), "DATE"),
    (re.compile(r"^-?\d+$"), "BIGINT"),
    (re.compile(r"^-?\d+\.\d+$"), "DOUBLE"),
)


class FileFormat(StrEnum):
    """本地文件格式枚举（仅支持 CSV 与 Parquet）。"""

    CSV = "CSV"
    PARQUET = "PARQUET"


def _extract_raw_file_path(target: DataSourceTarget) -> str:
    raw = target.extra_params.get("path") or target.extra_params.get("file_path")
    if not (isinstance(raw, Path) or (isinstance(raw, str) and raw.strip())):
        raw = (
            f"{target.host}/{target.database_name}"
            if target.host and target.database_name
            else (target.database_name or target.host)
        )
    if raw is None:
        raise ExplorerConfigurationError("FILE_PATH_MISSING")
    if not isinstance(raw, (str, Path)):
        raise ExplorerConfigurationError("FILE_PATH_INVALID")
    raw_str = str(raw).strip()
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
    if not tenant_str or "\x00" in tenant_str or tenant_str in {".", ".."} or any(
        sep in tenant_str for sep in ("/", "\\")
    ):
        raise ExplorerConfigurationError("TENANT_ID_INVALID")
    tenant_root = (allowed_root / tenant_str).resolve()
    if tenant_root == allowed_root or not tenant_root.is_relative_to(allowed_root):
        raise ExplorerConfigurationError("TENANT_ROOT_INVALID")
    return tenant_root


def resolve_managed_file_path(
    target: DataSourceTarget, *, settings: Settings, tenant_id: Any = None,
    require_exists: bool = True,
) -> Path:
    """将文件数据源路径严格限制在受管根目录内，阻断路径穿越与符号链接逃逸。"""
    raw_str = _extract_raw_file_path(target)
    if "\x00" in raw_str:
        raise ExplorerConfigurationError("FILE_PATH_INVALID")
    if (
        raw_str.startswith(("~", "\\\\", "//")) or _URI_SCHEME_RE.match(raw_str)
        or ".." in [s for s in re.split(r"[/\\]+", raw_str) if s]
    ):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    candidate = Path(raw_str)
    if (candidate.drive or candidate.root) and not candidate.is_absolute():
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    sandbox_root = _resolve_sandbox_root(settings=settings, tenant_id=tenant_id)
    target_path = candidate if candidate.is_absolute() else (sandbox_root / candidate)
    try:
        lexical = target_path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT") from None
    if lexical == sandbox_root or not lexical.is_relative_to(sandbox_root):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    if not require_exists:
        return lexical
    label = candidate.name or target_path.name
    try:
        resolved = target_path.resolve(strict=True)
    except FileNotFoundError:
        raise ExplorerSourceError(f"FILE_NOT_FOUND {label}") from None
    except (OSError, RuntimeError, ValueError) as exc:
        raise ExplorerSourceError(f"FILE_NOT_READABLE {label}") from exc
    if resolved == sandbox_root or not resolved.is_relative_to(sandbox_root):
        raise ExplorerConfigurationError("FILE_PATH_OUTSIDE_ALLOWED_ROOT")
    if not resolved.is_file():
        raise ExplorerSourceError(f"FILE_NOT_REGULAR {resolved.name}")
    return resolved


def resolve_file_format(target: DataSourceTarget, path: Path) -> FileFormat:
    """解析受管文件格式（仅支持 CSV 与 Parquet）。"""
    configured = str(target.extra_params.get("format") or "").strip().lower()
    if configured:
        if configured in {"csv", "parquet"}:
            return FileFormat(configured.upper())
        raise ExplorerUnsupportedSourceError(f"FILE_FORMAT_UNSUPPORTED {configured}")
    suffix = path.suffix.lower()
    if suffix in {".csv", ".parquet"}:
        return FileFormat(suffix.lstrip(".").upper())
    if target.ds_type in {DataSourceTypeEnum.CSV, DataSourceTypeEnum.PARQUET}:
        return FileFormat(target.ds_type.value)
    raise ExplorerUnsupportedSourceError(f"FILE_FORMAT_UNSUPPORTED {suffix or 'unknown'}")


def ensure_file_readable(
    path: Path, file_format: FileFormat, *, max_file_bytes: int = MAX_FILE_BYTES
) -> int:
    """校验文件可读且未超字节上限，返回文件字节数。"""
    del file_format
    try:
        size = path.stat().st_size
        if size > max_file_bytes:
            raise ExplorerSourceError(f"FILE_TOO_LARGE {path.name}")
        path.open("rb").close()
    except ExplorerSourceError:
        raise
    except OSError as exc:
        raise ExplorerSourceError(f"FILE_NOT_READABLE {path.name}") from exc
    return size


def _infer_data_type(values: Sequence[Any]) -> str:
    non_null = [v for v in values if v is not None and v != ""]
    if not non_null:
        return "TEXT"
    for pred, dtype in (
        (lambda v: isinstance(v, bool), "BOOLEAN"),
        (lambda v: isinstance(v, int) and not isinstance(v, bool), "BIGINT"),
        (lambda v: isinstance(v, (int, float)) and not isinstance(v, bool), "DOUBLE"),
        (lambda v: isinstance(v, datetime), "TIMESTAMP"),
        (lambda v: isinstance(v, date) and not isinstance(v, datetime), "DATE"),
    ):
        if all(pred(v) for v in non_null):
            return dtype
    texts = [str(v).strip() for v in non_null]
    for pattern, dtype in _TYPE_PATTERNS:
        if all(pattern.match(t) for t in texts):
            return dtype
    return "TEXT"


def _read_csv_rows(
    path: Path, *, limit: int, encoding: str, delimiter: str
) -> tuple[list[str], list[dict[str, Any]], int | None]:
    if not isinstance(delimiter, str) or len(delimiter) != 1:
        raise ExplorerConfigurationError("CSV_DELIMITER_INVALID")
    try:
        with path.open("r", encoding=encoding, newline="") as handle:
            reader = csv.reader(handle, delimiter=delimiter)
            header = next(reader, None)
            if not header:
                raise ExplorerSourceError(f"FILE_HEADER_MISSING {path.name}")
            fieldnames = sanitize_header_names([str(cell) for cell in header])
            samples: list[dict[str, Any]] = []
            total, truncated = 0, False
            for row in reader:
                total += 1
                if len(samples) < limit:
                    samples.append(
                        {
                            name: row[idx] if idx < len(row) else None
                            for idx, name in enumerate(fieldnames)
                        }
                    )
                if total >= MAX_FILE_SCAN_ROWS:
                    truncated = True
                    break
    except (LookupError, UnicodeDecodeError) as exc:
        raise ExplorerSourceError(f"FILE_ENCODING_INVALID {path.name}") from exc
    return fieldnames, samples, None if truncated else total


def _read_parquet_rows(
    path: Path, *, limit: int, size_bytes: int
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
            name=field.name, data_type=str(field.type)[:128],
            nullable=bool(field.nullable), is_primary_key=False, ordinal_position=index + 1,
        )
        for index, field in enumerate(parquet_file.schema_arrow)
    ]
    samples: list[dict[str, Any]] = []
    for batch in parquet_file.iter_batches(batch_size=max(1, limit)):
        samples.extend(batch.to_pylist())
        if len(samples) >= limit:
            break
    return samples[:limit], int(parquet_file.metadata.num_rows), size_bytes, columns


def read_managed_file(
    path: Path,
    file_format: FileFormat,
    *,
    limit: int,
    encoding: str = "utf-8-sig",
    delimiter: str = ",",
    max_file_bytes: int = MAX_FILE_BYTES,
) -> tuple[list[dict[str, Any]], int | None, int, list[ColumnMeta]]:
    """读取受管目录内的 CSV 或 Parquet 文件元信息与样本行。"""
    size_bytes = ensure_file_readable(path, file_format, max_file_bytes=max_file_bytes)
    if file_format is FileFormat.PARQUET:
        return _read_parquet_rows(path, limit=limit, size_bytes=size_bytes)
    names, samples, total = _read_csv_rows(
        path, limit=limit, encoding=encoding, delimiter=delimiter
    )
    columns = [
        ColumnMeta(
            name=name, data_type=_infer_data_type([row.get(name) for row in samples]),
            nullable=any(row.get(name) is None for row in samples),
            is_primary_key=False, ordinal_position=index,
        )
        for index, name in enumerate(names, start=1)
    ]
    return samples, total, size_bytes, columns
