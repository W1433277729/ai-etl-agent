"""SeaTunnel Zeta 数据面引擎适配器与本地嵌入式流式等价执行器。

本模块是 ``Agent.md`` 红线第 1、8、9 条在数据面的落地实现：

1. **双模式真实执行**（通过配置自动探测切换，绝不伪造静态数字）：
   - ``ZETA_REST``：把 Worker 内存中物化凭据后的 HOCON 提交到 SeaTunnel Zeta REST
     API。提交 / 查询 / 取消三处均按 **V2 → V1** 自适应探测：优先 3.x 的
     ``POST /submit-job``（或 ``/seatunnel/api/v1/job/submit``）、
     ``GET /job-info/{jobId}``、``POST /stop-job``；任一返回 404 立即回退 2.3.x 的
     ``/hazelcast/rest/maps/submit-job``、``/hazelcast/rest/maps/running-job/{jobId}``、
     ``/hazelcast/rest/maps/cancel-job/{jobId}``，并轮询同一作业的实时指标；
   - ``EMBEDDED``：未启动 Zeta 5801 容器、探活失败或连接超时时的无缝回退。在无 JVM
     容器的 CI / Pytest 环境中，直接依据同一份不可变 ``EtlPlan`` + ``QualityContract``
     重新生成确定性 SQL，以 micro-batch（默认 50 行）从源库**只读**拉取数据，按
     ``dedup_strategy`` 主键去重，按质量规则分流：
     有效数据写入 ``{target_table}__shadow``，违规数据附带 ``error_code`` /
     ``rule_expr`` / ``raw_record_json`` / ``captured_at`` 写入 ``{target_table}_err``，
     每批向监督回调汇报真实指标。

2. **零明文凭据**：``materialize_hocon_secrets`` 只在 Worker 内存中把
   ``${SECRET_*}`` 替换为真实口令；任何异常 / 日志都不包含口令值。

3. **真实数据库读写**：嵌入式执行器通过 ``StreamingSqlConnection`` 抽象访问真实
   SQLite / PostgreSQL。源端连接可以声明为只读（SQLite ``mode=ro`` + ``query_only``，
   PostgreSQL ``SET TRANSACTION READ ONLY``），源表绝不会被写入。

安全边界：本模块的 SQL 只允许使用 :class:`EtlPlan` / :class:`QualityContract` 中经过
强类型校验的标识符与规则片段；渲染前再次做白名单校验（纵深防御），因此不存在拼接
任意用户输入到 SQL 的通道。
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from datetime import time as datetime_time
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Protocol

import asyncpg
import httpx

from app.schemas.etl_plan import (
    DEDUP_ROW_NUMBER_COLUMN,
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
)

__all__ = [
    "CAPTURED_AT_COLUMN",
    "DEFAULT_MICRO_BATCH_SIZE",
    "ERROR_CODE_COLUMN",
    "RAW_RECORD_COLUMN",
    "RULE_EXPR_COLUMN",
    "AsyncpgStreamingConnection",
    "BatchMetricsSnapshot",
    "ExecutionMode",
    "JobExecutionResult",
    "JobExecutionStatus",
    "RestApiFamily",
    "SeaTunnelConfigurationError",
    "SeaTunnelCredentialError",
    "SeaTunnelExecutionError",
    "SeaTunnelJobCanceledError",
    "SeaTunnelJobFailedError",
    "SeaTunnelSchemaError",
    "SeaTunnelZetaClient",
    "SqliteStreamingConnection",
    "StreamingSqlConnection",
    "ZetaJobStatus",
    "compile_embedded_stream_sql",
    "materialize_hocon_secrets",
    "open_streaming_connection",
    "quote_identifier",
    "quote_relation",
    "resolve_connection",
]

logger = logging.getLogger(__name__)

#: 每批读取/写入的行数（micro-batch）。
DEFAULT_MICRO_BATCH_SIZE: Final[int] = 50

#: 错误分流表的四个元数据列（与 ``etl_plan._build_error_sql`` 完全一致）。
ERROR_CODE_COLUMN: Final[str] = "error_code"
RULE_EXPR_COLUMN: Final[str] = "rule_expr"
RAW_RECORD_COLUMN: Final[str] = "raw_record_json"
CAPTURED_AT_COLUMN: Final[str] = "captured_at"

#: 嵌入式流式 SQL 的内部列别名（绝不写入目标表）。
ERROR_CODE_ALIAS: Final[str] = "__etl_error_code"
RULE_EXPR_ALIAS: Final[str] = "__etl_rule_expr"
_STREAM_ALIAS: Final[str] = "__etl_stream"

#: HOCON 中的变量占位符（Worker 在内存中一次性物化）。
_PLACEHOLDER_RE: Final[re.Pattern[str]] = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SQL_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_JOB_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

#: SeaTunnel Zeta REST API 的两个版本族。
#:
#: - ``V2``：SeaTunnel 3.x / 高版本（``/overview``、``POST /submit-job``、
#:   ``GET /job-info/{jobId}``、``POST /stop-job``，以及 ``/seatunnel/api/v1/job/submit``
#:   这一 3.1.0 引入的别名路径）；
#: - ``V1``：SeaTunnel 2.3.x（``/hazelcast/rest/maps/...`` 系列）。
#:
#: 探测顺序固定为 V2 -> V1：任一版本路径返回 404 时立即回退到另一版本，因此同一份
#: Worker 代码可同时驱动 2.3.x 与 3.1.0 容器。两条路径都不可达（未启动 Zeta 容器 /
#: 连接超时）时由 :meth:`SeaTunnelZetaClient.detect_mode` 无缝回退到内置的
#: Embedded Streaming Runner，按 micro-batch 真实读写源表、影子表与错误分流表。
_V2_SUBMIT_PATHS: Final[tuple[str, ...]] = (
    "/submit-job",
    "/seatunnel/api/v1/job/submit",
)
_V2_PROBE_PATHS: Final[tuple[str, ...]] = ("/overview", "/health")
_V2_JOB_INFO_PATH: Final[str] = "/job-info"
_V2_FINISHED_JOBS_PATH: Final[str] = "/finished-jobs"
_V2_STOP_PATH: Final[str] = "/stop-job"

_V1_SUBMIT_PATHS: Final[tuple[str, ...]] = ("/hazelcast/rest/maps/submit-job",)
_V1_PROBE_PATHS: Final[tuple[str, ...]] = ("/hazelcast/rest/maps/system-monitoring-information",)
_V1_RUNNING_JOB_PATH: Final[str] = "/hazelcast/rest/maps/running-job"
_V1_FINISHED_JOBS_PATH: Final[str] = "/hazelcast/rest/maps/finished-jobs"
_V1_CANCEL_JOB_PATH: Final[str] = "/hazelcast/rest/maps/cancel-job"

#: 兼容别名（历史常量名，供既有集成脚本引用）。
_PROBE_PATH: Final[str] = _V1_PROBE_PATHS[0]

_READ_METRIC_KEYS: Final[tuple[str, ...]] = (
    "readRowCount",
    "sourceReceivedCount",
    "sourceReadCount",
    "readRows",
)
_WRITE_METRIC_KEYS: Final[tuple[str, ...]] = (
    "writeRowCount",
    "sinkWriteCount",
    "sinkWriteRows",
    "writeRows",
)
_WRITE_BYTES_METRIC_KEYS: Final[tuple[str, ...]] = (
    "writeBytes",
    "sinkWriteBytes",
    "sinkWriteByteCount",
)
_ERROR_METRIC_KEYS: Final[tuple[str, ...]] = (
    "errorRowCount",
    "errorRedirectRows",
    "sinkErrorCount",
)
_AMPLIFICATION_METRIC_KEYS: Final[tuple[str, ...]] = (
    "amplificationRatio",
    "amplification_ratio",
)

_JOIN_KEYWORDS: Final[dict[str, str]] = {
    "INNER": "INNER JOIN",
    "LEFT": "LEFT JOIN",
    "RIGHT": "RIGHT JOIN",
    "FULL": "FULL OUTER JOIN",
}

_SQLITE_TIME_TYPES: Final[frozenset[str]] = frozenset(
    {"DATE", "TIME", "TIMESTAMP", "TIMESTAMPTZ", "DATETIME"}
)
_SQLITE_INT_TYPES: Final[frozenset[str]] = frozenset(
    {"INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT"}
)
_SQLITE_NUMERIC_TYPES: Final[frozenset[str]] = frozenset({"DECIMAL", "NUMERIC", "NUMBER", "MONEY"})
_SQLITE_FLOAT_TYPES: Final[frozenset[str]] = frozenset(
    {"FLOAT", "DOUBLE", "DOUBLE PRECISION", "REAL"}
)


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class SeaTunnelExecutionError(RuntimeError):
    """数据面执行失败的基类；消息中绝不允许出现明文凭据。"""


class SeaTunnelConfigurationError(SeaTunnelExecutionError):
    """客户端配置不完整或连接器不支持当前数据源。"""


class SeaTunnelSchemaError(SeaTunnelExecutionError):
    """影子表 / 错误表结构缺失或与冻结计划不一致。"""


class SeaTunnelCredentialError(SeaTunnelExecutionError):
    """HOCON 中仍有未物化的 ``${SECRET_*}`` 占位符。"""


class SeaTunnelJobFailedError(SeaTunnelExecutionError):
    """引擎作业以失败状态结束。"""


class SeaTunnelJobCanceledError(SeaTunnelExecutionError):
    """作业被显式取消（人工中断或监督硬中断）。"""


# ---------------------------------------------------------------------------
# 指标快照
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class BatchMetricsSnapshot:
    """一个 micro-batch 结束时的累计运行时指标。

    字段与 T5.1 任务卡的数据结构契约严格一致；所有数值均来自真实读写的行/字节，
    不做任何硬编码。
    """

    read_rows: int
    valid_write_rows: int
    error_redirect_rows: int
    write_bytes: int
    elapsed_seconds: float
    rejection_rate: float
    amplification_ratio: float

    def __post_init__(self) -> None:
        for name in (
            "read_rows",
            "valid_write_rows",
            "error_redirect_rows",
            "write_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} 必须是非负整数")
        if self.elapsed_seconds < 0:
            raise ValueError("elapsed_seconds 不得为负数")
        if not 0.0 <= self.rejection_rate <= 1.0:
            raise ValueError("rejection_rate 必须位于 [0, 1]")
        if self.amplification_ratio < 0:
            raise ValueError("amplification_ratio 不得为负数")

    @classmethod
    def from_counters(
        cls,
        *,
        read_rows: int,
        valid_write_rows: int,
        error_redirect_rows: int,
        write_bytes: int,
        elapsed_seconds: float,
        source_baseline_rows: int,
    ) -> BatchMetricsSnapshot:
        """由累计计数器构造快照。

        - ``rejection_rate = error_redirect_rows / read_rows``；
        - ``amplification_ratio = read_rows / max(source_baseline_rows, 1)``，
          其中基线是执行前对全部源表做精确 ``COUNT(*)`` 的和。笛卡尔积爆炸时
          联表输出行数会远大于基线行数，从而触发放大比预算。
        """
        rejection_rate = 0.0 if read_rows == 0 else error_redirect_rows / read_rows
        baseline = max(int(source_baseline_rows), 1)
        return cls(
            read_rows=read_rows,
            valid_write_rows=valid_write_rows,
            error_redirect_rows=error_redirect_rows,
            write_bytes=write_bytes,
            elapsed_seconds=elapsed_seconds,
            rejection_rate=rejection_rate,
            amplification_ratio=read_rows / baseline,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "read_rows": self.read_rows,
            "valid_write_rows": self.valid_write_rows,
            "error_redirect_rows": self.error_redirect_rows,
            "write_bytes": self.write_bytes,
            "elapsed_seconds": self.elapsed_seconds,
            "rejection_rate": self.rejection_rate,
            "amplification_ratio": self.amplification_ratio,
        }


# ---------------------------------------------------------------------------
# 执行模式与结果
# ---------------------------------------------------------------------------
class ExecutionMode(StrEnum):
    """数据面执行驱动的两种真实模式。"""

    ZETA_REST = "ZETA_REST"
    EMBEDDED = "EMBEDDED"


class JobExecutionStatus(StrEnum):
    """客户端侧的作业生命周期状态。"""

    SUBMITTED = "SUBMITTED"
    RUNNING = "RUNNING"
    FINISHED = "FINISHED"
    CANCELED = "CANCELED"
    FAILED = "FAILED"


class RestApiFamily(StrEnum):
    """已探测命中的 Zeta REST API 版本族（提交/查询/取消三处共用同一结论）。"""

    V2 = "V2"
    V1 = "V1"


@dataclass(frozen=True, slots=True)
class JobExecutionResult:
    """一次数据面执行的最终结果。"""

    job_id: str
    mode: ExecutionMode
    status: JobExecutionStatus
    metrics: BatchMetricsSnapshot
    shadow_table: str
    error_table: str
    duplicate_rows_dropped: int = 0
    engine_error: str | None = None


@dataclass(frozen=True, slots=True)
class ZetaJobStatus:
    """Zeta REST 轮询得到的作业状态与引擎指标。"""

    job_id: str
    state: str
    read_rows: int = 0
    write_rows: int = 0
    write_bytes: int = 0
    error_rows: int = 0
    amplification_ratio: float | None = None
    payload: Mapping[str, Any] | None = None


MetricsCallback = Callable[[BatchMetricsSnapshot], Awaitable[None]]


# ---------------------------------------------------------------------------
# 通用 SQL 工具（白名单 + 方言适配）
# ---------------------------------------------------------------------------
def _endpoint_present(status_code: int) -> bool:
    """判断探活端点是否真实存在（404 只代表路径不存在，不能作为命中信号）。"""
    if 200 <= status_code < 400:
        return True
    return status_code in {401, 403, 405}


def _split_relation(relation: str) -> tuple[str, ...]:
    """拆分 ``[catalog.][schema.]table`` 并逐段校验安全标识符。"""
    if not isinstance(relation, str) or not relation.strip():
        raise SeaTunnelConfigurationError("表名不得为空")
    parts = relation.strip().split(".")
    if not 1 <= len(parts) <= 3:
        raise SeaTunnelConfigurationError(f"非法表名：{relation!r}")
    for part in parts:
        if not _SQL_IDENTIFIER_RE.fullmatch(part):
            raise SeaTunnelConfigurationError(f"非法表名片段：{part!r}")
    return tuple(parts)


def _quote_relation(relation: str) -> str:
    """把 ``[schema.]table`` 渲染为逐段双引号包裹的安全关系名。"""
    return ".".join(f'"{part}"' for part in _split_relation(relation))


def _quote_identifier(identifier: str) -> str:
    if not _SQL_IDENTIFIER_RE.fullmatch(identifier):
        raise SeaTunnelConfigurationError(f"非法 SQL 标识符：{identifier!r}")
    return f'"{identifier}"'


def quote_identifier(identifier: str) -> str:
    """公开的标识符引用工具（供原子 Swap / 回滚执行器复用）。"""
    return _quote_identifier(identifier)


def quote_relation(relation: str) -> str:
    """公开的关系名引用工具（逐段白名单校验后双引号包裹）。"""
    return _quote_relation(relation)


def _sql_literal(text: str) -> str:
    """渲染 SQL 单引号字符串字面量（单引号双写转义）。"""
    return "'" + text.replace("'", "''") + "'"


def _cast_base_type(cast_to: str) -> str:
    return cast_to.split("(", 1)[0].strip().upper()


def _sqlite_storage_type(cast_to: str) -> str:
    """把 ``cast_to`` 映射为 SQLite 的存储类，避免 ``TIMESTAMPTZ`` 被数值亲和转换。"""
    base = _cast_base_type(cast_to)
    if base in _SQLITE_INT_TYPES or base == "BOOLEAN":
        return "INTEGER"
    if base in _SQLITE_NUMERIC_TYPES:
        return "NUMERIC"
    if base in _SQLITE_FLOAT_TYPES:
        return "REAL"
    if base in _SQLITE_TIME_TYPES:
        return "TEXT"
    return "TEXT"


def _postgres_type(cast_to: str) -> str:
    """校验并返回 PostgreSQL 目标类型（拒绝任何非类型字符）。"""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_ ]*(\(\s*\d{1,4}(\s*,\s*\d{1,4})?\s*\))?", cast_to):
        raise SeaTunnelConfigurationError(f"不安全的 PostgreSQL 类型：{cast_to!r}")
    return cast_to


def _render_cast(expression: str, cast_to: str | None, dialect: str) -> str:
    if cast_to is None:
        return expression
    if dialect == "sqlite":
        return f"CAST({expression} AS {_sqlite_storage_type(cast_to)})"
    return f"CAST({expression} AS {_postgres_type(cast_to)})"


def _render_pii(transform: str, expression: str, dialect: str) -> str:
    """按方言渲染 PII 脱敏 SQL（语义与 ``etl_plan`` 编译器保持一致）。"""
    if transform == "NONE":
        return expression
    if dialect == "sqlite":
        if transform == "MASK_PHONE":
            masked = (
                f"substr({expression}, 1, 3) || '****' || "
                f"substr({expression}, length({expression}) - 3, 4)"
            )
        elif transform == "MASK_ID_CARD":
            masked = (
                f"substr({expression}, 1, 6) || '********' || "
                f"substr({expression}, length({expression}) - 3, 4)"
            )
        elif transform == "MASK_EMAIL":
            masked = (
                f"substr({expression}, 1, 1) || '***' || "
                f"substr({expression}, instr({expression}, '@'))"
            )
        elif transform == "MASK_NAME":
            masked = (
                f"substr({expression}, 1, 1) || '***' || "
                f"substr({expression}, length({expression}), 1)"
            )
        else:  # pragma: no cover - Pydantic 已限制枚举
            raise SeaTunnelConfigurationError(f"不支持的脱敏策略：{transform}")
    else:
        if transform == "MASK_PHONE":
            masked = (
                f"substring({expression} from 1 for 3) || '****' || "
                f"substring({expression} from length({expression}) - 3 for 4)"
            )
        elif transform == "MASK_ID_CARD":
            masked = (
                f"substring({expression} from 1 for 6) || '********' || "
                f"substring({expression} from length({expression}) - 3 for 4)"
            )
        elif transform == "MASK_EMAIL":
            masked = (
                f"substring({expression} from 1 for 1) || '***' || "
                f"substring({expression} from position('@' in {expression}))"
            )
        elif transform == "MASK_NAME":
            masked = (
                f"substring({expression} from 1 for 1) || '***' || "
                f"substring({expression} from length({expression}) for 1)"
            )
        else:  # pragma: no cover - Pydantic 已限制枚举
            raise SeaTunnelConfigurationError(f"不支持的脱敏策略：{transform}")
    # NULL 输入保持 NULL，避免把空值伪装成 "***" 脱敏值。
    return f"CASE WHEN ({expression}) IS NULL THEN NULL ELSE {masked} END"


def _render_mapping_expression(
    mapping: FieldMapping,
    *,
    source_alias: str,
    dialect: str,
) -> str:
    """渲染单列映射：源列 / 自由表达式 → 脱敏 → 显式类型转换。"""
    if mapping.expression is not None:
        base = mapping.expression.strip()
    else:
        base = f"{source_alias}.{mapping.source_column}"
    masked = _render_pii(mapping.pii_transform, base, dialect)
    return _render_cast(masked, mapping.cast_to, dialect)


def _render_target_expression(
    plan: EtlPlan,
    target_column: str,
    *,
    alias_by_table: Mapping[str, str],
    dialect: str,
) -> str:
    mapping = plan.mapping_for_target(target_column)
    if mapping is None:  # pragma: no cover - EtlPlan 已校验
        raise SeaTunnelConfigurationError(f"目标列未映射：{target_column}")
    return _render_mapping_expression(
        mapping,
        source_alias=alias_by_table[mapping.source_table],
        dialect=dialect,
    )


def _render_rule_case(
    quality: QualityContract,
    *,
    alias: str,
    value_of: Callable[[QualityRule], str],
) -> str:
    """渲染质量规则 CASE 分支；规则顺序决定违规时命中的第一个 ``error_code``。"""
    lines = ["  CASE"]
    for rule in quality.rules:
        predicate = f"COALESCE(({rule.sql_predicate}), FALSE)"
        lines.append(f"    WHEN NOT {predicate} THEN {_sql_literal(value_of(rule))}")
    lines.append("    ELSE NULL")
    lines.append(f"  END AS {alias}")
    return "\n".join(lines)


def compile_embedded_stream_sql(
    plan: EtlPlan,
    quality: QualityContract,
    *,
    dialect: str,
) -> str:
    """生成嵌入式执行器的单条流式 SQL（真实在源库执行）。

    结构（两段式，保证质量规则可以引用目标列名）：

    .. code-block:: sql

        SELECT __etl_stream.*,
               CASE ... END AS __etl_error_code,
               CASE ... END AS __etl_rule_expr
        FROM (
            SELECT <mapping_expr> AS <target_column>, ...
                   ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...) AS __etl_dedup_row_number
            FROM "<first_table>" AS src_0
            INNER JOIN "<next_table>" AS src_1 ON ...
        ) AS __etl_stream

    去重窗口由数据库真实计算，Python 侧只丢弃 ``row_number != 1`` 的重复行，
    因此跨 micro-batch 的主键去重语义不会失效。
    """
    if dialect not in {"sqlite", "postgresql"}:
        raise SeaTunnelConfigurationError(f"嵌入式执行器不支持方言：{dialect}")
    for reserved in (DEDUP_ROW_NUMBER_COLUMN, ERROR_CODE_ALIAS, RULE_EXPR_ALIAS):
        if reserved in plan.target_columns:
            raise SeaTunnelConfigurationError(f"目标列名与内部保留列冲突：{reserved}")

    alias_by_table = {table: f"src_{index}" for index, table in enumerate(plan.source_tables)}
    select_items: list[str] = []
    for mapping in plan.field_mappings:
        rendered = _render_mapping_expression(
            mapping,
            source_alias=alias_by_table[mapping.source_table],
            dialect=dialect,
        )
        select_items.append(f"  {rendered} AS {mapping.target_column}")
    if plan.dedup_strategy is not None:
        partition = ", ".join(
            _render_target_expression(
                plan,
                key,
                alias_by_table=alias_by_table,
                dialect=dialect,
            )
            for key in plan.dedup_strategy.partition_keys
        )
        order_by = _render_target_expression(
            plan,
            plan.dedup_strategy.order_by_column,
            alias_by_table=alias_by_table,
            dialect=dialect,
        )
        select_items.append(
            f"  ROW_NUMBER() OVER (PARTITION BY {partition} ORDER BY {order_by} "
            f"{plan.dedup_strategy.order_direction}) AS {DEDUP_ROW_NUMBER_COLUMN}"
        )

    lines = ["SELECT"]
    lines.append(",\n".join(select_items))
    lines.append(f"FROM {_quote_relation(plan.source_tables[0])} AS src_0")
    for join in plan.join_conditions:
        left_alias = alias_by_table[join.left_table]
        right_alias = alias_by_table[join.right_table]
        on_clause = f"{left_alias}.{join.left_column} = {right_alias}.{join.right_column}"
        for predicate in join.extra_predicates:
            on_clause = f"{on_clause} AND ({predicate})"
        lines.append(
            f"{_JOIN_KEYWORDS[join.join_type]} {_quote_relation(join.right_table)} "
            f"AS {right_alias} ON {on_clause}"
        )
    inner = "\n".join(lines)

    if quality.rules:
        error_clause = _render_rule_case(
            quality,
            alias=ERROR_CODE_ALIAS,
            value_of=lambda rule: rule.error_code,
        )
        rule_clause = _render_rule_case(
            quality,
            alias=RULE_EXPR_ALIAS,
            value_of=lambda rule: rule.sql_predicate,
        )
    else:
        error_clause = f"  CAST(NULL AS VARCHAR) AS {ERROR_CODE_ALIAS}"
        rule_clause = f"  CAST(NULL AS VARCHAR) AS {RULE_EXPR_ALIAS}"

    return (
        f"SELECT\n  {_STREAM_ALIAS}.*,\n{error_clause},\n{rule_clause}\n"
        f"FROM (\n{inner}\n) AS {_STREAM_ALIAS}"
    )


def _insert_sql(table: str, columns: Sequence[str]) -> str:
    """生成参数化的 INSERT 语句；占位符统一使用 ``?``，由连接层按方言翻译。"""
    if not columns:
        raise SeaTunnelConfigurationError("INSERT 列清单不得为空")
    rendered_columns = ", ".join(_quote_identifier(column) for column in columns)
    placeholders = ", ".join("?" for _ in columns)
    return f"INSERT INTO {_quote_relation(table)} ({rendered_columns}) VALUES ({placeholders})"  # noqa: S608


def _column_type(mapping: FieldMapping | None, dialect: str) -> str:
    if mapping is None or mapping.cast_to is None:
        return "TEXT"
    if dialect == "sqlite":
        return _sqlite_storage_type(mapping.cast_to)
    return _postgres_type(mapping.cast_to)


# ---------------------------------------------------------------------------
# 数据值适配
# ---------------------------------------------------------------------------
def _json_safe(value: Any) -> Any:
    """把数据库返回值归一为可 JSON 序列化的结构（不改变数值精度）。"""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, (datetime, date, datetime_time)):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<binary:{len(bytes(value))} bytes>"
    return str(value)


def _adapt_value(value: Any, dialect: str) -> Any:
    """把 Python 值适配为驱动可接受的参数类型。"""
    if value is None:
        return None
    if isinstance(value, Decimal):
        return str(value) if dialect == "sqlite" else value
    if isinstance(value, (datetime, date, datetime_time)):
        return value.isoformat() if dialect == "sqlite" else value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, bool) and dialect == "sqlite":
        return int(value)
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return value


def _encoded_value_size(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        return 1
    if isinstance(value, int):
        return 8
    if isinstance(value, (float, Decimal)):
        return 8
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(bytes(value))
    if isinstance(value, datetime):
        return 32
    return len(str(value).encode("utf-8"))


def _row_write_bytes(values: Sequence[Any]) -> int:
    """按实际写入值估算协议字节数：8 字节行头 + 每列 1 字节空值位图 + 值字节。"""
    return 8 + len(values) + sum(_encoded_value_size(value) for value in values)


def _raw_record_json(plan: EtlPlan, row: Mapping[str, Any]) -> str:
    payload = {column: _json_safe(row[column]) for column in plan.target_columns}
    return json.dumps(payload, ensure_ascii=False, sort_keys=False, default=str)


# ---------------------------------------------------------------------------
# 连接抽象
# ---------------------------------------------------------------------------
class StreamingSqlConnection(Protocol):
    """嵌入式执行器所需的最小异步数据库连接协议。"""

    dialect: str

    def stream(
        self,
        sql: str,
        params: Sequence[Any] = (),
        *,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
    ) -> AsyncIterator[list[dict[str, Any]]]: ...

    async def fetch_all(
        self,
        sql: str,
        params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]: ...

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int: ...

    async def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> int: ...

    async def execute_transaction(self, statements: Sequence[str]) -> None: ...

    async def table_exists(self, table: str) -> bool: ...

    async def column_names(self, table: str) -> list[str]: ...

    async def count_rows(self, table: str) -> int: ...

    async def close(self) -> None: ...


class SqliteStreamingConnection:
    """基于标准库 ``sqlite3`` 的真实文件数据库连接（本地 CI / 单机仿真）。

    写连接串行化执行；每次流式读取使用独立的只读连接，保证 reader/writer 在
    WAL 模式下互不阻塞。``read_only=True`` 时物理上无法写入（``mode=ro``）。
    """

    dialect: Final[str] = "sqlite"

    def __init__(
        self,
        path: str | Path,
        *,
        read_only: bool = False,
        timeout: float = 30.0,
    ) -> None:
        raw_path = str(path)
        if raw_path == ":memory:" or "mode=memory" in raw_path:
            raise SeaTunnelConfigurationError(
                "嵌入式执行器要求磁盘文件数据库；:memory: 无法跨连接共享状态"
            )
        self._path = Path(raw_path).resolve()
        self._read_only = read_only
        self._timeout = timeout
        self._lock = asyncio.Lock()
        if read_only and not self._path.exists():
            raise SeaTunnelConfigurationError(f"只读源库文件不存在：{self._path}")
        self._connection = self._open(self._read_only)
        if not read_only:
            self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA busy_timeout=30000")
        if read_only:
            self._connection.execute("PRAGMA query_only=ON")
        self._closed = False

    @property
    def path(self) -> Path:
        return self._path

    @property
    def read_only(self) -> bool:
        return self._read_only

    def _open(self, read_only: bool) -> sqlite3.Connection:
        if read_only:
            uri = f"{self._path.as_uri()}?mode=ro"
            connection = sqlite3.connect(
                uri,
                uri=True,
                timeout=self._timeout,
                check_same_thread=False,
            )
        else:
            connection = sqlite3.connect(
                str(self._path),
                timeout=self._timeout,
                check_same_thread=False,
                isolation_level=None,
            )
        connection.row_factory = sqlite3.Row
        return connection

    def _ensure_writable(self) -> None:
        if self._read_only:
            raise SeaTunnelConfigurationError(
                f"只读连接拒绝写入：{self._path}（源库只允许 SELECT）"
            )

    async def stream(
        self,
        sql: str,
        params: Sequence[Any] = (),
        *,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
    ) -> AsyncIterator[list[dict[str, Any]]]:
        if batch_size <= 0:
            raise SeaTunnelConfigurationError("batch_size 必须为正整数")

        def _open_cursor() -> tuple[sqlite3.Connection, sqlite3.Cursor]:
            connection = self._open(read_only=True)
            try:
                cursor = connection.cursor()
                cursor.execute(sql, tuple(params))
            except Exception:
                connection.close()
                raise
            return connection, cursor

        connection, cursor = await asyncio.to_thread(_open_cursor)
        try:
            while True:
                rows = await asyncio.to_thread(cursor.fetchmany, batch_size)
                if not rows:
                    break
                yield [dict(row) for row in rows]
        finally:
            await asyncio.to_thread(connection.close)

    async def fetch_all(
        self,
        sql: str,
        params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        async for batch in self.stream(sql, params, batch_size=1_000):
            collected.extend(batch)
        return collected

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        self._ensure_writable()

        def _run() -> int:
            with self._connection:
                cursor = self._connection.execute(sql, tuple(params))
                return cursor.rowcount if cursor.rowcount is not None else 0

        async with self._lock:
            return await asyncio.to_thread(_run)

    async def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> int:
        self._ensure_writable()
        if not rows:
            return 0
        adapted = [tuple(_adapt_value(value, "sqlite") for value in row) for row in rows]

        def _run() -> int:
            # 一个 micro-batch 一个事务：要么整批落库，要么整批回滚。
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.executemany(sql, adapted)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
            else:
                self._connection.execute("COMMIT")
            return len(adapted)

        async with self._lock:
            return await asyncio.to_thread(_run)

    async def execute_transaction(self, statements: Sequence[str]) -> None:
        self._ensure_writable()
        if not statements:
            return

        def _run() -> None:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                for statement in statements:
                    self._connection.execute(statement)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise
            else:
                self._connection.execute("COMMIT")

        async with self._lock:
            await asyncio.to_thread(_run)

    async def table_exists(self, table: str) -> bool:
        parts = _split_relation(table)
        name = parts[-1]
        schema = parts[-2] if len(parts) >= 2 else None
        master = f"{_quote_identifier(schema)}.sqlite_master" if schema else "sqlite_master"
        sql = f"SELECT 1 AS found FROM {master} WHERE type IN ('table', 'view') AND name = ?"  # noqa: S608

        def _run() -> bool:
            cursor = self._connection.execute(sql, (name,))
            return cursor.fetchone() is not None

        async with self._lock:
            return await asyncio.to_thread(_run)

    async def column_names(self, table: str) -> list[str]:
        parts = _split_relation(table)
        name = parts[-1]
        pragma = (
            f"PRAGMA {_quote_identifier(parts[-2])}.table_info({_quote_identifier(name)})"
            if len(parts) >= 2
            else f"PRAGMA table_info({_quote_identifier(name)})"
        )

        def _run() -> list[str]:
            cursor = self._connection.execute(pragma)
            return [str(row["name"]) for row in cursor.fetchall()]

        async with self._lock:
            return await asyncio.to_thread(_run)

    async def count_rows(self, table: str) -> int:
        sql = f"SELECT COUNT(*) AS row_count FROM {_quote_relation(table)}"  # noqa: S608

        def _run() -> int:
            cursor = self._connection.execute(sql)
            row = cursor.fetchone()
            return int(row["row_count"]) if row is not None else 0

        async with self._lock:
            return await asyncio.to_thread(_run)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        await asyncio.to_thread(self._connection.close)


class AsyncpgStreamingConnection:
    """基于 ``asyncpg`` 的 PostgreSQL 连接（Docker 靶场 / 生产仿真数仓）。

    流式读取使用独立的只读事务（``SET TRANSACTION READ ONLY``），与仓库中元数据探查
    的只读锁定策略保持一致；写入使用显式参数化 SQL。
    """

    dialect: Final[str] = "postgresql"

    def __init__(self, dsn: str, *, timeout: float = 30.0) -> None:
        if not isinstance(dsn, str) or not dsn.startswith(("postgresql://", "postgres://")):
            raise SeaTunnelConfigurationError("AsyncpgStreamingConnection 需要 postgresql:// DSN")
        self._dsn = dsn
        self._timeout = timeout
        self._connection: asyncpg.Connection | None = None
        self._connect_lock = asyncio.Lock()
        self._lock = asyncio.Lock()
        self._closed = False

    async def _connection_or_connect(self) -> asyncpg.Connection:
        if self._connection is None:
            async with self._connect_lock:
                if self._connection is None:
                    self._connection = await asyncpg.connect(
                        self._dsn,
                        timeout=self._timeout,
                    )
        return self._connection

    async def stream(
        self,
        sql: str,
        params: Sequence[Any] = (),
        *,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
    ) -> AsyncIterator[list[dict[str, Any]]]:
        if batch_size <= 0:
            raise SeaTunnelConfigurationError("batch_size 必须为正整数")
        query = _translate_placeholders(sql)
        connection = await asyncpg.connect(self._dsn, timeout=self._timeout)
        try:
            async with connection.transaction(readonly=True):
                # asyncpg 仅在“可迭代游标”模式下允许 prefetch；这里显式
                # ``await cursor.fetch(batch_size)``，因此不能传 prefetch。
                cursor = await connection.cursor(query, *params)
                try:
                    while True:
                        rows = await cursor.fetch(batch_size)
                        if not rows:
                            break
                        yield [dict(row) for row in rows]
                finally:
                    # asyncpg Cursor 没有显式 close()，事务退出时自动释放服务端游标。
                    pass
        finally:
            await connection.close()

    async def fetch_all(
        self,
        sql: str,
        params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]:
        connection = await self._connection_or_connect()
        rows = await connection.fetch(_translate_placeholders(sql), *params)
        return [dict(row) for row in rows]

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        connection = await self._connection_or_connect()
        status = await connection.execute(_translate_placeholders(sql), *params)
        match = re.search(r"(\d+)$", status or "")
        return int(match.group(1)) if match else 0

    async def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> int:
        if not rows:
            return 0
        connection = await self._connection_or_connect()
        adapted = [tuple(_adapt_value(value, "postgresql") for value in row) for row in rows]
        await connection.executemany(_translate_placeholders(sql), adapted)
        return len(adapted)

    async def execute_transaction(self, statements: Sequence[str]) -> None:
        connection = await self._connection_or_connect()
        async with connection.transaction():
            for statement in statements:
                await connection.execute(statement)

    async def table_exists(self, table: str) -> bool:
        parts = _split_relation(table)
        name = parts[-1]
        schema = parts[-2] if len(parts) >= 2 else None
        connection = await self._connection_or_connect()
        row = await connection.fetchrow(
            "SELECT 1 AS found FROM information_schema.tables "
            "WHERE table_name = $1 AND table_schema = COALESCE($2, current_schema())",
            name,
            schema,
        )
        return row is not None

    async def column_names(self, table: str) -> list[str]:
        parts = _split_relation(table)
        name = parts[-1]
        schema = parts[-2] if len(parts) >= 2 else None
        connection = await self._connection_or_connect()
        rows = await connection.fetch(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = $1 AND table_schema = COALESCE($2, current_schema()) "
            "ORDER BY ordinal_position",
            name,
            schema,
        )
        return [str(row["column_name"]) for row in rows]

    async def count_rows(self, table: str) -> int:
        connection = await self._connection_or_connect()
        row = await connection.fetchrow(
            f"SELECT COUNT(*) AS row_count FROM {_quote_relation(table)}"  # noqa: S608
        )
        return int(row["row_count"]) if row is not None else 0

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._connection is not None:
            await self._connection.close()
            self._connection = None


def _translate_placeholders(sql: str) -> str:
    """把统一使用的 ``?`` 占位符翻译为 asyncpg 的 ``$1..$n``。

    逐字符扫描并跳过单引号字符串 / 双引号标识符（含双写转义），避免把质量规则
    字面量中的 ``?`` 误当成参数占位符。
    """
    counter = 0
    rendered: list[str] = []
    index = 0
    length = len(sql)
    quote_char: str | None = None
    while index < length:
        char = sql[index]
        if quote_char is not None:
            rendered.append(char)
            if char == quote_char:
                if index + 1 < length and sql[index + 1] == quote_char:
                    rendered.append(sql[index + 1])
                    index += 2
                    continue
                quote_char = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote_char = char
            rendered.append(char)
        elif char == "?":
            counter += 1
            rendered.append(f"${counter}")
        else:
            rendered.append(char)
        index += 1
    return "".join(rendered)


def resolve_connection(dsn: str | Path, *, read_only: bool = False) -> StreamingSqlConnection:
    """根据 DSN / 文件路径返回真实连接对象（不建立 PostgreSQL 物理连接）。"""
    if isinstance(dsn, Path):
        return SqliteStreamingConnection(dsn, read_only=read_only)
    if not isinstance(dsn, str) or not dsn.strip():
        raise SeaTunnelConfigurationError("数据源连接串不得为空")
    normalized = dsn.strip()
    if normalized.startswith(("postgresql://", "postgres://")):
        return AsyncpgStreamingConnection(normalized)
    if normalized.startswith("postgresql+asyncpg://"):
        return AsyncpgStreamingConnection(
            normalized.replace("postgresql+asyncpg://", "postgresql://", 1)
        )
    if normalized.startswith("sqlite:///"):
        return SqliteStreamingConnection(normalized[len("sqlite:///") :], read_only=read_only)
    if normalized.startswith("sqlite://"):
        return SqliteStreamingConnection(normalized[len("sqlite://") :], read_only=read_only)
    lowered = normalized.lower()
    if lowered.endswith((".db", ".sqlite", ".sqlite3", ".db3")):
        return SqliteStreamingConnection(normalized, read_only=read_only)
    raise SeaTunnelConfigurationError(
        "无法识别的数据源连接串：仅支持 sqlite 文件路径与 postgresql:// DSN"
    )


#: 兼容别名，便于 Worker 任务层使用更直观的名字。
open_streaming_connection = resolve_connection


# ---------------------------------------------------------------------------
# HOCON 凭据物化
# ---------------------------------------------------------------------------
def _escape_hocon_string(value: str) -> str:
    """对替换进 HOCON 双引号字符串的凭据值执行严格转义（反斜杠/双引号/换行符）。"""
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def materialize_hocon_secrets(
    hocon_text: str,
    secrets: Mapping[str, str],
) -> str:
    """在 Worker 内存中把 ``${SECRET_*}`` 占位符替换为真实口令。

    返回的字符串只允许存在于本次作业提交的请求体内，严禁打印或落盘；异常信息只包含
    变量名，不包含口令值（``Agent.md`` 红线第 2 条）。
    """
    if not isinstance(hocon_text, str) or not hocon_text.strip():
        raise SeaTunnelConfigurationError("HOCON 文本不得为空")
    if not secrets:
        missing = sorted(
            {
                match.group(1)
                for match in _PLACEHOLDER_RE.finditer(hocon_text)
                if match.group(1).startswith("SECRET_")
            }
        )
        if missing:
            raise SeaTunnelCredentialError(f"HOCON 存在未物化的凭据占位符：{', '.join(missing)}")
        return hocon_text

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in secrets:
            return _escape_hocon_string(secrets[name])
        if name.startswith("SECRET_"):
            raise SeaTunnelCredentialError(f"HOCON 存在未物化的凭据占位符：{name}")
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, hocon_text)


# ---------------------------------------------------------------------------
# 嵌入式流式执行器
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class _RunCounters:
    read_rows: int = 0
    valid_write_rows: int = 0
    error_redirect_rows: int = 0
    duplicate_rows_dropped: int = 0
    write_bytes: int = 0


class SeaTunnelZetaClient:
    """SeaTunnel Zeta 数据面客户端（REST 容器模式 + 本地嵌入式等价模式）。"""

    def __init__(
        self,
        *,
        zeta_rest_url: str | None = None,
        mode: ExecutionMode | str | None = None,
        http_client: httpx.AsyncClient | None = None,
        request_timeout: float = 10.0,
        probe_timeout: float = 2.0,
        poll_interval: float = 0.5,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self._zeta_rest_url = (zeta_rest_url or "").rstrip("/") or None
        self._explicit_mode = ExecutionMode(mode) if mode is not None else None
        self._http_client = http_client
        self._owns_http_client = http_client is None
        self._request_timeout = request_timeout
        self._probe_timeout = probe_timeout
        self._poll_interval = poll_interval
        self._headers = dict(headers or {})
        self._detected_mode: ExecutionMode | None = None
        self._api_family: RestApiFamily | None = None
        self._job_states: dict[str, JobExecutionStatus] = {}
        self._cancel_requested: set[str] = set()
        self._closed = False

    # ------------------------------------------------------------ mode
    @property
    def api_family(self) -> RestApiFamily | None:
        """已命中的 REST API 版本族（未探测/未提交时为 ``None``）。"""
        return self._api_family

    async def detect_mode(self) -> ExecutionMode:
        """自动探测执行驱动与 REST 版本族；Zeta 探活失败时回落到嵌入式执行器。"""
        if self._detected_mode is not None:
            return self._detected_mode
        if self._explicit_mode is ExecutionMode.EMBEDDED:
            self._detected_mode = ExecutionMode.EMBEDDED
            return self._detected_mode
        if self._zeta_rest_url is None:
            self._detected_mode = self._explicit_mode or ExecutionMode.EMBEDDED
            return self._detected_mode

        family, reachable = await self._probe_rest()
        if family is not None:
            self._set_api_family(family)
            self._detected_mode = ExecutionMode.ZETA_REST
        elif reachable:
            # 端口存活但探活路径未知（自定义构建）：保留 REST 模式，具体 V2/V1 路径
            # 由提交阶段的 404 自适应探测决定，绝不静默回落到无 JVM 的本地执行器。
            logger.info("SeaTunnel Zeta REST 端口存活但探活路径未知，提交时自适应探测")
            self._detected_mode = ExecutionMode.ZETA_REST
        elif self._explicit_mode is ExecutionMode.ZETA_REST:
            # 显式要求 REST 模式时不在探活阶段静默降级：保留 ZETA_REST，
            # 由提交阶段返回「网络不可达」的精确错误，避免掩盖配置问题。
            self._detected_mode = ExecutionMode.ZETA_REST
        else:
            logger.warning("SeaTunnel Zeta REST 探活失败，回落到嵌入式执行器")
            self._detected_mode = ExecutionMode.EMBEDDED
        return self._detected_mode

    async def _probe_rest(self) -> tuple[RestApiFamily | None, bool]:
        """按 V2 -> V1 顺序探活。

        返回 ``(命中的版本族, 端口是否存活)``：

        - 200~399 或 401/403/405 说明该版本族的探活端点真实存在 -> 命中该版本族；
        - 404 只说明该探活路径不存在，继续尝试下一个候选（这才是 2.3.x / 3.1.0
          的差异所在，不能把 404 当成「命中」）；
        - 5xx / 连接异常说明该端点不可用作探活信号。
        """
        if self._zeta_rest_url is None:
            return None, False
        client = self._get_http_client()
        reachable = False
        candidates: tuple[tuple[RestApiFamily, tuple[str, ...]], ...] = (
            (RestApiFamily.V2, _V2_PROBE_PATHS),
            (RestApiFamily.V1, _V1_PROBE_PATHS),
        )
        for family, paths in candidates:
            for path in paths:
                try:
                    response = await client.get(
                        f"{self._zeta_rest_url}{path}",
                        timeout=self._probe_timeout,
                    )
                except httpx.HTTPError:
                    continue
                if response.status_code < 500:
                    reachable = True
                if _endpoint_present(response.status_code):
                    return family, True
        return None, reachable

    def _set_api_family(self, family: RestApiFamily) -> None:
        if self._api_family is not family:
            logger.info("SeaTunnel Zeta REST API 版本族切换为 %s", family.value)
        self._api_family = family

    # ------------------------------------------------------------ job state
    def job_status(self, job_id: str) -> JobExecutionStatus | None:
        return self._job_states.get(job_id)

    def is_cancel_requested(self, job_id: str) -> bool:
        return job_id in self._cancel_requested

    def _set_job_status(self, job_id: str, status: JobExecutionStatus) -> None:
        self._job_states[job_id] = status

    @staticmethod
    def _new_job_id() -> str:
        return f"etl-agent-{uuid.uuid4().hex[:16]}"

    # ------------------------------------------------------------ execute
    async def execute(
        self,
        *,
        plan: EtlPlan | None = None,
        quality: QualityContract | None = None,
        source_connection: StreamingSqlConnection | None = None,
        target_connection: StreamingSqlConnection | None = None,
        hocon_text: str | None = None,
        secrets: Mapping[str, str] | None = None,
        on_metrics: MetricsCallback | None = None,
        supervisor: Any | None = None,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
        poll_timeout_seconds: float | None = None,
        source_baseline_rows: int | None = None,
    ) -> JobExecutionResult:
        """执行一次数据面作业。

        - ``EMBEDDED``：必须提供 ``plan`` / ``quality`` / 源端与目标端连接；
        - ``ZETA_REST``：必须提供冻结的 ``hocon_text``（凭据在内存中物化）。

        每批指标先写入 ``on_metrics``（实时指标/运行记录），再交给
        ``supervisor.check(snapshot)``；任何回调异常都会先调用 ``cancel_job`` 终止
        作业再向上抛出，确保监督硬中断后绝不会继续写入或进入原子 Swap。
        """
        if self._closed:
            raise SeaTunnelConfigurationError("客户端已关闭")
        mode = await self.detect_mode()
        job_id = self._new_job_id()
        self._set_job_status(job_id, JobExecutionStatus.SUBMITTED)
        if supervisor is not None:
            binder = getattr(supervisor, "bind_job", None)
            if callable(binder):
                binder(job_id, self)

        async def _report(snapshot: BatchMetricsSnapshot) -> None:
            # 先落地实时指标（ExecutionRun / Redis），再交给监督器校验；这样触发硬中断的
            # 那一批真实指标也会被记录，供根因诊断与前端展示使用。
            if on_metrics is not None:
                await on_metrics(snapshot)
            if supervisor is not None:
                await supervisor.check(snapshot)

        try:
            if mode is ExecutionMode.EMBEDDED:
                return await self._run_embedded(
                    job_id=job_id,
                    plan=plan,
                    quality=quality,
                    source_connection=source_connection,
                    target_connection=target_connection,
                    report=_report,
                    batch_size=batch_size,
                    source_baseline_rows=source_baseline_rows,
                )
            return await self._run_zeta_rest(
                job_id=job_id,
                plan=plan,
                hocon_text=hocon_text,
                secrets=secrets,
                target_connection=target_connection,
                report=_report,
                supervisor=supervisor,
                poll_timeout_seconds=poll_timeout_seconds,
            )
        except BaseException as exc:
            breach_type = getattr(exc, "breach_type", None)
            if breach_type is not None or isinstance(
                exc, (SeaTunnelJobCanceledError, asyncio.CancelledError)
            ):
                await self._cancel_quietly(job_id)
                self._set_job_status(job_id, JobExecutionStatus.CANCELED)
            else:
                self._set_job_status(job_id, JobExecutionStatus.FAILED)
            raise

    # ------------------------------------------------------------ embedded
    async def _run_embedded(
        self,
        *,
        job_id: str,
        plan: EtlPlan | None,
        quality: QualityContract | None,
        source_connection: StreamingSqlConnection | None,
        target_connection: StreamingSqlConnection | None,
        report: Callable[[BatchMetricsSnapshot], Awaitable[None]],
        batch_size: int,
        source_baseline_rows: int | None,
    ) -> JobExecutionResult:
        if plan is None or quality is None:
            raise SeaTunnelConfigurationError("嵌入式模式必须提供 EtlPlan 与 QualityContract")
        if source_connection is None or target_connection is None:
            raise SeaTunnelConfigurationError("嵌入式模式必须提供源端与目标端数据库连接")
        if batch_size <= 0:
            raise SeaTunnelConfigurationError("batch_size 必须为正整数")

        valid_table = (
            plan.shadow_table if plan.write_mode == "SHADOW_ATOMIC_SWAP" else plan.target_table
        )
        if plan.write_mode == "SHADOW_ATOMIC_SWAP":
            await self._prepare_shadow_table(target_connection, plan)
            # 复刻 SeaTunnel 落影子表的 DROP_DATA 语义：清除上一次运行的残留数据。
            await target_connection.execute(
                f"DELETE FROM {_quote_relation(valid_table)}"  # noqa: S608
            )
        elif not await target_connection.table_exists(valid_table):
            raise SeaTunnelSchemaError(f"目标表不存在且 write_mode=APPEND：{valid_table}")
        await self._prepare_error_table(target_connection, plan)

        baseline = (
            int(source_baseline_rows)
            if source_baseline_rows is not None
            else await self._count_source_baseline(source_connection, plan)
        )
        stream_sql = compile_embedded_stream_sql(
            plan,
            quality,
            dialect=source_connection.dialect,
        )
        valid_columns = list(plan.target_columns)
        error_columns = [
            *plan.primary_keys,
            ERROR_CODE_COLUMN,
            RULE_EXPR_COLUMN,
            RAW_RECORD_COLUMN,
            CAPTURED_AT_COLUMN,
        ]
        valid_insert = _insert_sql(valid_table, valid_columns)
        error_insert = _insert_sql(plan.error_table, error_columns)

        counters = _RunCounters()
        started = time.perf_counter()
        self._set_job_status(job_id, JobExecutionStatus.RUNNING)

        async for batch in source_connection.stream(stream_sql, batch_size=batch_size):
            if self.is_cancel_requested(job_id):
                self._set_job_status(job_id, JobExecutionStatus.CANCELED)
                raise SeaTunnelJobCanceledError(f"作业已被取消：{job_id}")

            valid_rows: list[tuple[Any, ...]] = []
            error_rows: list[tuple[Any, ...]] = []
            batch_bytes = 0
            captured_at = datetime.now(UTC)

            for row in batch:
                if plan.dedup_strategy is not None:
                    row_number = row.get(DEDUP_ROW_NUMBER_COLUMN)
                    if row_number is not None and int(row_number) != 1:
                        counters.duplicate_rows_dropped += 1
                        continue
                error_code = row.get(ERROR_CODE_ALIAS)
                if error_code is not None:
                    values = tuple(row[column] for column in plan.primary_keys)
                    error_rows.append(
                        (
                            *values,
                            str(error_code),
                            row.get(RULE_EXPR_ALIAS),
                            _raw_record_json(plan, row),
                            captured_at,
                        )
                    )
                    batch_bytes += _row_write_bytes((*values, error_code, row.get(RULE_EXPR_ALIAS)))
                else:
                    values = tuple(row[column] for column in valid_columns)
                    valid_rows.append(values)
                    batch_bytes += _row_write_bytes(values)

            if valid_rows:
                await target_connection.execute_many(valid_insert, valid_rows)
            if error_rows:
                await target_connection.execute_many(error_insert, error_rows)

            counters.read_rows += len(valid_rows) + len(error_rows)
            counters.valid_write_rows += len(valid_rows)
            counters.error_redirect_rows += len(error_rows)
            counters.write_bytes += int(batch_bytes)

            snapshot = BatchMetricsSnapshot.from_counters(
                read_rows=counters.read_rows,
                valid_write_rows=counters.valid_write_rows,
                error_redirect_rows=counters.error_redirect_rows,
                write_bytes=counters.write_bytes,
                elapsed_seconds=time.perf_counter() - started,
                source_baseline_rows=baseline,
            )
            await report(snapshot)

        final_snapshot = BatchMetricsSnapshot.from_counters(
            read_rows=counters.read_rows,
            valid_write_rows=counters.valid_write_rows,
            error_redirect_rows=counters.error_redirect_rows,
            write_bytes=counters.write_bytes,
            elapsed_seconds=time.perf_counter() - started,
            source_baseline_rows=baseline,
        )
        self._set_job_status(job_id, JobExecutionStatus.FINISHED)
        return JobExecutionResult(
            job_id=job_id,
            mode=ExecutionMode.EMBEDDED,
            status=JobExecutionStatus.FINISHED,
            metrics=final_snapshot,
            shadow_table=valid_table,
            error_table=plan.error_table,
            duplicate_rows_dropped=counters.duplicate_rows_dropped,
        )

    async def _count_source_baseline(
        self,
        source_connection: StreamingSqlConnection,
        plan: EtlPlan,
    ) -> int:
        """执行前对全部源表做精确计数，作为输出放大比的真实基线。"""
        total = 0
        for table in plan.source_tables:
            if not await source_connection.table_exists(table):
                raise SeaTunnelSchemaError(f"源表不存在：{table}")
            total += await source_connection.count_rows(table)
        return total

    async def _prepare_shadow_table(
        self,
        target_connection: StreamingSqlConnection,
        plan: EtlPlan,
    ) -> None:
        shadow = plan.shadow_table
        target_exists = await target_connection.table_exists(plan.target_table)
        if not await target_connection.table_exists(shadow):
            if target_exists:
                await target_connection.execute(
                    f"CREATE TABLE {_quote_relation(shadow)} AS "  # noqa: S608
                    f"SELECT * FROM {_quote_relation(plan.target_table)} WHERE 1 = 0"
                )
            else:
                await target_connection.execute(
                    self._create_table_sql(plan, shadow, target_connection.dialect)
                )
        existing = set(await target_connection.column_names(shadow))
        missing = [column for column in plan.target_columns if column not in existing]
        if missing:
            raise SeaTunnelSchemaError(f"影子表 {shadow} 缺少目标列：{', '.join(missing)}")

    async def _prepare_error_table(
        self,
        target_connection: StreamingSqlConnection,
        plan: EtlPlan,
    ) -> None:
        error_table = plan.error_table
        if not await target_connection.table_exists(error_table):
            if await target_connection.table_exists(plan.target_table):
                await target_connection.execute(
                    f"CREATE TABLE {_quote_relation(error_table)} AS "  # noqa: S608
                    f"SELECT * FROM {_quote_relation(plan.target_table)} WHERE 1 = 0"
                )
            else:
                await target_connection.execute(
                    self._create_table_sql(plan, error_table, target_connection.dialect)
                )

        existing = set(await target_connection.column_names(error_table))
        dialect = target_connection.dialect
        metadata_types = {
            ERROR_CODE_COLUMN: "TEXT",
            RULE_EXPR_COLUMN: "TEXT",
            RAW_RECORD_COLUMN: "TEXT",
            CAPTURED_AT_COLUMN: "TIMESTAMPTZ" if dialect == "postgresql" else "TEXT",
        }
        for column, column_type in metadata_types.items():
            if column not in existing:
                await target_connection.execute(
                    f"ALTER TABLE {_quote_relation(error_table)} "
                    f"ADD COLUMN {_quote_identifier(column)} {column_type}"
                )
        missing_keys = [key for key in plan.primary_keys if key not in existing]
        if missing_keys:
            raise SeaTunnelSchemaError(
                f"错误表 {error_table} 缺少主键列：{', '.join(missing_keys)}"
            )

    @staticmethod
    def _create_table_sql(plan: EtlPlan, table: str, dialect: str) -> str:
        definitions: list[str] = []
        seen: set[str] = set()
        for column in [*plan.primary_keys, *plan.target_columns]:
            if column in seen:
                continue
            seen.add(column)
            mapping = plan.mapping_for_target(column)
            column_type = _column_type(mapping, dialect)
            definitions.append(f"{_quote_identifier(column)} {column_type}")
        if not definitions:  # pragma: no cover - EtlPlan 保证至少一列
            raise SeaTunnelConfigurationError("无法为空的字段映射创建表")
        return f"CREATE TABLE {_quote_relation(table)} ({', '.join(definitions)})"

    # ------------------------------------------------------------ cancel
    async def cancel_job(self, job_id: str) -> bool:
        """终止作业：嵌入式模式设置取消标记，REST 模式按 V2/V1 自适应调用真实停止接口。

        - V2（3.1.0）：``POST /stop-job``，请求体 ``{"jobId": "..."}``；
        - V1（2.3.x）：``POST /hazelcast/rest/maps/cancel-job/{jobId}``；
        - 首个路径返回 404 时自动回退到另一版本。
        """
        if not isinstance(job_id, str) or not _JOB_ID_RE.fullmatch(job_id):
            raise SeaTunnelConfigurationError(f"非法作业 ID：{job_id!r}")
        mode = await self.detect_mode()
        if mode is ExecutionMode.EMBEDDED:
            self._cancel_requested.add(job_id)
            current = self._job_states.get(job_id)
            if current not in {
                JobExecutionStatus.FINISHED,
                JobExecutionStatus.FAILED,
            }:
                self._set_job_status(job_id, JobExecutionStatus.CANCELED)
            return True

        client = self._get_http_client()
        family_order = self._family_order()
        for family in family_order:
            if family is RestApiFamily.V2:
                url = f"{self._zeta_rest_url}{_V2_STOP_PATH}"
                body: dict[str, Any] | None = {"jobId": job_id}
            else:
                url = f"{self._zeta_rest_url}{_V1_CANCEL_JOB_PATH}/{job_id}"
                body = None
            try:
                response = await client.post(url, json=body, headers=self._headers)
            except httpx.HTTPError as exc:
                logger.warning(
                    "SeaTunnel cancel-job 请求失败：job_id=%s api=%s error=%s",
                    job_id,
                    family.value,
                    type(exc).__name__,
                )
                return False
            if response.status_code == 404:
                # 该版本停止路径不存在：回退到另一版本。
                continue
            if response.status_code >= 400:
                logger.warning(
                    "SeaTunnel cancel-job 返回非成功状态：job_id=%s api=%s status=%s",
                    job_id,
                    family.value,
                    response.status_code,
                )
                return False
            self._set_api_family(family)
            self._cancel_requested.add(job_id)
            self._set_job_status(job_id, JobExecutionStatus.CANCELED)
            return True
        logger.warning(
            "SeaTunnel cancel-job 在 V2/V1 两条路径均返回 404：job_id=%s",
            job_id,
        )
        return False

    async def _cancel_quietly(self, job_id: str) -> None:
        try:
            await self.cancel_job(job_id)
        except Exception as exc:  # noqa: BLE001 - 取消是尽力而为的兜底动作
            logger.warning("作业取消失败：job_id=%s error=%s", job_id, type(exc).__name__)

    # ------------------------------------------------------------ zeta rest
    async def _run_zeta_rest(
        self,
        *,
        job_id: str,
        plan: EtlPlan | None,
        hocon_text: str | None,
        secrets: Mapping[str, str] | None,
        target_connection: StreamingSqlConnection | None,
        report: Callable[[BatchMetricsSnapshot], Awaitable[None]],
        supervisor: Any | None,
        poll_timeout_seconds: float | None,
    ) -> JobExecutionResult:
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("ZETA_REST 模式必须配置 zeta_rest_url")
        if hocon_text is None:
            raise SeaTunnelConfigurationError(
                "ZETA_REST 模式必须提供冻结的 HOCON 文本（PipelineVersion.hocon_content）"
            )
        job_name = f"etl-agent-{job_id}"
        submitted_id = await self.submit_job(
            hocon_text,
            job_name=job_name,
            secrets=secrets,
        )
        job_id = submitted_id
        if supervisor is not None:
            binder = getattr(supervisor, "bind_job", None)
            if callable(binder):
                # 服务端可能回写不同的作业 ID，重新绑定保证硬中断 cancel 命中真实作业。
                binder(job_id, self)
        self._set_job_status(job_id, JobExecutionStatus.RUNNING)
        started = time.perf_counter()
        deadline = None if poll_timeout_seconds is None else started + poll_timeout_seconds
        last_metrics = BatchMetricsSnapshot.from_counters(
            read_rows=0,
            valid_write_rows=0,
            error_redirect_rows=0,
            write_bytes=0,
            elapsed_seconds=0.0,
            source_baseline_rows=1,
        )
        while True:
            status = await self.get_job_status(job_id)
            state_upper = status.state.strip().upper()
            if state_upper == "NOT_RUNNING":
                finished_status = await self.get_finished_job_status(job_id)
                if finished_status is None:
                    self._set_job_status(job_id, JobExecutionStatus.FAILED)
                    raise SeaTunnelJobFailedError(
                        f"SeaTunnel 作业不在运行队列且未在 finished-jobs 中确认终态："
                        f"job_id={job_id}"
                    )
                status = finished_status
                state_upper = status.state.strip().upper()
                if state_upper not in {
                    "FINISHED",
                    "SUCCEEDED",
                    "CANCELED",
                    "CANCELLED",
                    "FAILED",
                    "FAILING",
                    "CANCELLING",
                    "CANCELING",
                }:
                    self._set_job_status(job_id, JobExecutionStatus.FAILED)
                    raise SeaTunnelJobFailedError(
                        f"SeaTunnel finished-jobs 返回未确认终态："
                        f"job_id={job_id} state={status.state}"
                    )

            last_metrics = await self._snapshot_from_zeta(
                status,
                target_connection=target_connection,
                plan=plan,
                elapsed_seconds=time.perf_counter() - started,
            )
            if state_upper in {"CANCELED", "CANCELLED"}:
                await report(last_metrics)
                self._set_job_status(job_id, JobExecutionStatus.CANCELED)
                raise SeaTunnelJobCanceledError(
                    f"SeaTunnel 作业已取消：job_id={job_id} state={status.state}"
                )
            if state_upper in {"FAILED", "FAILING", "CANCELLING", "CANCELING"}:
                await report(last_metrics)
                self._set_job_status(job_id, JobExecutionStatus.FAILED)
                raise SeaTunnelJobFailedError(
                    f"SeaTunnel 作业失败：job_id={job_id} state={status.state}"
                )

            await report(last_metrics)
            if state_upper in {"FINISHED", "SUCCEEDED"}:
                self._set_job_status(job_id, JobExecutionStatus.FINISHED)
                return JobExecutionResult(
                    job_id=job_id,
                    mode=ExecutionMode.ZETA_REST,
                    status=JobExecutionStatus.FINISHED,
                    metrics=last_metrics,
                    shadow_table=plan.shadow_table if plan is not None else "",
                    error_table=plan.error_table if plan is not None else "",
                )
            if deadline is not None and time.perf_counter() > deadline:
                await self.cancel_job(job_id)
                raise SeaTunnelJobFailedError(f"SeaTunnel 作业轮询超时：job_id={job_id}")
            await asyncio.sleep(self._poll_interval)

    async def _snapshot_from_zeta(
        self,
        status: ZetaJobStatus,
        *,
        target_connection: StreamingSqlConnection | None,
        plan: EtlPlan | None,
        elapsed_seconds: float,
    ) -> BatchMetricsSnapshot:
        """把引擎指标与目标库真实行数组合为快照（缺失的指标保持 0，不虚构）。"""
        valid_rows = status.write_rows
        error_rows = status.error_rows
        if plan is not None and target_connection is not None:
            if await target_connection.table_exists(plan.shadow_table):
                valid_rows = await target_connection.count_rows(plan.shadow_table)
            if await target_connection.table_exists(plan.error_table):
                error_rows = await target_connection.count_rows(plan.error_table)
        read_rows = max(status.read_rows, valid_rows + error_rows)
        rejection_rate = 0.0 if read_rows == 0 else error_rows / read_rows
        return BatchMetricsSnapshot(
            read_rows=read_rows,
            valid_write_rows=valid_rows,
            error_redirect_rows=error_rows,
            write_bytes=status.write_bytes,
            elapsed_seconds=elapsed_seconds,
            rejection_rate=rejection_rate,
            amplification_ratio=(
                status.amplification_ratio if status.amplification_ratio is not None else 1.0
            ),
        )

    async def submit_job(
        self,
        hocon_text: str,
        *,
        job_name: str | None = None,
        secrets: Mapping[str, str] | None = None,
    ) -> str:
        """把物化凭据后的 HOCON 提交到 Zeta REST API，返回服务端生成的作业 ID。

        3.1.0（V2）使用官方 REST 契约：``POST /submit-job?format=hocon&jobName=...``，
        body 为**原始 HOCON 文本**（``Content-Type: text/plain``）。2.3.x（V1）走 Hazelcast
        的 multipart 表单（``config`` 文件 + ``jobName``）。任一版本族返回 404 时继续尝试
        另一族。

        注意：**不发送客户端自造的 ``jobId``**——SeaTunnel 的 ``jobId`` 是 ``long``，
        传字符串会被 400 拒绝，且重复 jobId 还会命中历史重复校验；统一由引擎生成并从
        响应读取。

        安全约定：真实口令只存在于本次请求体，绝不写日志或落盘。
        """
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("未配置 zeta_rest_url")
        materialized = materialize_hocon_secrets(hocon_text, dict(secrets or {}))
        resolved_job_name = job_name or self._new_job_id()
        # V1（2.3.x Hazelcast）要求数值型 jobId；V2（3.1.0）由引擎生成，绝不传字符串。
        v1_job_id = str(uuid.uuid4().int & ((1 << 63) - 1))
        client = self._get_http_client()
        attempted: list[str] = []
        for family, path in self._submit_candidates():
            try:
                if family is RestApiFamily.V2:
                    # 3.x：格式与作业名走 query 参数，body 必须是原始 HOCON。
                    response = await client.post(
                        f"{self._zeta_rest_url}{path}",
                        params={
                            "format": "hocon",
                            "jobName": resolved_job_name,
                        },
                        content=materialized.encode("utf-8"),
                        headers={
                            **self._headers,
                            "Content-Type": "text/plain; charset=utf-8",
                        },
                    )
                else:
                    # 2.3.x Hazelcast REST：multipart 表单，config 作为文件 part；
                    # jobId 必须是 long 字符串，否则 Hazelcast 解析失败。
                    response = await client.post(
                        f"{self._zeta_rest_url}{path}",
                        data={
                            "jobId": v1_job_id,
                            "jobName": resolved_job_name,
                        },
                        files={
                            "config": (
                                "job.conf",
                                materialized.encode("utf-8"),
                                "text/plain",
                            )
                        },
                        headers=self._headers,
                    )
            except httpx.HTTPError as exc:
                raise SeaTunnelExecutionError(
                    f"SeaTunnel submit-job 网络异常：{type(exc).__name__}"
                ) from None
            attempted.append(f"{family.value}:{path}:{response.status_code}")
            if response.status_code == 404:
                # 该版本提交路径不存在：继续尝试下一个候选路径。
                continue
            if response.status_code >= 400:
                raise SeaTunnelExecutionError(
                    f"SeaTunnel submit-job 失败：HTTP {response.status_code}（{family.value}）"
                )
            self._set_api_family(family)
            returned = self._job_id_from_response(response)
            self._set_job_status(returned, JobExecutionStatus.SUBMITTED)
            return returned
        raise SeaTunnelExecutionError(
            "SeaTunnel submit-job 在 V2/V1 全部候选路径返回 404：" + ", ".join(attempted)
        )

    async def get_job_status(self, job_id: str) -> ZetaJobStatus:
        """轮询运行中作业的实时状态与指标（V2 ``/job-info/{id}`` → V1 running-job）。"""
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("未配置 zeta_rest_url")
        if not _JOB_ID_RE.fullmatch(job_id):
            raise SeaTunnelConfigurationError(f"非法作业 ID：{job_id!r}")
        client = self._get_http_client()
        response: httpx.Response | None = None
        for family, path in self._job_info_candidates(job_id):
            try:
                candidate = await client.get(
                    f"{self._zeta_rest_url}{path}",
                    headers=self._headers,
                )
            except httpx.HTTPError as exc:
                raise SeaTunnelExecutionError(
                    f"SeaTunnel job-info 网络异常：{type(exc).__name__}"
                ) from None
            if candidate.status_code == 404:
                # V2 路径不存在时回退 V1；两个版本都 404 说明作业已不在运行队列中。
                continue
            if candidate.status_code >= 400:
                raise SeaTunnelExecutionError(
                    f"SeaTunnel job-info 查询失败：HTTP {candidate.status_code}"
                )
            self._set_api_family(family)
            response = candidate
            break
        if response is None:
            # 作业已不在运行队列中（正常结束或被取消后由 finished-jobs 托管）。
            return ZetaJobStatus(job_id=job_id, state="NOT_RUNNING")
        payload = self._decode_json(response)
        status = ZetaJobStatus(
            job_id=job_id,
            state=self._find_text(payload, ("jobStatus", "jobState", "status")) or "RUNNING",
            read_rows=self._find_number(payload, _READ_METRIC_KEYS),
            write_rows=self._find_number(payload, _WRITE_METRIC_KEYS),
            write_bytes=self._find_number(payload, _WRITE_BYTES_METRIC_KEYS),
            error_rows=self._find_number(payload, _ERROR_METRIC_KEYS),
            amplification_ratio=self._find_float(payload, _AMPLIFICATION_METRIC_KEYS),
            payload=payload,
        )
        if status.state.upper() == "RUNNING":
            self._set_job_status(job_id, JobExecutionStatus.RUNNING)
        return status

    async def get_finished_job_status(self, job_id: str) -> ZetaJobStatus | None:
        """查询已结束作业的真实终态（V2 ``/finished-jobs`` → V1 finished-jobs）。"""
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("未配置 zeta_rest_url")
        if not _JOB_ID_RE.fullmatch(job_id):
            raise SeaTunnelConfigurationError(f"非法作业 ID：{job_id!r}")
        client = self._get_http_client()
        response: httpx.Response | None = None
        for family, path in self._finished_jobs_candidates():
            try:
                candidate = await client.get(
                    f"{self._zeta_rest_url}{path}",
                    headers=self._headers,
                )
            except httpx.HTTPError as exc:
                raise SeaTunnelJobFailedError(
                    f"SeaTunnel finished-jobs 网络异常：{type(exc).__name__}"
                ) from None
            if candidate.status_code == 404:
                continue
            if candidate.status_code >= 400:
                raise SeaTunnelJobFailedError(
                    f"SeaTunnel finished-jobs 查询失败：HTTP {candidate.status_code}"
                )
            self._set_api_family(family)
            response = candidate
            break
        if response is None:
            return None
        try:
            raw_payload = response.json()
        except ValueError:
            return None
        matched = self._extract_finished_job_payload(raw_payload, job_id)
        if matched is None:
            return None
        state = (
            self._find_text(matched, ("jobStatus", "jobState", "status", "state")) or "UNKNOWN"
        )
        return ZetaJobStatus(
            job_id=job_id,
            state=state,
            read_rows=self._find_number(matched, _READ_METRIC_KEYS),
            write_rows=self._find_number(matched, _WRITE_METRIC_KEYS),
            write_bytes=self._find_number(matched, _WRITE_BYTES_METRIC_KEYS),
            error_rows=self._find_number(matched, _ERROR_METRIC_KEYS),
            amplification_ratio=self._find_float(matched, _AMPLIFICATION_METRIC_KEYS),
            payload=matched,
        )

    # ------------------------------------------------- REST 版本族候选路径
    def _family_order(self) -> tuple[RestApiFamily, ...]:
        """返回本次调用的版本族尝试顺序（已命中版本优先）。"""
        if self._api_family is RestApiFamily.V1:
            return (RestApiFamily.V1, RestApiFamily.V2)
        return (RestApiFamily.V2, RestApiFamily.V1)

    def _submit_candidates(self) -> tuple[tuple[RestApiFamily, str], ...]:
        candidates: list[tuple[RestApiFamily, str]] = []
        for family in self._family_order():
            paths = _V2_SUBMIT_PATHS if family is RestApiFamily.V2 else _V1_SUBMIT_PATHS
            candidates.extend((family, path) for path in paths)
        return tuple(candidates)

    def _job_info_candidates(self, job_id: str) -> tuple[tuple[RestApiFamily, str], ...]:
        candidates: list[tuple[RestApiFamily, str]] = []
        for family in self._family_order():
            if family is RestApiFamily.V2:
                candidates.append((family, f"{_V2_JOB_INFO_PATH}/{job_id}"))
            else:
                candidates.append((family, f"{_V1_RUNNING_JOB_PATH}/{job_id}"))
        return tuple(candidates)

    def _finished_jobs_candidates(self) -> tuple[tuple[RestApiFamily, str], ...]:
        candidates: list[tuple[RestApiFamily, str]] = []
        for family in self._family_order():
            if family is RestApiFamily.V2:
                candidates.append((family, _V2_FINISHED_JOBS_PATH))
            else:
                candidates.append((family, _V1_FINISHED_JOBS_PATH))
        return tuple(candidates)

    @classmethod
    def _extract_finished_job_payload(
        cls,
        raw_payload: Any,
        job_id: str,
    ) -> Mapping[str, Any] | None:
        if isinstance(raw_payload, Sequence) and not isinstance(raw_payload, (str, bytes)):
            for item in raw_payload:
                if not isinstance(item, Mapping):
                    continue
                item_id = cls._find_value(item, ("jobId", "job_id"))
                if item_id is not None and not isinstance(item_id, bool):
                    if str(item_id).strip() == job_id:
                        return item
            return None
        if isinstance(raw_payload, Mapping):
            for key in ("jobs", "finishedJobs", "data", "items"):
                nested = raw_payload.get(key)
                if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)):
                    return cls._extract_finished_job_payload(nested, job_id)
            item_id = cls._find_value(raw_payload, ("jobId", "job_id"))
            if item_id is not None and not isinstance(item_id, bool):
                return raw_payload if str(item_id).strip() == job_id else None
            if (
                cls._find_text(raw_payload, ("jobStatus", "jobState", "status", "state"))
                is not None
            ):
                return raw_payload
        return None

    # ------------------------------------------------------------ helpers
    def _get_http_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=self._request_timeout)
        return self._http_client

    @staticmethod
    def _decode_json(response: httpx.Response) -> Mapping[str, Any]:
        try:
            payload = response.json()
        except ValueError:
            return {}
        return payload if isinstance(payload, Mapping) else {}

    def _job_id_from_response(self, response: httpx.Response) -> str:
        payload = self._decode_json(response)
        value = self._find_value(payload, ("jobId", "job_id"))
        if value is not None and not isinstance(value, bool):
            # SeaTunnel 3.x 的 jobId 是 long，JSON 里可能是数字而非字符串。
            candidate = str(value).strip()
            if candidate and _JOB_ID_RE.fullmatch(candidate):
                return candidate
        text = (response.text or "").strip()
        if text and _JOB_ID_RE.fullmatch(text):
            return text
        # 服务端未回传新的作业 ID 时，使用本次请求内生成的 ID（已提交成功）。
        raise SeaTunnelExecutionError("SeaTunnel submit-job 未返回作业 ID")

    @classmethod
    def _find_text(cls, payload: Any, keys: Sequence[str]) -> str | None:
        value = cls._find_value(payload, keys)
        return str(value) if isinstance(value, str) and value else None

    @classmethod
    def _find_number(cls, payload: Any, keys: Sequence[str]) -> int:
        value = cls._find_value(payload, keys)
        if isinstance(value, bool) or value is None:
            return 0
        try:
            return max(int(float(value)), 0)
        except (TypeError, ValueError):
            return 0

    @classmethod
    def _find_float(cls, payload: Any, keys: Sequence[str]) -> float | None:
        value = cls._find_value(payload, keys)
        if isinstance(value, bool) or value is None:
            return None
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    @classmethod
    def _find_value(cls, payload: Any, keys: Sequence[str]) -> Any:
        """递归查找引擎指标键（兼容 SeaTunnel 各版本的嵌套指标结构）。"""
        if isinstance(payload, Mapping):
            for key in keys:
                if key in payload and not isinstance(payload[key], Mapping):
                    return payload[key]
            for value in payload.values():
                found = cls._find_value(value, keys)
                if found is not None:
                    return found
        elif isinstance(payload, (list, tuple)):
            for item in payload:
                found = cls._find_value(item, keys)
                if found is not None:
                    return found
        return None

    async def aclose(self) -> None:
        """关闭客户端持有的 HTTP 连接池（外部注入的 client 不负责关闭）。"""
        self._closed = True
        if self._http_client is not None and self._owns_http_client:
            await self._http_client.aclose()
            self._http_client = None
