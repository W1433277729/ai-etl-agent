"""运行中心（Execution Center）Pydantic v2 契约。

覆盖 T5.4 的四类输出：

- ``GET /api/v1/executions``：运行实例列表（含关联流水线名称、版本 SHA256、状态、
  吞吐率与拒绝率）；
- ``GET /api/v1/executions/{run_id}``：运行详情 + ``QualityReport`` +
  ``RootCauseDiagnosis`` + 正式表/影子表/错误表实时行数；
- ``POST /api/v1/executions/{run_id}/abort``：``OPERATOR`` 人工紧急中断；
- ``POST /api/v1/executions/{run_id}/rollback``：``OPERATOR`` 受管回滚。

安全约定：所有 Schema ``extra="forbid"``；**绝不**返回 Capability Token 明文、HOCON
原文或任何连接凭据；违规样本必须已是脱敏形态（由 Worker 侧 ``RootCauseDiagnoser``
保证）。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ExecutionStatusEnum

__all__ = [
    "AbortExecutionRequest",
    "AbortExecutionResponse",
    "ExecutionDetailResponse",
    "ExecutionListResponse",
    "ExecutionMetricPoint",
    "ExecutionRunSchema",
    "QualityReportSchema",
    "RollbackExecutionRequest",
    "RollbackExecutionResponse",
    "RootCauseDiagnosisSchema",
    "TableRowCounts",
    "TriggerExecutionRequest",
    "TriggerExecutionResponse",
    "execution_metric_point_view",
    "execution_run_view",
    "quality_report_view",
    "root_cause_diagnosis_view",
]

_HEX64_PATTERN = r"^[0-9a-f]{64}$"


class TriggerExecutionRequest(BaseModel):
    """触发物理运行请求（DEV 环境可免审直跑，非 DEV 必须传已批准的 approval_id）。"""

    model_config = ConfigDict(extra="forbid")

    pipeline_version_id: uuid.UUID
    approval_id: uuid.UUID | None = None


class TriggerExecutionResponse(BaseModel):
    """触发物理运行响应。"""

    model_config = ConfigDict(extra="forbid")

    run: ExecutionRunSchema
    audit_log_id: uuid.UUID
    dispatched: bool


# ---------------------------------------------------------------------------
# 运行实例
# ---------------------------------------------------------------------------
class ExecutionRunSchema(BaseModel):
    """一次物理运行实例的完整视图（含关联流水线与不可变版本身份）。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    tenant_id: uuid.UUID
    pipeline_id: uuid.UUID | None = None
    pipeline_name: str | None = None
    pipeline_version_id: uuid.UUID
    version_sha256: str | None = Field(default=None, pattern=_HEX64_PATTERN)
    approval_id: uuid.UUID | None = None
    operator_id: uuid.UUID
    engine_job_id: str | None = None
    status: ExecutionStatusEnum
    read_rows: int = Field(default=0, ge=0)
    valid_write_rows: int = Field(default=0, ge=0)
    error_redirect_rows: int = Field(default=0, ge=0)
    write_bytes: int = Field(default=0, ge=0)
    avg_throughput_rps: float | None = None
    amplification_ratio: float | None = None
    rejection_rate: float | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    paused: bool = False
    created_at: datetime
    updated_at: datetime


class ExecutionListResponse(BaseModel):
    """运行实例列表。"""

    model_config = ConfigDict(extra="forbid")

    items: list[ExecutionRunSchema] = Field(default_factory=list)
    total: int = Field(ge=0)


# ---------------------------------------------------------------------------
# 质量报告
# ---------------------------------------------------------------------------
class QualityReportSchema(BaseModel):
    """质量契约分流汇总 + 脱敏违规样本。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID | None = None
    execution_run_id: uuid.UUID
    total_read_rows: int = Field(ge=0)
    valid_rows: int = Field(ge=0)
    error_rows: int = Field(ge=0)
    rejection_rate: float = Field(ge=0.0, le=1.0)
    error_code_distribution: dict[str, int] = Field(default_factory=dict)
    violated_samples_masked: list[dict[str, Any]] = Field(default_factory=list)
    swap_executed: bool
    created_at: datetime | None = None


# ---------------------------------------------------------------------------
# 根因诊断
# ---------------------------------------------------------------------------
class RootCauseDiagnosisSchema(BaseModel):
    """可解释根因诊断（直接对应 ``execution_runs.root_cause_diagnosis_json``）。"""

    model_config = ConfigDict(extra="forbid")

    breach_type: str
    summary_zh: str
    dominant_error_code: str | None = None
    rejection_rate_actual: float | None = Field(default=None, ge=0.0, le=1.0)
    threshold_limit: float = Field(ge=0.0)
    violated_column: str | None = None
    sample_corrupted_values_masked: list[dict[str, Any]] = Field(default_factory=list)
    remediation_suggestions: list[str] = Field(default_factory=list)
    error_code_distribution: dict[str, int] = Field(default_factory=dict)
    total_error_rows: int = Field(default=0, ge=0)
    total_read_rows: int | None = Field(default=None, ge=0)
    engine_error: str | None = None
    error_table: str
    pii_masked: bool = True
    generated_at: datetime
    ai_enhanced: bool = False
    ai_analysis_status: Literal["SKIPPED", "PENDING", "COMPLETED", "FAILED"] = "SKIPPED"
    suggested_etl_plan_patch: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# 详情
# ---------------------------------------------------------------------------
class TableRowCounts(BaseModel):
    """正式表 / 影子表 / 错误表实时行数（不可用时为 ``None``，绝不虚构数字）。"""

    model_config = ConfigDict(extra="forbid")

    target_table_row_count: int | None = Field(default=None, ge=0)
    shadow_table_row_count: int | None = Field(default=None, ge=0)
    error_table_row_count: int | None = Field(default=None, ge=0)


class ExecutionMetricPoint(BaseModel):
    """一个 micro-batch 的实时指标采样点（运行中心吞吐曲线数据源）。

    数据来源优先级：
    1. Worker 写入 Redis List ``etl:run:{run_id}:series`` 的真实历史采样（``RPUSH`` 上限
       200 点，TTL 1 小时）；
    2. Redis 不可用或序列为空时，退化为 ``execution_runs`` 行上已落库的累计指标
       （单点，``recorded_at`` 取 ``finished_at`` / ``updated_at``）——绝不用随机数或
       硬编码曲线伪造吞吐趋势。
    """

    model_config = ConfigDict(extra="forbid")

    elapsed_seconds: float = Field(default=0.0, ge=0.0)
    read_rows: int = Field(default=0, ge=0)
    valid_write_rows: int = Field(default=0, ge=0)
    error_redirect_rows: int = Field(default=0, ge=0)
    write_bytes: int = Field(default=0, ge=0)
    avg_throughput_rps: float | None = Field(default=None, ge=0.0)
    rejection_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    amplification_ratio: float | None = Field(default=None, ge=0.0)
    recorded_at: datetime


class ExecutionDetailResponse(BaseModel):
    """运行详情：运行实例 + 质量报告 + 根因诊断 + 三张表实时行数 + 实时指标序列。"""

    model_config = ConfigDict(extra="forbid")

    run: ExecutionRunSchema
    quality_report: QualityReportSchema | None = None
    root_cause_diagnosis: RootCauseDiagnosisSchema | None = None
    target_table_row_count: int | None = Field(default=None, ge=0)
    shadow_table_row_count: int | None = Field(default=None, ge=0)
    error_table_row_count: int | None = Field(default=None, ge=0)
    live_metrics: dict[str, float] | None = None
    metrics_series: list[ExecutionMetricPoint] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 中断 / 回滚
# ---------------------------------------------------------------------------
class AbortExecutionRequest(BaseModel):
    """人工紧急中断请求。"""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=4, max_length=512)


class AbortExecutionResponse(BaseModel):
    """人工中断结果。"""

    model_config = ConfigDict(extra="forbid")

    run: ExecutionRunSchema
    audit_log_id: uuid.UUID | None = None
    quality_report: QualityReportSchema | None = None
    root_cause_diagnosis: RootCauseDiagnosisSchema | None = None
    swap_executed: bool = False


class RollbackExecutionRequest(BaseModel):
    """受管回滚请求。"""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=512)


class RollbackExecutionResponse(BaseModel):
    """受管回滚结果（含正式表完整性证明）。"""

    model_config = ConfigDict(extra="forbid")

    run: ExecutionRunSchema
    audit_log_id: uuid.UUID | None = None
    cleaned_shadow_rows: int = Field(default=0, ge=0)
    shadow_rows_before: int = Field(default=0, ge=0)
    shadow_rows_after: int = Field(default=0, ge=0)
    target_rows_before: int = Field(default=0, ge=0)
    target_rows_after: int = Field(default=0, ge=0)
    target_intact: bool = False
    swap_executed: bool = False


# ---------------------------------------------------------------------------
# 视图投影（纯函数，便于独立测试）
# ---------------------------------------------------------------------------
def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _as_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def execution_run_view(
    run: Any,
    *,
    pipeline_id: uuid.UUID | None = None,
    pipeline_name: str | None = None,
    version_sha256: str | None = None,
) -> ExecutionRunSchema:
    """把 ``ExecutionRun`` 记录投影为 API 视图。"""
    return ExecutionRunSchema(
        id=_attr(run, "id"),
        tenant_id=_attr(run, "tenant_id"),
        pipeline_id=pipeline_id,
        pipeline_name=pipeline_name,
        pipeline_version_id=_attr(run, "pipeline_version_id"),
        version_sha256=version_sha256,
        approval_id=_attr(run, "approval_id"),
        operator_id=_attr(run, "operator_id"),
        engine_job_id=_attr(run, "engine_job_id"),
        status=ExecutionStatusEnum(_enum_value(_attr(run, "status"))),
        read_rows=_as_int(_attr(run, "read_rows")),
        valid_write_rows=_as_int(_attr(run, "valid_write_rows")),
        error_redirect_rows=_as_int(_attr(run, "error_redirect_rows")),
        write_bytes=_as_int(_attr(run, "write_bytes")),
        avg_throughput_rps=_as_float(_attr(run, "avg_throughput_rps")),
        amplification_ratio=_as_float(_attr(run, "amplification_ratio")),
        rejection_rate=_as_float(_attr(run, "rejection_rate")),
        started_at=_attr(run, "started_at"),
        finished_at=_attr(run, "finished_at"),
        created_at=_attr(run, "created_at"),
        updated_at=_attr(run, "updated_at") or _attr(run, "created_at"),
    )


def _enum_value(value: Any) -> str:
    return str(value.value) if hasattr(value, "value") else str(value)


def quality_report_view(report: Any) -> QualityReportSchema | None:
    """把 ``QualityReport`` 记录投影为 API 视图。"""
    if report is None:
        return None
    return QualityReportSchema(
        id=_attr(report, "id"),
        execution_run_id=_attr(report, "execution_run_id"),
        total_read_rows=_as_int(_attr(report, "total_read_rows")),
        valid_rows=_as_int(_attr(report, "valid_rows")),
        error_rows=_as_int(_attr(report, "error_rows")),
        rejection_rate=_as_float(_attr(report, "rejection_rate")) or 0.0,
        error_code_distribution={
            str(key): int(value)
            for key, value in dict(_attr(report, "error_code_distribution", {}) or {}).items()
        },
        violated_samples_masked=[
            dict(item) for item in (_attr(report, "violated_samples_masked", []) or [])
        ],
        swap_executed=bool(_attr(report, "swap_executed", False)),
        created_at=_attr(report, "created_at"),
    )


def root_cause_diagnosis_view(
    payload: dict[str, Any] | None,
) -> RootCauseDiagnosisSchema | None:
    """把 ``root_cause_diagnosis_json`` 投影为强类型视图。"""
    if not payload:
        return None
    try:
        return RootCauseDiagnosisSchema.model_validate(payload)
    except (TypeError, ValueError):
        return None


def execution_metric_point_view(
    payload: dict[str, Any],
    *,
    recorded_at: datetime,
) -> ExecutionMetricPoint | None:
    """把一个 Redis 采样点投影为 ``ExecutionMetricPoint``；脏数据直接丢弃。"""
    if not isinstance(payload, dict):
        return None
    try:
        return ExecutionMetricPoint(
            elapsed_seconds=_as_float(payload.get("elapsed_seconds")) or 0.0,
            read_rows=_as_int(payload.get("read_rows")),
            valid_write_rows=_as_int(payload.get("valid_write_rows")),
            error_redirect_rows=_as_int(payload.get("error_redirect_rows")),
            write_bytes=_as_int(payload.get("write_bytes")),
            avg_throughput_rps=_as_float(payload.get("avg_throughput_rps")),
            rejection_rate=_as_float(payload.get("rejection_rate")),
            amplification_ratio=_as_float(payload.get("amplification_ratio")),
            recorded_at=recorded_at,
        )
    except (TypeError, ValueError):
        return None
