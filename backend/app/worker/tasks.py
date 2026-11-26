"""Celery Worker 任务编排：数据面执行、超时兜底、受管回滚、人工中断与异步 RCA。"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Final

from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import models as _models  # noqa: F401
from app.core import redis_client, secret_provider
from app.core.config import Settings, get_settings
from app.core.database import dispose_engine, get_session_factory
from app.langgraph_agent import llm_provider
from app.models.datasource import DataSource, SecretReference
from app.models.enums import ExecutionStatusEnum
from app.models.execution import ExecutionRun, QualityReport
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.etl_plan import EtlPlan, QualityContract, RuntimeSupervisionContract
from app.services.audit_service import audit_service
from app.supervision.monitor import BreachType, BudgetBreach, HardAbortSignal, RuntimeSupervisor
from app.supervision.rca_specialist import (
    DEFAULT_RCA_TIMEOUT_SECONDS,
    RcaDiagnosisSpecialist,
    mark_rca_failed,
    redact_sensitive_text,
)
from app.supervision.root_cause_diagnoser import RootCauseDiagnoser, RootCauseDiagnosis
from app.worker import atomic_swap
from app.worker import seatunnel_rest_client as st_client

try:  # pragma: no cover
    from celery.exceptions import SoftTimeLimitExceeded
except ImportError:  # pragma: no cover

    class SoftTimeLimitExceeded(Exception):  # type: ignore[no-redef]
        pass


__all__ = [
    "AI_TASK_QUEUE", "ATOMIC_SWAP_PUBLISHED", "CELERY_TASK_REGISTRY", "DEFAULT_TASK_QUEUE",
    "ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME", "EXECUTION_ABORTED_BY_SUPERVISOR",
    "EXECUTION_FAILED_ENGINE", "EXECUTION_STARTED", "EXECUTION_STUCK_RECONCILED",
    "MANAGED_ROLLBACK_COMPLETED", "RECONCILE_STUCK_RUNS_TASK_NAME", "STUCK_RUN_TIMEOUT_SECONDS",
    "ExecutionOutcome", "ExecutionWorkflowError", "LockedRunContext", "WorkerContext",
    "abort_execution_task", "abort_execution_workflow", "acquire_run_lock",
    "build_default_context", "enrich_root_cause_diagnosis_task",
    "enrich_root_cause_diagnosis_workflow", "execute_pipeline_task", "execute_pipeline_workflow",
    "finalize_failure_and_diagnose", "reconcile_stuck_runs", "reconcile_stuck_runs_workflow",
    "rollback_execution_task", "rollback_execution_workflow", "run_seatunnel_with_supervision",
    "verify_quality_and_swap",
]

logger = logging.getLogger(__name__)
DEFAULT_TASK_QUEUE: Final[str] = "etl_agent"
AI_TASK_QUEUE: Final[str] = "etl_ai"
ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME: Final[str] = (
    "app.worker.tasks.enrich_root_cause_diagnosis_task"
)
RECONCILE_STUCK_RUNS_TASK_NAME: Final[str] = "app.worker.tasks.reconcile_stuck_runs"
STUCK_RUN_TIMEOUT_SECONDS: Final[int] = 600
EXECUTION_STARTED: Final[str] = "EXECUTION_STARTED"
EXECUTION_ABORTED_BY_SUPERVISOR: Final[str] = "EXECUTION_ABORTED_BY_SUPERVISOR"
EXECUTION_FAILED_ENGINE: Final[str] = "EXECUTION_FAILED_ENGINE"
EXECUTION_STUCK_RECONCILED: Final[str] = "EXECUTION_STUCK_RECONCILED"
ATOMIC_SWAP_PUBLISHED: Final[str] = "ATOMIC_SWAP_PUBLISHED"
MANAGED_ROLLBACK_COMPLETED: Final[str] = "MANAGED_ROLLBACK_COMPLETED"
ROLLBACKABLE_STATUSES: Final[frozenset[ExecutionStatusEnum]] = frozenset(
    {ExecutionStatusEnum.ABORTED_BY_SUPERVISOR, ExecutionStatusEnum.FAILED_ENGINE}
)
ABORTABLE_STATUSES: Final[frozenset[ExecutionStatusEnum]] = frozenset({
    ExecutionStatusEnum.QUEUED, ExecutionStatusEnum.STARTING,
    ExecutionStatusEnum.RUNNING_SHADOW, ExecutionStatusEnum.VERIFYING_QUALITY,
})
_ENGINE_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\b\s*[=:]\s*[^\s,;]+"
)
_REDIS_METRICS_TTL_SECONDS: Final[int] = 3600
_REDIS_METRICS_SERIES_MAX_POINTS: Final[int] = 200


class ExecutionWorkflowError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code, self.message = code, message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True, slots=True)
class WorkerContext:
    db: AsyncSession
    secret_provider: secret_provider.BaseSecretProvider
    connection_factory: Callable[..., st_client.StreamingSqlConnection]
    client: st_client.SeaTunnelRestClient
    batch_size: int = st_client.DEFAULT_MICRO_BATCH_SIZE
    metrics_sink: Callable[[uuid.UUID, st_client.BatchMetricsSnapshot], Awaitable[None]] | None = (
        None
    )
    control_redis: Any | None = None
    rca_dispatcher: Callable[[uuid.UUID, uuid.UUID], Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.batch_size, int) or self.batch_size <= 0:
            raise ValueError("batch_size 必须为正整数")
        if not callable(self.connection_factory):
            raise ValueError("connection_factory 必须可调用")


@dataclass(frozen=True, slots=True)
class LockedRunContext:
    run_id: uuid.UUID
    run: ExecutionRun
    version: PipelineVersion
    pipeline: Pipeline
    source_ds: DataSource
    target_ds: DataSource
    plan: EtlPlan
    quality: QualityContract
    supervision: RuntimeSupervisionContract
    artifact_sha256: str
    tenant_id: uuid.UUID
    operator_id: uuid.UUID


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    run_id: uuid.UUID
    status: ExecutionStatusEnum
    engine_job_id: str | None
    read_rows: int
    valid_write_rows: int
    error_redirect_rows: int
    write_bytes: int
    rejection_rate: float
    amplification_ratio: float | None
    quality_report_written: bool
    swap_executed: bool
    audit_log_id: str | None
    execution_mode: str | None = None
    error: str | None = None
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["run_id"], data["status"] = str(self.run_id), self.status.value
        data["details"] = dict(self.details or {})
        return data


def _enum_val(v: Any) -> str:
    return str(v.value) if hasattr(v, "value") else str(v)


def _dec(v: float | None) -> Decimal | None:
    return None if v is None else Decimal(str(float(v)))


def _sanitize_error(exc: BaseException) -> str:
    redacted = redact_sensitive_text(
        secret_provider.SECRET_REDACTION.redact(f"{type(exc).__name__}: {exc}")
    )
    return _ENGINE_SECRET_RE.sub(lambda m: f"{m.group(1)}=***", redacted)[:2000]


def _load_contracts(
    version: PipelineVersion,
) -> tuple[EtlPlan, QualityContract, RuntimeSupervisionContract]:
    try:
        return (
            EtlPlan.model_validate(dict(version.etl_plan_json or {})),
            QualityContract.model_validate(dict(version.quality_contract_json or {})),
            RuntimeSupervisionContract.model_validate(dict(version.supervision_contract_json or {})),  # noqa: E501
        )
    except (ValidationError, TypeError, ValueError) as exc:
        raise ExecutionWorkflowError("EXECUTION_ARTIFACT_INVALID", "冻结制品契约非法") from exc


def _require_status(
    run: ExecutionRun, allowed: frozenset[ExecutionStatusEnum], code: str
) -> ExecutionStatusEnum:
    current = ExecutionStatusEnum(_enum_val(run.status))
    if current not in allowed:
        raise ExecutionWorkflowError(code, f"执行实例当前状态为 {current.value}，不允许该操作")
    return current


# ---------------------------------------------------------------------------
# 数据面执行 4 个独立短函数（每个 < 120 行）
# ---------------------------------------------------------------------------
async def acquire_run_lock(
    run_id: uuid.UUID, *, context: WorkerContext, tenant_id: uuid.UUID | None = None
) -> LockedRunContext:
    """阶段 1：行锁认领 ``QUEUED`` 运行单，加载冻结契约并推进至 ``STARTING``。"""
    run = (await context.db.execute(select(ExecutionRun).where(ExecutionRun.id == run_id).with_for_update())).scalar_one_or_none()  # noqa: E501
    if run is None:
        raise ExecutionWorkflowError("EXECUTION_RUN_NOT_FOUND", f"运行实例不存在：{run_id}")
    if tenant_id is not None and run.tenant_id != tenant_id:
        raise ExecutionWorkflowError("EXECUTION_TENANT_MISMATCH", "执行实例租户校验不匹配")
    _require_status(run, frozenset({ExecutionStatusEnum.QUEUED}), "EXECUTION_NOT_QUEUED")
    ver = await context.db.get(PipelineVersion, run.pipeline_version_id)
    pipe = await context.db.get(Pipeline, ver.pipeline_id) if ver else None
    src = await context.db.get(DataSource, pipe.source_ds_id) if pipe else None
    tgt = await context.db.get(DataSource, pipe.target_ds_id) if pipe else None
    if not (ver and pipe and src and tgt):
        raise ExecutionWorkflowError("EXECUTION_RESOURCE_MISSING", "制品、流水线或数据源不存在")
    plan, quality, supervision = _load_contracts(ver)
    now = datetime.now(UTC)
    run.status, run.started_at, run.updated_at = ExecutionStatusEnum.STARTING, now, now
    _append_run_log(run, "Worker 已行锁认领执行单，准备物化凭据并提交 SeaTunnel 作业")
    await context.db.commit()
    return LockedRunContext(
        run_id, run, ver, pipe, src, tgt, plan, quality, supervision,
        str(ver.version_sha256), run.tenant_id, run.operator_id,
    )


async def run_seatunnel_with_supervision(
    locked: LockedRunContext, *, context: WorkerContext,
    target_connection: st_client.StreamingSqlConnection, secrets: Mapping[str, str],
) -> st_client.JobExecutionResult:
    """阶段 2：内存物化 HOCON、推进 ``RUNNING_SHADOW`` 并带运行时监督执行作业。"""
    materialized = st_client.materialize_hocon_secrets(
        str(locked.version.hocon_content or ""), secrets
    )
    supervisor = RuntimeSupervisor(locked.supervision, job_canceller=context.client)

    async def on_metrics(snap: st_client.BatchMetricsSnapshot) -> None:
        if await _check_aborted(context, locked.run_id):
            raise st_client.SeaTunnelJobCanceledError("运行已被人工紧急中断")
        await _wait_if_paused(context, locked.run, locked.run_id)
        _apply_metrics(locked.run, snap)
        locked.run.updated_at = datetime.now(UTC)
        rps = snap.read_rows / snap.elapsed_seconds if snap.elapsed_seconds > 0 else 0.0
        _append_run_log(locked.run, f"批次完成：读取 {snap.read_rows}，有效 {snap.valid_write_rows}，错误 {snap.error_redirect_rows}，吞吐 {rps:.1f} rows/s")  # noqa: E501
        await context.db.flush()
        if context.metrics_sink is not None:
            try:
                await context.metrics_sink(locked.run_id, snap)
            except Exception as exc:  # noqa: BLE001
                logger.warning("redis_metrics_failed error=%s", type(exc).__name__)

    locked.run.status, locked.run.updated_at = ExecutionStatusEnum.RUNNING_SHADOW, datetime.now(UTC)
    await audit_service.record(
        context.db, tenant_id=locked.tenant_id, actor_id=locked.operator_id, action=EXECUTION_STARTED,  # noqa: E501
        resource_type="execution_run", resource_id=locked.run_id, artifact_hash=locked.artifact_sha256,  # noqa: E501
        details_json={
            "pipeline_version_id": str(locked.version.id), "target_table": locked.plan.target_table,
            "shadow_table": locked.plan.shadow_table, "error_table": locked.plan.error_table,
            "batch_size": context.batch_size,
        },
    )
    await context.db.commit()
    return await context.client.execute(
        plan=locked.plan, quality=locked.quality, target_connection=target_connection,
        hocon_text=materialized, secrets=None, on_metrics=on_metrics,
        supervisor=supervisor, batch_size=context.batch_size,
    )


async def verify_quality_and_swap(
    locked: LockedRunContext, result: st_client.JobExecutionResult, *,
    context: WorkerContext, target_connection: st_client.StreamingSqlConnection,
) -> ExecutionOutcome:
    """阶段 3：核验终态与最终拒绝率、写入质量报告并在允许时执行影子表原子 Swap。"""
    if result.status is not st_client.JobExecutionStatus.FINISHED:
        return await finalize_failure_and_diagnose(
            locked, context=context, target_connection=target_connection,
            error=f"SeaTunnelJobStatusInvalid: job_id={result.job_id} status={result.status.value}",
        )
    if await _check_aborted(context, locked.run_id):
        return await _manual_abort_outcome(locked, context, result)
    locked.run.engine_job_id = result.job_id
    _append_run_log(locked.run, f"引擎作业已完成：job_id={result.job_id}")
    _apply_metrics(locked.run, result.metrics)
    locked.run.status, locked.run.updated_at = ExecutionStatusEnum.VERIFYING_QUALITY, datetime.now(UTC)  # noqa: E501
    await context.db.commit()
    max_rej = min(float(locked.quality.max_rejection_rate), float(locked.supervision.max_rejection_rate))  # noqa: E501
    if result.metrics.read_rows > 0 and result.metrics.rejection_rate > max_rej:
        breach = BudgetBreach(
            breach_type=BreachType.REJECTION_RATE, metric_name="rejection_rate",
            observed_value=float(result.metrics.rejection_rate), threshold_limit=max_rej,
            message_zh=f"最终拒绝率 {result.metrics.rejection_rate:.2%} 超阈值 {max_rej:.2%}",
        )
        sig = HardAbortSignal(breach=breach, snapshot=result.metrics, job_id=result.job_id, cancel_issued=False)  # noqa: E501
        return await finalize_failure_and_diagnose(locked, context=context, target_connection=target_connection, signal=sig)  # noqa: E501
    dist, samples = await _collect_error_stats(target_connection, locked)
    should_swap = _enum_val(getattr(locked.plan, "write_mode", "SHADOW_ATOMIC_SWAP")) == "SHADOW_ATOMIC_SWAP"  # noqa: E501
    report = _build_quality_report(locked.run_id, result.metrics, should_swap, distribution=dist, samples=samples)  # noqa: E501
    context.db.add(report)
    await context.db.flush()
    if await _check_aborted(context, locked.run_id):
        report.swap_executed = False
        await context.db.commit()
        return await _manual_abort_outcome(locked, context, result, quality_report_written=True)
    details: dict[str, Any] = {
        "engine_job_id": result.job_id, "target_table": locked.plan.target_table,
        "shadow_table": locked.plan.shadow_table, "error_table": locked.plan.error_table,
        "total_read_rows": result.metrics.read_rows, "valid_write_rows": result.metrics.valid_write_rows,  # noqa: E501
        "error_redirect_rows": result.metrics.error_redirect_rows,
        "rejection_rate": result.metrics.rejection_rate, "swap_executed": should_swap,
    }
    if should_swap:
        locked.run.status, locked.run.updated_at = ExecutionStatusEnum.SWAPPING_ATOMIC, datetime.now(UTC)  # noqa: E501
        await context.db.commit()
        try:
            swap = await atomic_swap.AtomicSwapExecutor(target_connection).execute_atomic_swap(
                locked.plan.target_table, locked.plan.shadow_table
            )
        except Exception as exc:  # noqa: BLE001
            report.swap_executed = False
            return await finalize_failure_and_diagnose(
                locked, context=context, target_connection=target_connection, error=_sanitize_error(exc)  # noqa: E501
            )
        details.update({
            "published_rows": swap.published_rows, "replaced_rows": swap.replaced_rows,
            "post_swap_target_rows": swap.post_swap_target_rows,
            "swap_strategy": swap.strategy.value, "duration_ms": round(swap.duration_ms, 3),
        })
    else:
        _append_run_log(locked.run, f"写入模式 {locked.plan.write_mode}，跳过原子 Swap")
    now = datetime.now(UTC)
    locked.run.status, locked.run.finished_at, locked.run.updated_at = ExecutionStatusEnum.SUCCEEDED, now, now  # noqa: E501
    entry = await audit_service.record(
        context.db, tenant_id=locked.tenant_id, actor_id=locked.operator_id,
        action=ATOMIC_SWAP_PUBLISHED, resource_type="execution_run",
        resource_id=locked.run_id, artifact_hash=locked.artifact_sha256, details_json=details,
    )
    await context.db.commit()
    return _outcome(
        locked.run_id, locked.run, result.metrics, result.mode.value,
        True, should_swap, str(entry.id), result.job_id,
    )


async def finalize_failure_and_diagnose(
    locked: LockedRunContext, *, context: WorkerContext,
    target_connection: st_client.StreamingSqlConnection | None,
    signal: HardAbortSignal | None = None, error: str | None = None,
) -> ExecutionOutcome:
    """阶段 4：监督硬中断或引擎失败统一收尾（状态、诊断、审计与异步 RCA 派发）。"""
    is_abort, now = signal is not None, datetime.now(UTC)
    locked.run.status = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR if is_abort else ExecutionStatusEnum.FAILED_ENGINE  # noqa: E501
    if signal is not None:
        locked.run.engine_job_id = signal.job_id or locked.run.engine_job_id
        _apply_metrics(locked.run, signal.snapshot)
    locked.run.finished_at, locked.run.updated_at = now, now
    diagnosis = await _diagnose(target_connection, locked, signal, error) if target_connection else None  # noqa: E501
    should_enrich = diagnosis is not None and _has_rca_diagnosis_model()
    if should_enrich and diagnosis is not None:
        diagnosis = diagnosis.model_copy(update={"ai_analysis_status": "PENDING"})
    locked.run.root_cause_diagnosis_json = diagnosis.to_json_dict() if diagnosis else None
    if signal is not None:
        context.db.add(_build_quality_report(locked.run_id, signal.snapshot, False, diagnosis=diagnosis))  # noqa: E501
        await context.db.flush()
    details: dict[str, Any] = {
        "engine_job_id": locked.run.engine_job_id, "error_table": locked.plan.error_table, "swap_executed": False,  # noqa: E501
    }
    if signal is not None:
        details.update({
            "breach_type": signal.breach_type, "observed_value": signal.observed_value,
            "threshold_limit": signal.threshold_limit, "cancel_issued": signal.cancel_issued,
            "abort_source": "RUNTIME_SUPERVISOR",
        })
    else:
        details["engine_error"] = error or "UNKNOWN_ENGINE_ERROR"
    entry = await audit_service.record(
        context.db, tenant_id=locked.tenant_id, actor_id=locked.operator_id,
        action=EXECUTION_ABORTED_BY_SUPERVISOR if is_abort else EXECUTION_FAILED_ENGINE,
        resource_type="execution_run", resource_id=locked.run_id,
        artifact_hash=locked.artifact_sha256, details_json=details,
    )
    await context.db.commit()
    if should_enrich:
        await _dispatch_rca_enrichment(context, locked.run_id, locked.tenant_id)
    return _outcome(
        locked.run_id, locked.run, signal.snapshot if signal else None, None,
        is_abort, False, str(entry.id), locked.run.engine_job_id,
        error=signal.breach_type if signal else error,
    )


async def execute_pipeline_workflow(
    run_id: uuid.UUID, *, context: WorkerContext, tenant_id: uuid.UUID | None = None
) -> ExecutionOutcome:
    """编排入口：行锁认领 -> 凭据物化与监督执行 -> 质量校验与原子发布 / 失败诊断。"""
    locked = await acquire_run_lock(run_id, context=context, tenant_id=tenant_id)
    target_conn: st_client.StreamingSqlConnection | None = None
    try:
        secrets = await _materialize_secrets(context, locked.tenant_id, (locked.source_ds, locked.target_ds))  # noqa: E501
        try:
            target_conn = atomic_swap.open_datasource_connection(
                context.connection_factory, locked.target_ds, password=secrets.get("SECRET_TARGET_PASSWORD")  # noqa: E501
            )
            result = await run_seatunnel_with_supervision(
                locked, context=context, target_connection=target_conn, secrets=secrets
            )
        finally:
            secrets = {}
        return await verify_quality_and_swap(locked, result, context=context, target_connection=target_conn)  # noqa: E501
    except HardAbortSignal as signal:
        return await finalize_failure_and_diagnose(locked, context=context, target_connection=target_conn, signal=signal)  # noqa: E501
    except st_client.SeaTunnelJobCanceledError as exc:
        if await _check_aborted(context, run_id):
            return await _manual_abort_outcome(locked, context, None)
        return await finalize_failure_and_diagnose(locked, context=context, target_connection=target_conn, error=_sanitize_error(exc))  # noqa: E501
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001
        return await finalize_failure_and_diagnose(locked, context=context, target_connection=target_conn, error=_sanitize_error(exc))  # noqa: E501
    finally:
        if target_conn is not None:
            await target_conn.close()


# ---------------------------------------------------------------------------
# Beat 定时兜底：扫描超时卡在 QUEUED / STARTING 的运行单（T4-04）
# ---------------------------------------------------------------------------
async def reconcile_stuck_runs_workflow(
    db: AsyncSession, *, timeout_seconds: int = STUCK_RUN_TIMEOUT_SECONDS,
    limit: int = 100, now: datetime | None = None,
) -> dict[str, int]:
    """扫描超时未推进的 ``QUEUED``/``STARTING`` 作业并标记 ``FAILED_ENGINE``。"""
    resolved_now = now or datetime.now(UTC)
    cutoff = resolved_now - timedelta(seconds=max(int(timeout_seconds), 1))
    stmt = (
        select(ExecutionRun)
        .where(ExecutionRun.status.in_((ExecutionStatusEnum.QUEUED, ExecutionStatusEnum.STARTING)), ExecutionRun.updated_at < cutoff)  # noqa: E501
        .with_for_update(skip_locked=True)
        .limit(max(1, min(int(limit), 500)))
    )
    stuck_runs = list((await db.execute(stmt)).scalars().all())
    for run in stuck_runs:
        prev = _enum_val(run.status)
        run.status, run.finished_at, run.updated_at = ExecutionStatusEnum.FAILED_ENGINE, resolved_now, resolved_now  # noqa: E501
        _append_run_log(run, f"运行实例在 {prev} 超时 {timeout_seconds}s 未推进，已标记失败", "ERROR")  # noqa: E501
        await audit_service.record(
            db, tenant_id=run.tenant_id, actor_id=run.operator_id, action=EXECUTION_STUCK_RECONCILED,  # noqa: E501
            resource_type="execution_run", resource_id=run.id,
            details_json={"previous_status": prev, "timeout_seconds": timeout_seconds},
        )
    if stuck_runs:
        await db.commit()
    return {"scanned": len(stuck_runs), "reconciled": len(stuck_runs)}


# ---------------------------------------------------------------------------
# 受管回滚、人工中断与异步 RCA
# ---------------------------------------------------------------------------
async def rollback_execution_workflow(
    run_id: uuid.UUID, operator_id: uuid.UUID, *, context: WorkerContext,
    tenant_id: uuid.UUID | None = None,
) -> ExecutionOutcome:
    run = (await context.db.execute(select(ExecutionRun).where(ExecutionRun.id == run_id).with_for_update())).scalar_one_or_none()  # noqa: E501
    if run is None or (tenant_id is not None and run.tenant_id != tenant_id):
        raise ExecutionWorkflowError("EXECUTION_RUN_NOT_FOUND", f"运行实例不存在：{run_id}")
    current = _require_status(run, ROLLBACKABLE_STATUSES, "EXECUTION_NOT_ROLLBACKABLE")
    ver = await context.db.get(PipelineVersion, run.pipeline_version_id)
    pipe = await context.db.get(Pipeline, ver.pipeline_id) if ver else None
    tds = await context.db.get(DataSource, pipe.target_ds_id) if pipe else None
    if not (ver and pipe and tds):
        raise ExecutionWorkflowError("DATASOURCE_NOT_FOUND", "关联制品或目标数据源不存在")
    plan, _, _ = _load_contracts(ver)
    run.status, run.updated_at = ExecutionStatusEnum.ROLLING_BACK, datetime.now(UTC)
    await context.db.commit()
    conn = atomic_swap.open_datasource_connection(context.connection_factory, tds)
    try:
        rb = await atomic_swap.AtomicSwapExecutor(conn).execute_managed_rollback(plan.target_table, plan.shadow_table)  # noqa: E501
    except Exception as exc:
        run.status, run.updated_at = current, datetime.now(UTC)
        _append_run_log(run, f"回滚失败，回退 {current.value}：{_sanitize_error(exc)}", "ERROR")
        await context.db.commit()
        raise
    finally:
        await conn.close()
    now = datetime.now(UTC)
    run.status, run.finished_at, run.updated_at = ExecutionStatusEnum.ROLLED_BACK, now, now
    details = {
        "previous_status": current.value, "target_table": plan.target_table,
        "shadow_table": plan.shadow_table, "cleaned_shadow_rows": rb.cleaned_shadow_rows,
        "target_intact": rb.target_intact,
    }
    entry = await audit_service.record(
        context.db, tenant_id=run.tenant_id, actor_id=operator_id, action=MANAGED_ROLLBACK_COMPLETED,  # noqa: E501
        resource_type="execution_run", resource_id=run_id, artifact_hash=str(ver.version_sha256), details_json=details,  # noqa: E501
    )
    await context.db.commit()
    return _outcome(run_id, run, None, None, False, False, str(entry.id), run.engine_job_id, details=details)  # noqa: E501


async def abort_execution_workflow(
    run_id: uuid.UUID, *, operator_id: uuid.UUID, tenant_id: uuid.UUID,
    reason: str, context: WorkerContext,
) -> ExecutionOutcome:
    run = (await context.db.execute(select(ExecutionRun).where(ExecutionRun.id == run_id).with_for_update())).scalar_one_or_none()  # noqa: E501
    if run is None or run.tenant_id != tenant_id:
        raise ExecutionWorkflowError("EXECUTION_RUN_NOT_FOUND", f"运行实例不存在：{run_id}")
    current = _require_status(run, ABORTABLE_STATUSES, "EXECUTION_NOT_ABORTABLE")
    if context.control_redis is not None:
        try:
            await context.control_redis.set(f"etl:run:{run_id}:control", "abort", ex=86400)
        except Exception as exc:  # noqa: BLE001
            logger.warning("abort_redis_failed run_id=%s error=%s", run_id, type(exc).__name__)
    cancel_issued = False
    if isinstance(run.engine_job_id, str) and run.engine_job_id:
        try:
            cancel_issued = bool(await context.client.cancel_job(run.engine_job_id))
        except Exception as exc:  # noqa: BLE001
            logger.warning("abort_cancel_failed run_id=%s error=%s", run_id, type(exc).__name__)
    now, snap = datetime.now(UTC), _snapshot_from_run(run)
    run.status, run.finished_at, run.updated_at = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR, now, now  # noqa: E501
    _append_run_log(run, f"操作员人工中断运行：{reason[:256]}", "WARNING")
    entry = await audit_service.record(
        context.db, tenant_id=tenant_id, actor_id=operator_id, action=EXECUTION_ABORTED_BY_SUPERVISOR,  # noqa: E501
        resource_type="execution_run", resource_id=run_id,
        details_json={
            "previous_status": current.value, "engine_job_id": run.engine_job_id,
            "cancel_issued": cancel_issued, "abort_source": "MANUAL_OPERATOR_ABORT", "reason": reason[:512],  # noqa: E501
        },
    )
    await context.db.commit()
    return _outcome(run_id, run, snap, None, False, False, str(entry.id), run.engine_job_id, error="MANUAL_ABORT_BY_OPERATOR")  # noqa: E501


async def _write_diagnosis_columns(
    db: AsyncSession, run_id: uuid.UUID, tenant_id: uuid.UUID, diagnosis: RootCauseDiagnosis
) -> bool:
    stmt = (
        update(ExecutionRun)
        .where(ExecutionRun.id == run_id, ExecutionRun.tenant_id == tenant_id)
        .values(root_cause_diagnosis_json=diagnosis.to_json_dict(), updated_at=datetime.now(UTC))
        .execution_options(synchronize_session=False)
    )
    return bool(getattr(await db.execute(stmt), "rowcount", 0))


async def enrich_root_cause_diagnosis_workflow(
    run_id: uuid.UUID, tenant_id: uuid.UUID, *, db: AsyncSession,
    llm_router: llm_provider.LlmRouter | None = None, settings: Settings | None = None,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    run = await db.get(ExecutionRun, run_id)
    raw = run.root_cause_diagnosis_json if run and run.tenant_id == tenant_id else None
    if run is None or not isinstance(raw, Mapping) or not raw:
        return {"run_id": str(run_id), "ai_analysis_status": "SKIPPED", "ai_enhanced": False}
    try:
        diagnosis = RootCauseDiagnosis.model_validate(dict(raw))
    except (ValidationError, TypeError, ValueError):
        return {"run_id": str(run_id), "ai_analysis_status": "SKIPPED", "ai_enhanced": False}
    resolved, owns_router, router = settings or get_settings(), llm_router is None, llm_router
    if router is None:
        try:
            router = llm_provider.create_llm_router_from_settings(
                resolved,
                ephemeral_guard_redis=True,
            )
        except llm_provider.LlmConfigurationError:
            router = llm_provider.LlmRouter()
    try:
        client = router.client_for(llm_provider.SpecialistRole.RCA_DIAGNOSIS)
        if client is None:
            if diagnosis.ai_analysis_status == "PENDING":
                skipped = diagnosis.model_copy(update={"ai_analysis_status": "SKIPPED", "ai_enhanced": False})  # noqa: E501
                if await _write_diagnosis_columns(db, run_id, tenant_id, skipped):
                    await db.commit()
            return {"run_id": str(run_id), "ai_analysis_status": "SKIPPED", "ai_enhanced": False}
        ver = await db.get(PipelineVersion, run.pipeline_version_id)
        plan_json = dict(ver.etl_plan_json or {}) if ver else {}
        eff_timeout = float(timeout_seconds) if timeout_seconds is not None else min(float(resolved.etl_llm_timeout_seconds), DEFAULT_RCA_TIMEOUT_SECONDS)  # noqa: E501
        from app.core.observability import bind_observability_context

        with bind_observability_context(tenant_id=str(tenant_id)):
            try:
                updated_diag = await RcaDiagnosisSpecialist(llm_client=client, timeout_seconds=eff_timeout).enrich(diagnosis, etl_plan_json=plan_json)  # noqa: E501
            except Exception as exc:  # noqa: BLE001
                logger.warning("rca_enrichment_failed run_id=%s error=%s", run_id, type(exc).__name__)  # noqa: E501
                updated_diag = mark_rca_failed(diagnosis)
        updated = await _write_diagnosis_columns(db, run_id, tenant_id, updated_diag)
        if updated:
            await db.commit()
        return {
            "run_id": str(run_id), "ai_analysis_status": updated_diag.ai_analysis_status,
            "ai_enhanced": updated_diag.ai_enhanced, "updated": updated,
        }
    finally:
        if owns_router and router is not None:
            await router.aclose()


# ---------------------------------------------------------------------------
# 内部辅助与 Celery 入口
# ---------------------------------------------------------------------------
async def _materialize_secrets(
    context: WorkerContext, tenant_id: uuid.UUID, datasources: Sequence[DataSource]
) -> dict[str, str]:
    resolved: list[str] = []
    for ds in datasources:
        ref = await context.db.get(SecretReference, ds.secret_ref_id) if ds.secret_ref_id else None
        if ref is None or not str(ref.secret_uri or "").strip():
            raise ExecutionWorkflowError("EXECUTION_SECRET_REFERENCE_MISSING", "受管凭据引用不存在")
        try:
            with secret_provider.secret_access_scope(secret_provider.SecretAccessPurpose.WORKER_VERIFIED):  # noqa: E501
                resolved.append(await context.secret_provider.resolve_secret_for_worker_only(ref.secret_uri, tenant_id))  # noqa: E501
        except secret_provider.SecretProviderError as exc:
            raise ExecutionWorkflowError("EXECUTION_SECRET_RESOLUTION_FAILED", f"凭据解析失败：{type(exc).__name__}") from exc  # noqa: E501
    return {"SECRET_SOURCE_PASSWORD": resolved[0], "SECRET_TARGET_PASSWORD": resolved[1]}


def _has_rca_diagnosis_model(settings: Settings | None = None) -> bool:
    try:
        return llm_provider.LlmProviderConfig.from_settings(settings or get_settings()).provider != "DETERMINISTIC"  # noqa: E501
    except llm_provider.LlmConfigurationError:
        return False


async def _dispatch_rca_enrichment(context: WorkerContext, run_id: uuid.UUID, tenant_id: uuid.UUID) -> bool:  # noqa: E501
    try:
        if context.rca_dispatcher is not None:
            out = context.rca_dispatcher(run_id, tenant_id)
            if inspect.isawaitable(out):
                await out
            return True
        from app.worker.celery_app import celery_app

        if celery_app is None:
            return False
        celery_app.send_task(
            ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
            args=[str(run_id), str(tenant_id)],
            queue=AI_TASK_QUEUE,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("rca_dispatch_failed run_id=%s error=%s", run_id, type(exc).__name__)
        return False


def _apply_metrics(run: ExecutionRun, snap: st_client.BatchMetricsSnapshot) -> None:
    run.read_rows, run.valid_write_rows = int(snap.read_rows), int(snap.valid_write_rows)
    run.error_redirect_rows, run.write_bytes = int(snap.error_redirect_rows), int(snap.write_bytes)
    run.rejection_rate, run.amplification_ratio = _dec(snap.rejection_rate), _dec(snap.amplification_ratio)  # noqa: E501
    if snap.elapsed_seconds > 0:
        run.avg_throughput_rps = _dec(snap.read_rows / snap.elapsed_seconds)


def _snapshot_from_run(run: ExecutionRun) -> st_client.BatchMetricsSnapshot:
    rr, er, st = int(run.read_rows or 0), int(run.error_redirect_rows or 0), run.started_at
    elapsed = max((datetime.now(UTC) - (st if st.tzinfo else st.replace(tzinfo=UTC))).total_seconds(), 0.0) if isinstance(st, datetime) else 0.0  # noqa: E501
    rej = float(run.rejection_rate) if run.rejection_rate is not None else (0.0 if rr == 0 else er / rr)  # noqa: E501
    return st_client.BatchMetricsSnapshot(
        read_rows=rr, valid_write_rows=int(run.valid_write_rows or 0), error_redirect_rows=er,
        write_bytes=int(run.write_bytes or 0), elapsed_seconds=elapsed, rejection_rate=rej,
        amplification_ratio=float(run.amplification_ratio) if run.amplification_ratio else 0.0,
    )


def _append_run_log(run: ExecutionRun, message: str, level: str = "INFO") -> None:
    logs = list(run.log_tail or [])
    logs.append({"timestamp": datetime.now(UTC).isoformat(), "level": level, "message": message[:2000]})  # noqa: E501
    run.log_tail = logs[-200:]


async def _read_control(redis: Any, run_id: uuid.UUID) -> str:
    try:
        ctrl = await redis.get(f"etl:run:{run_id}:control")
    except Exception:  # noqa: BLE001
        return ""
    return (ctrl.decode("utf-8", errors="ignore") if isinstance(ctrl, bytes) else str(ctrl or "")).lower()  # noqa: E501


async def _check_aborted(context: WorkerContext, run_id: uuid.UUID) -> bool:
    if context.control_redis and await _read_control(context.control_redis, run_id) == "abort":
        return True
    stmt = select(ExecutionRun.status).where(ExecutionRun.id == run_id).with_for_update()
    return (await context.db.execute(stmt)).scalar_one_or_none() == ExecutionStatusEnum.ABORTED_BY_SUPERVISOR  # noqa: E501


async def _wait_if_paused(context: WorkerContext, run: ExecutionRun, run_id: uuid.UUID) -> None:
    redis = context.control_redis
    if redis is None or await _read_control(redis, run_id) != "pause":
        return
    run.paused = True
    _append_run_log(run, "操作员请求暂停，已在当前批次边界暂停", "WARNING")
    await context.db.flush()
    while True:
        await asyncio.sleep(0.5)
        if await _read_control(redis, run_id) != "pause":
            break
    run.paused = False
    _append_run_log(run, "暂停解除，继续执行", "INFO")
    await context.db.flush()


async def _manual_abort_outcome(
    locked: LockedRunContext, context: WorkerContext, result: st_client.JobExecutionResult | None,
    *, quality_report_written: bool = False,
) -> ExecutionOutcome:
    target = await context.db.get(ExecutionRun, locked.run_id) or locked.run
    return _outcome(
        locked.run_id, target, result.metrics if result else None,
        result.mode.value if result else None, quality_report_written, False, None,
        result.job_id if result else target.engine_job_id, error="MANUAL_ABORT_BY_OPERATOR",
    )


def _build_quality_report(
    run_id: uuid.UUID, metrics: st_client.BatchMetricsSnapshot, swap_executed: bool, *,
    diagnosis: Any | None = None, distribution: Mapping[str, int] | None = None,
    samples: Sequence[Mapping[str, Any]] | None = None,
) -> QualityReport:
    dist = dict(distribution or getattr(diagnosis, "error_code_distribution", None) or {})
    raw_s = samples or getattr(diagnosis, "sample_corrupted_values_masked", None) or ()
    return QualityReport(
        id=uuid.uuid4(), execution_run_id=run_id, total_read_rows=int(metrics.read_rows),
        valid_rows=int(metrics.valid_write_rows), error_rows=int(metrics.error_redirect_rows),
        rejection_rate=_dec(metrics.rejection_rate) or Decimal("0"),
        error_code_distribution=dist, violated_samples_masked=[dict(i) for i in raw_s],
        swap_executed=bool(swap_executed), created_at=datetime.now(UTC),
    )


async def _collect_error_stats(conn: st_client.StreamingSqlConnection, locked: LockedRunContext) -> tuple[dict[str, int], list[dict[str, Any]]]:  # noqa: E501
    try:
        return await RootCauseDiagnoser(
            error_connection=conn, quality_contract=locked.quality, supervision_contract=locked.supervision,  # noqa: E501
        ).collect_error_statistics(target_table=locked.plan.target_table, error_table=locked.plan.error_table)  # noqa: E501
    except Exception as exc:  # noqa: BLE001
        logger.warning("quality_error_statistics_failed error=%s", type(exc).__name__)
        return {}, []


async def _diagnose(conn: st_client.StreamingSqlConnection, locked: LockedRunContext, signal: HardAbortSignal | None, engine_error: str | None) -> Any | None:  # noqa: E501
    try:
        return await RootCauseDiagnoser(
            error_connection=conn, quality_contract=locked.quality, supervision_contract=locked.supervision,  # noqa: E501
        ).diagnose(
            target_table=locked.plan.target_table, breach=signal,
            metrics=signal.snapshot if signal else None, engine_error=engine_error, error_table=locked.plan.error_table,  # noqa: E501
        )
    except (TypeError, ValueError):
        raise
    except Exception as exc:  # noqa: BLE001
        logger.warning("root_cause_diagnosis_failed error=%s", type(exc).__name__)
        return None


def _outcome(
    run_id: uuid.UUID, run: ExecutionRun, metrics: st_client.BatchMetricsSnapshot | None,
    mode: str | None, quality_report_written: bool, swap_executed: bool,
    audit_log_id: str | None, engine_job_id: str | None,
    *, error: str | None = None, details: Mapping[str, Any] | None = None,
) -> ExecutionOutcome:
    snap = metrics or _snapshot_from_run(run)
    return ExecutionOutcome(
        run_id, ExecutionStatusEnum(_enum_val(run.status)), engine_job_id, snap.read_rows,
        snap.valid_write_rows, snap.error_redirect_rows, snap.write_bytes, snap.rejection_rate,
        snap.amplification_ratio, quality_report_written, swap_executed, audit_log_id,
        mode, error, dict(details or {}) or None,
    )


def build_redis_metrics_sink(redis: Any) -> Callable[[uuid.UUID, st_client.BatchMetricsSnapshot], Awaitable[None]]:  # noqa: E501
    async def sink(run_id: uuid.UUID, snap: st_client.BatchMetricsSnapshot) -> None:
        key = redis_client.redis_metrics_snapshot_key(run_id)
        skey = redis_client.redis_metrics_series_key(run_id)
        await redis.hset(key, mapping=snap.to_dict())
        await redis.expire(key, _REDIS_METRICS_TTL_SECONDS)
        payload = {**snap.to_dict(), "recorded_at": datetime.now(UTC).isoformat(), "avg_throughput_rps": snap.read_rows / snap.elapsed_seconds if snap.elapsed_seconds > 0 else 0.0}  # noqa: E501
        try:
            await redis.rpush(skey, json.dumps(payload, ensure_ascii=False, sort_keys=True))
            await redis.ltrim(skey, -_REDIS_METRICS_SERIES_MAX_POINTS, -1)
            await redis.expire(skey, redis_client.REDIS_METRICS_SERIES_TTL_SECONDS)
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis_metrics_series_failed error=%s", type(exc).__name__)

    return sink


@asynccontextmanager
async def build_default_context(settings: Settings | None = None, *, redis: Any | None = None) -> Any:  # noqa: E501
    resolved, resolved_redis = settings or get_settings(), redis
    if resolved_redis is None:
        try:
            from redis.asyncio import Redis  # type: ignore[import-not-found]

            resolved_redis = Redis.from_url(resolved.redis_url, decode_responses=True)
        except Exception:  # noqa: BLE001
            resolved_redis = None
    owns_redis = redis is None and resolved_redis is not None
    async with get_session_factory()() as session:
        repo = secret_provider.SqlAlchemySecretReferenceRepository(session)
        provider = secret_provider.create_secret_provider(resolved, repo)
        client = st_client.SeaTunnelRestClient(
            zeta_rest_url=resolved.seatunnel_rest_url,
            request_timeout=resolved.seatunnel_request_timeout_seconds,
            poll_interval=resolved.seatunnel_poll_interval_seconds,
        )
        try:
            yield WorkerContext(
                session, provider, atomic_swap.build_datasource_connection_factory(resolved), client,  # noqa: E501
                resolved.worker_batch_size,
                build_redis_metrics_sink(resolved_redis) if resolved_redis else None, resolved_redis,  # noqa: E501
            )
        finally:
            await client.aclose()
            await provider.aclose()
            if owns_redis and resolved_redis and callable(close := getattr(resolved_redis, "aclose", None)):  # noqa: E501
                await close()


def _run_celery_async(coroutine: Awaitable[Any]) -> Any:
    async def _runner() -> Any:
        try:
            return await coroutine
        finally:
            await dispose_engine()

    return asyncio.run(_runner())


def _run_with_ctx(fn: Callable[..., Awaitable[ExecutionOutcome]], *args: Any, **kwargs: Any) -> dict[str, Any]:  # noqa: E501
    async def _runner() -> ExecutionOutcome:
        async with build_default_context() as ctx:
            return await fn(*args, context=ctx, **kwargs)

    return _run_celery_async(_runner()).to_dict()


def execute_pipeline_task(run_id: str, tenant_id: str | None = None) -> dict[str, Any]:
    return _run_with_ctx(execute_pipeline_workflow, uuid.UUID(str(run_id)), tenant_id=uuid.UUID(str(tenant_id)) if tenant_id else None)  # noqa: E501


def reconcile_stuck_runs(timeout_seconds: int = STUCK_RUN_TIMEOUT_SECONDS) -> dict[str, int]:
    async def _runner() -> dict[str, int]:
        async with get_session_factory()() as session:
            return await reconcile_stuck_runs_workflow(session, timeout_seconds=timeout_seconds)

    return _run_celery_async(_runner())


def rollback_execution_task(run_id: str, operator_id: str, tenant_id: str | None = None) -> dict[str, Any]:  # noqa: E501
    return _run_with_ctx(
        rollback_execution_workflow, uuid.UUID(str(run_id)), uuid.UUID(str(operator_id)),
        tenant_id=uuid.UUID(str(tenant_id)) if tenant_id else None,
    )


def abort_execution_task(run_id: str, operator_id: str, tenant_id: str, reason: str) -> dict[str, Any]:  # noqa: E501
    return _run_with_ctx(
        abort_execution_workflow, uuid.UUID(str(run_id)),
        operator_id=uuid.UUID(str(operator_id)), tenant_id=uuid.UUID(str(tenant_id)), reason=reason,
    )


def enrich_root_cause_diagnosis_task(run_id: str, tenant_id: str) -> dict[str, Any]:
    """Celery 任务：``etl_agent`` 队列异步只读 RCA，触发 30s 软超时静默降级。"""
    rid, tid = uuid.UUID(str(run_id)), uuid.UUID(str(tenant_id))

    async def _runner() -> dict[str, Any]:
        async with get_session_factory()() as session:
            return await enrich_root_cause_diagnosis_workflow(rid, tid, db=session, settings=get_settings())  # noqa: E501

    async def _mark_timeout_failed() -> bool:
        async with get_session_factory()() as session:
            run = await session.get(ExecutionRun, rid)
            raw = run.root_cause_diagnosis_json if run and run.tenant_id == tid else None
            if not isinstance(raw, Mapping):
                return False
            try:
                diag = RootCauseDiagnosis.model_validate(dict(raw))
            except (ValidationError, TypeError, ValueError):
                return False
            if await _write_diagnosis_columns(session, rid, tid, mark_rca_failed(diag)):
                await session.commit()
                return True
            return False

    try:
        return _run_celery_async(_runner())
    except SoftTimeLimitExceeded:
        logger.warning("rca_enrichment_soft_time_limit_exceeded run_id=%s", run_id)
        try:
            updated = bool(_run_celery_async(_mark_timeout_failed()))
        except Exception:  # noqa: BLE001
            updated = False
        return {
            "run_id": str(run_id), "ai_analysis_status": "FAILED",
            "ai_enhanced": False, "reason": "SOFT_TIME_LIMIT_EXCEEDED", "updated": updated,
        }


CELERY_TASK_REGISTRY: Final[dict[str, Callable[..., Any]]] = {
    "app.worker.tasks.execute_pipeline_task": execute_pipeline_task,
    RECONCILE_STUCK_RUNS_TASK_NAME: reconcile_stuck_runs,
    "app.worker.tasks.rollback_execution_task": rollback_execution_task,
    "app.worker.tasks.abort_execution_task": abort_execution_task,
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME: enrich_root_cause_diagnosis_task,
}
