"""运行中心 API：触发运行、运行监控、质量报告、人工中断、暂停/恢复与受管回滚。

端点（前缀 ``/api/v1/executions``）：
- ``POST /``：基于已审批版本（或 DEV 环境免审直跑）触发运行；
- ``GET /``：查询本租户运行实例列表；
- ``GET /{run_id}``：运行详情；
- ``POST /{run_id}/abort``：人工紧急中断；
- ``POST /{run_id}/pause`` / ``POST /{run_id}/resume``：暂停/恢复；
- ``GET /{run_id}/logs``：查询运行日志；
- ``POST /{run_id}/rollback``：受管回滚。
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.redis_client import redis_metrics_series_key
from app.core.security import UserContext
from app.models.datasource import DataSource
from app.models.enums import DataSourceTypeEnum, ExecutionStatusEnum, RoleEnum
from app.models.execution import ExecutionRun, QualityReport
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.execution import (
    AbortExecutionRequest,
    AbortExecutionResponse,
    ExecutionDetailResponse,
    ExecutionListResponse,
    ExecutionMetricPoint,
    RollbackExecutionRequest,
    RollbackExecutionResponse,
    RootCauseDiagnosisSchema,
    TriggerExecutionRequest,
    TriggerExecutionResponse,
    execution_metric_point_view,
    execution_run_view,
    quality_report_view,
    root_cause_diagnosis_view,
)
from app.services.execution_service import execution_service

__all__ = [
    "PostgresTableRowCounter",
    "TableRowCounter",
    "execution_table_row_counter",
    "router",
]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/executions", tags=["executions"])

_RELATION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,2}$")
_PAUSABLE = frozenset(
    {
        ExecutionStatusEnum.QUEUED,
        ExecutionStatusEnum.STARTING,
        ExecutionStatusEnum.RUNNING_SHADOW,
        ExecutionStatusEnum.VERIFYING_QUALITY,
        ExecutionStatusEnum.SWAPPING_ATOMIC,
        ExecutionStatusEnum.ROLLING_BACK,
    }
)
_MAX_METRICS_SERIES_POINTS = 200


def _quote_relation(relation: str) -> str:
    if not _RELATION_RE.fullmatch(relation):
        raise ValueError(f"非法表名：{relation}")
    return ".".join(f'"{part}"' for part in relation.split("."))


@dataclass(frozen=True, slots=True)
class TableRowCounts:
    target_table_row_count: int | None = None
    shadow_table_row_count: int | None = None
    error_table_row_count: int | None = None


class TableRowCounter(Protocol):
    async def count_tables(
        self,
        *,
        target_table: str,
        shadow_table: str,
        error_table: str,
        target_ds: Any | None = None,
    ) -> TableRowCounts: ...


class PostgresTableRowCounter:
    """只读有界表行数计数器；不可达时返回 None，绝不虚构数字。"""

    def __init__(self, dsn: str | None) -> None:
        if isinstance(dsn, str) and dsn.startswith("postgresql+asyncpg://"):
            dsn = dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
        self._dsn = dsn

    async def count_tables(
        self,
        *,
        target_table: str,
        shadow_table: str,
        error_table: str,
        target_ds: Any | None = None,
    ) -> TableRowCounts:
        if not self._dsn:
            return TableRowCounts()
        ds_type = getattr(target_ds, "ds_type", None)
        ds_type_val = getattr(ds_type, "value", ds_type)
        if target_ds is not None and str(ds_type_val) not in {
            DataSourceTypeEnum.POSTGRESQL.value,
            DataSourceTypeEnum.DORIS.value,
        }:
            return TableRowCounts()
        try:
            conn = await asyncpg.connect(self._dsn, timeout=2.0)
        except Exception:  # noqa: BLE001
            return TableRowCounts()
        try:
            async def _count(rel: str) -> int | None:
                try:
                    quoted = _quote_relation(rel)
                    val = await conn.fetchval(f"SELECT COUNT(*) FROM {quoted}", timeout=2.0)  # noqa: S608
                    return int(val) if val is not None else None
                except Exception:  # noqa: BLE001
                    return None

            return TableRowCounts(
                target_table_row_count=await _count(target_table),
                shadow_table_row_count=await _count(shadow_table),
                error_table_row_count=await _count(error_table),
            )
        finally:
            await conn.close()


def execution_table_row_counter(
    settings: Settings = Depends(get_settings),
) -> TableRowCounter:
    return PostgresTableRowCounter(settings.target_database_url)


def _get_redis_client(settings: Settings = Depends(get_settings)) -> Any:
    try:
        from redis.asyncio import Redis

        return Redis.from_url(settings.redis_url, decode_responses=True)
    except Exception:  # noqa: BLE001
        return None


def _run_in_project(run: Any, project_id: uuid.UUID | None) -> bool:
    if project_id is None:
        return True
    return getattr(run, "project_id", None) in (None, project_id)


def _require_operator(user: UserContext) -> None:
    if not user.roles.intersection({RoleEnum.DEVELOPER, RoleEnum.ADMIN}):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC_OPERATOR_ROLE_REQUIRED",
        )


def _project_root_cause_diagnosis(run: Any) -> RootCauseDiagnosisSchema | None:
    raw = getattr(run, "root_cause_diagnosis_json", None)
    if not isinstance(raw, Mapping) or not raw:
        return None
    payload = dict(raw)
    payload.setdefault("ai_enhanced", False)
    payload.setdefault("ai_analysis_status", "SKIPPED")
    payload.setdefault("suggested_etl_plan_patch", None)
    return root_cause_diagnosis_view(payload)


def _live_metrics(run: Any) -> dict[str, float] | None:
    throughput = getattr(run, "avg_throughput_rps", None)
    rejection = getattr(run, "rejection_rate", None)
    amplification = getattr(run, "amplification_ratio", None)
    if throughput is None and rejection is None and amplification is None:
        return None
    return {
        "avg_throughput_rps": float(throughput or 0.0),
        "rejection_rate": float(rejection or 0.0),
        "amplification_ratio": float(amplification or 0.0),
    }


async def _load_version_and_pipeline(
    db: AsyncSession,
    run: ExecutionRun,
) -> tuple[PipelineVersion | None, Pipeline | None]:
    version = await db.get(PipelineVersion, run.pipeline_version_id)
    if version is None:
        return None, None
    pipeline = await db.get(Pipeline, version.pipeline_id)
    return version, pipeline


async def _load_metrics_series(redis: Any, run: Any) -> list[ExecutionMetricPoint]:
    run_id = getattr(run, "id", None)
    if run_id is None:
        return []
    fallback_at = (
        getattr(run, "finished_at", None)
        or getattr(run, "updated_at", None)
        or datetime.now(UTC)
    )
    raw_items: list[Any] = []
    if redis is not None:
        try:
            raw_items = list(await redis.lrange(redis_metrics_series_key(run_id), 0, -1) or [])
        except Exception:  # noqa: BLE001
            raw_items = []
    points: list[ExecutionMetricPoint] = []
    for raw in raw_items[-_MAX_METRICS_SERIES_POINTS:]:
        try:
            payload = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        point = execution_metric_point_view(payload, recorded_at=fallback_at)
        if point is not None:
            points.append(point)
    if points:
        return points
    fallback = execution_metric_point_view(
        {
            "elapsed_seconds": 0.0,
            "read_rows": getattr(run, "read_rows", 0),
            "valid_write_rows": getattr(run, "valid_write_rows", 0),
            "error_redirect_rows": getattr(run, "error_redirect_rows", 0),
            "write_bytes": getattr(run, "write_bytes", 0),
            "avg_throughput_rps": getattr(run, "avg_throughput_rps", None),
            "rejection_rate": getattr(run, "rejection_rate", None),
            "amplification_ratio": getattr(run, "amplification_ratio", None),
        },
        recorded_at=fallback_at,
    )
    return [fallback] if fallback is not None else []


@router.post(
    "",
    response_model=TriggerExecutionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="触发物理运行（基于已审批版本或 DEV 免审直跑）",
)
async def trigger_execution(
    payload: TriggerExecutionRequest,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> TriggerExecutionResponse:
    run, audit_log_id, dispatched = await execution_service.trigger_execution(
        db,
        user=user,
        pipeline_version_id=payload.pipeline_version_id,
        approval_id=payload.approval_id,
    )
    version, pipeline = await _load_version_and_pipeline(db, run)
    return TriggerExecutionResponse(
        run=execution_run_view(
            run,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        audit_log_id=audit_log_id,
        dispatched=dispatched,
    )


@router.get(
    "",
    response_model=ExecutionListResponse,
    summary="查询运行实例列表",
)
async def list_executions(
    status_filter: ExecutionStatusEnum | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> ExecutionListResponse:
    filters = [ExecutionRun.tenant_id == user.tenant_id]
    if user.project_id is not None:
        filters.append(
            (ExecutionRun.project_id == user.project_id) | (ExecutionRun.project_id.is_(None))
        )
    if status_filter is not None:
        filters.append(ExecutionRun.status == status_filter)

    total = int(
        (
            await db.execute(select(func.count()).select_from(ExecutionRun).where(*filters))
        ).scalar_one()
        or 0
    )
    records = list(
        (
            await db.execute(
                select(ExecutionRun)
                .where(*filters)
                .order_by(ExecutionRun.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    items = []
    for record in records:
        version, pipeline = await _load_version_and_pipeline(db, record)
        items.append(
            execution_run_view(
                record,
                pipeline_id=getattr(pipeline, "id", None),
                pipeline_name=getattr(pipeline, "name", None),
                version_sha256=getattr(version, "version_sha256", None),
            )
        )
    return ExecutionListResponse(items=items, total=total)


@router.get(
    "/{run_id}",
    response_model=ExecutionDetailResponse,
    summary="查询运行详情（质量报告、根因诊断与三张表实时行数）",
)
async def get_execution_detail(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
    counter: TableRowCounter = Depends(execution_table_row_counter),
    redis: Any = Depends(_get_redis_client),
) -> ExecutionDetailResponse:
    run = await db.get(ExecutionRun, run_id)
    if (
        run is None
        or run.tenant_id != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    version, pipeline = await _load_version_and_pipeline(db, run)
    target_ds = (
        await db.get(DataSource, pipeline.target_ds_id) if pipeline is not None else None
    )
    counts = TableRowCounts()
    if version is not None:
        plan_payload = dict(version.etl_plan_json or {})
        target_table = str(plan_payload.get("target_table") or "")
        shadow_table = str(plan_payload.get("shadow_table") or "")
        error_table = str(plan_payload.get("error_table") or "")
        if target_table and shadow_table and error_table:
            counts = await counter.count_tables(
                target_table=target_table,
                shadow_table=shadow_table,
                error_table=error_table,
                target_ds=target_ds,
            )
    report = (
        await db.execute(select(QualityReport).where(QualityReport.execution_run_id == run_id))
    ).scalar_one_or_none()
    return ExecutionDetailResponse(
        run=execution_run_view(
            run,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        quality_report=quality_report_view(report),
        root_cause_diagnosis=_project_root_cause_diagnosis(run),
        target_table_row_count=counts.target_table_row_count,
        shadow_table_row_count=counts.shadow_table_row_count,
        error_table_row_count=counts.error_table_row_count,
        live_metrics=_live_metrics(run),
        metrics_series=await _load_metrics_series(redis, run),
    )


@router.post(
    "/{run_id}/abort",
    response_model=AbortExecutionResponse,
    summary="紧急中断正在运行的作业",
)
async def abort_execution(
    run_id: uuid.UUID,
    payload: AbortExecutionRequest,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> AbortExecutionResponse:
    run, audit_log_id = await execution_service.abort_execution(
        db,
        user=user,
        run_id=run_id,
        reason=payload.reason,
    )
    version, pipeline = await _load_version_and_pipeline(db, run)
    report = (
        await db.execute(select(QualityReport).where(QualityReport.execution_run_id == run_id))
    ).scalar_one_or_none()
    return AbortExecutionResponse(
        run=execution_run_view(
            run,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        audit_log_id=audit_log_id,
        quality_report=quality_report_view(report),
        root_cause_diagnosis=_project_root_cause_diagnosis(run),
        swap_executed=False,
    )


@router.post("/{run_id}/pause", summary="暂停运行")
async def pause_execution(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(_get_redis_client),
) -> Any:
    return await _control_run(run_id, pause=True, user=user, db=db, redis=redis)


@router.post("/{run_id}/resume", summary="恢复运行")
async def resume_execution(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(_get_redis_client),
) -> Any:
    return await _control_run(run_id, pause=False, user=user, db=db, redis=redis)


async def _control_run(
    run_id: uuid.UUID,
    *,
    pause: bool,
    user: UserContext,
    db: AsyncSession,
    redis: Any,
) -> Any:
    _require_operator(user)
    run = (
        await db.execute(
            select(ExecutionRun)
            .where(ExecutionRun.id == run_id, ExecutionRun.tenant_id == user.tenant_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if run is None or not _run_in_project(run, user.project_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    if run.status not in _PAUSABLE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="EXECUTION_NOT_RUNNING",
        )
    run.paused = pause
    run.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(run)
    if redis is not None:
        try:
            await redis.set(f"etl:run:{run_id}:control", "pause" if pause else "run", ex=86400)
        except Exception as exc:  # noqa: BLE001
            logger.warning("execution_control_redis_unavailable error=%s", type(exc).__name__)
    version, pipeline = await _load_version_and_pipeline(db, run)
    return {
        "run": execution_run_view(
            run,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        "paused": pause,
    }


@router.get("/{run_id}/logs", summary="查询运行日志")
async def get_execution_logs(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> Any:
    run = await db.get(ExecutionRun, run_id)
    if (
        run is None
        or run.tenant_id != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    return {"run_id": str(run_id), "items": list(run.log_tail or [])}


@router.post(
    "/{run_id}/rollback",
    response_model=RollbackExecutionResponse,
    summary="受管回滚",
)
async def rollback_execution(
    run_id: uuid.UUID,
    payload: RollbackExecutionRequest | None = None,
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> RollbackExecutionResponse:
    run, audit_log_id = await execution_service.rollback_execution(
        db,
        user=user,
        run_id=run_id,
        reason=payload.reason if payload else None,
    )
    version, pipeline = await _load_version_and_pipeline(db, run)
    return RollbackExecutionResponse(
        run=execution_run_view(
            run,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        audit_log_id=audit_log_id,
        swap_executed=False,
    )
