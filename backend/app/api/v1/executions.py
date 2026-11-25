"""运行中心 API：运行监控、质量报告、人工中断与受管回滚。

端点（前缀 ``/api/v1/executions``）：

- ``GET /``：查询本租户运行实例列表（流水线名称、版本 SHA256、状态、吞吐率、拒绝率）；
- ``GET /{run_id}``：运行详情（``QualityReport`` + ``RootCauseDiagnosis`` + 正式表/
  影子表/错误表实时行数）；
- ``POST /{run_id}/abort``：``OPERATOR`` 紧急中断（取消真实引擎作业并落硬中断证据）；
- ``POST /{run_id}/rollback``：``OPERATOR`` 受管回滚——经 ``ToolBroker`` 签发并核销
  ``seatunnel.rollback_pipeline`` 单次 Capability Token 后清理影子表脏数据。

架构红线（``Agent.md`` 第 1 条）：本模块**绝不搬运业务全量表数据**。所有写操作都通过
``app.worker.tasks`` 的受管工作流执行；行数统计走只读、带 ``statement_timeout`` 的
有界计数端口（``TableRowCounter``），不可用时返回 ``null`` 而不是虚构数字。
"""

from __future__ import annotations

import functools
import json
import logging
import uuid
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Protocol

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.redis_client import redis_metrics_series_key
from app.core.secret_provider import (
    SqlAlchemySecretReferenceRepository,
    create_secret_provider,
)
from app.core.security import UserContext
from app.models.execution import ExecutionRun
from app.harness.capability_issuer import (
    CapabilityVerifier,
    get_capability_verifier,
)
from app.harness.evidence_ledger import (
    EvidenceLedgerService,
    get_evidence_ledger_service,
)
from app.harness.tool_broker import (
    ReplayGuard,
    ToolBroker,
    get_redis_client,
    get_tool_broker,
)
from app.models.enums import (
    DataSourceTypeEnum,
    ExecutionStatusEnum,
    RoleEnum,
)
from app.schemas.execution import (
    AbortExecutionRequest,
    AbortExecutionResponse,
    ExecutionDetailResponse,
    ExecutionListResponse,
    ExecutionMetricPoint,
    RollbackExecutionRequest,
    RollbackExecutionResponse,
    RootCauseDiagnosisSchema,
    execution_metric_point_view,
    execution_run_view,
    quality_report_view,
    root_cause_diagnosis_view,
)
from app.worker.seatunnel_client import (
    SeaTunnelZetaClient,
    quote_relation,
)
from app.worker.tasks import (
    ExecutionStore,
    ExecutionWorkflowError,
    SqlAlchemyExecutionStore,
    WorkerContext,
    abort_execution_workflow,
    build_datasource_connection_factory,
    build_redis_metrics_sink,
    rollback_execution_workflow,
)

__all__ = [
    "PostgresTableRowCounter",
    "TableRowCounter",
    "execution_table_row_counter",
    "get_execution_store",
    "get_worker_context",
    "router",
]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/executions", tags=["executions"])

ROLLBACK_CAPABILITY_ISSUED = "ROLLBACK_CAPABILITY_ISSUED"
ROLLBACKABLE = frozenset(
    {ExecutionStatusEnum.ABORTED_BY_SUPERVISOR, ExecutionStatusEnum.FAILED_ENGINE}
)
ABORTABLE = frozenset(
    {
        ExecutionStatusEnum.QUEUED,
        ExecutionStatusEnum.STARTING,
        ExecutionStatusEnum.RUNNING_SHADOW,
        ExecutionStatusEnum.VERIFYING_QUALITY,
    }
)

# 结构化错误码 -> 人类可读消息（绝不包含任何敏感信息）
_ERROR_MESSAGES: Mapping[str, str] = {
    "EXECUTION_RUN_NOT_FOUND": "运行实例不存在或不属于当前租户。",
    "EXECUTION_NOT_ROLLBACKABLE": "当前运行状态不允许受管回滚（仅硬中断/引擎失败可回滚）。",
    "EXECUTION_NOT_ABORTABLE": "当前运行状态不允许人工中断（已发布或已回滚）。",
    "EXECUTION_NOT_QUEUED": "运行实例已被 Worker 认领，禁止重复执行。",
    "RBAC_OPERATOR_ROLE_REQUIRED": "仅系统操作员（Operator）可以中断或回滚运行。",
    "ROLLBACK_CAPABILITY_REQUIRED": "受管回滚必须持有 seatunnel.rollback_pipeline 单次令牌。",
    "CAPABILITY_TOKEN_CLAIM_MISMATCH": "Capability Token 声明或运行实例绑定不匹配。",
    "CAPABILITY_TOKEN_EXPIRED": "Capability Token 已过期。",
    "SECURITY_REPLAY_ATTACK_BLOCKED": "检测到 Capability Token 重放攻击，已被拦截。",
    "REPLAY_GUARD_UNAVAILABLE": "Replay Guard 依赖不可用，服务端已失败关闭。",
    "EXECUTION_SECRET_RESOLUTION_FAILED": "受管凭据解析失败，操作已中止。",
    "PIPELINE_VERSION_NOT_FOUND": "运行实例引用的不可变制品不存在。",
    "PREPARATION_NOT_FOUND": "运行实例引用的准备单不存在。",
}

_NOT_FOUND_CODES = frozenset(
    {"EXECUTION_RUN_NOT_FOUND", "PIPELINE_VERSION_NOT_FOUND", "PREPARATION_NOT_FOUND"}
)


# ---------------------------------------------------------------------------
# 数据面行数统计端口（有界只读计数，绝不无界 COUNT(*)）
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class TableRowCounts:
    """三张表的实时行数；不可用时字段为 ``None``。"""

    target_table_row_count: int | None = None
    shadow_table_row_count: int | None = None
    error_table_row_count: int | None = None

    def to_schema(self) -> TableRowCounts:  # pragma: no cover - 名称对称
        return self


class TableRowCounter(Protocol):
    """运行中心所需的实时行数端口。"""

    async def count_tables(
        self,
        *,
        target_table: str,
        shadow_table: str,
        error_table: str,
        target_ds: Any,
    ) -> TableRowCounts: ...


class PostgresTableRowCounter:
    """PostgreSQL / Doris 仿真层的只读、带超时的有界行数计数器。

    - 强制 ``readonly=True`` 事务（物理上无法写入业务表）；
    - ``SET LOCAL statement_timeout`` 限定单次计数时长，杜绝无界 ``COUNT(*)``；
    - 任何连接/权限异常都返回 ``None``（前端展示为未知），绝不虚构数字。
    """

    def __init__(self, dsn: str | None, *, timeout_ms: int = 3000) -> None:
        self._dsn = _normalize_async_dsn(dsn)
        if timeout_ms <= 0:
            raise ValueError("timeout_ms 必须为正整数")
        self._timeout_ms = timeout_ms

    async def count_tables(
        self,
        *,
        target_table: str,
        shadow_table: str,
        error_table: str,
        target_ds: Any,
    ) -> TableRowCounts:
        if self._dsn is None or not _is_postgres_family(target_ds):
            return TableRowCounts()
        try:
            connection = await asyncpg.connect(self._dsn, timeout=5)
        except Exception as exc:  # noqa: BLE001 - 展示层降级，不阻断 API
            logger.warning("execution_row_counter_connect_failed error=%s", type(exc).__name__)
            return TableRowCounts()
        try:
            async with connection.transaction(readonly=True):
                await connection.execute(f"SET LOCAL statement_timeout = '{self._timeout_ms}ms'")
                return TableRowCounts(
                    target_table_row_count=await self._count(connection, target_table),
                    shadow_table_row_count=await self._count(connection, shadow_table),
                    error_table_row_count=await self._count(connection, error_table),
                )
        except Exception as exc:  # noqa: BLE001 - 展示层降级
            logger.warning("execution_row_counter_failed error=%s", type(exc).__name__)
            return TableRowCounts()
        finally:
            await connection.close()

    @staticmethod
    async def _count(connection: Any, table: str) -> int | None:
        try:
            relation = quote_relation(table)  # 逐段白名单校验，杜绝拼接注入
        except Exception:  # noqa: BLE001 - 非法表名直接视为不可用
            return None
        exists = await connection.fetchval("SELECT to_regclass($1)", _relation_key(table))
        if exists is None:
            return 0
        value = await connection.fetchval(f"SELECT COUNT(*) FROM {relation}")  # noqa: S608
        return int(value) if value is not None else 0


def _relation_key(table: str) -> str:
    """``to_regclass`` 需要的字符串形式（与 ``quote_relation`` 同源校验）。"""
    quote_relation(table)
    return table


def _normalize_async_dsn(dsn: str | None) -> str | None:
    if not isinstance(dsn, str) or not dsn.strip():
        return None
    normalized = dsn.strip()
    if normalized.startswith("postgresql+asyncpg://"):
        return normalized.replace("postgresql+asyncpg://", "postgresql://", 1)
    return normalized


def _is_postgres_family(target_ds: Any) -> bool:
    ds_type = getattr(target_ds, "ds_type", None)
    value = getattr(ds_type, "value", ds_type)
    return str(value) in {
        DataSourceTypeEnum.POSTGRESQL.value,
        DataSourceTypeEnum.DORIS.value,
    }


# ---------------------------------------------------------------------------
# 依赖注入
# ---------------------------------------------------------------------------
def get_execution_store(db: AsyncSession = Depends(get_db)) -> ExecutionStore:
    """生产实现：请求级 ``AsyncSession``（与 Harness 行锁共用同一事务）。"""
    return SqlAlchemyExecutionStore(db)


async def get_worker_context(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
    verifier: CapabilityVerifier = Depends(get_capability_verifier),
    redis: Any = Depends(get_redis_client),
) -> AsyncIterator[WorkerContext]:
    """按当前请求会话装配 WorkerContext（与 Commit 的令牌密钥保持一致）。"""
    provider = create_secret_provider(
        settings,
        SqlAlchemySecretReferenceRepository(db),
    )
    client = SeaTunnelZetaClient(
        zeta_rest_url=settings.seatunnel_rest_url,
        request_timeout=settings.seatunnel_request_timeout_seconds,
        poll_interval=settings.seatunnel_poll_interval_seconds,
    )
    try:
        yield WorkerContext(
            store=SqlAlchemyExecutionStore(db),
            verifier=verifier,
            ledger=ledger,
            secret_provider=provider,
            connection_factory=build_datasource_connection_factory(settings),
            client=client,
            batch_size=settings.worker_batch_size,
            metrics_sink=(build_redis_metrics_sink(redis) if redis is not None else None),
            control_redis=redis,
            replay_guard=ReplayGuard(
                redis_ttl_seconds=settings.capability_replay_ttl_seconds,
            ),
        )
    finally:
        await client.aclose()
        await provider.aclose()


def execution_table_row_counter(
    settings: Settings = Depends(get_settings),
) -> TableRowCounter:
    """实时行数计数器（测试可覆盖为文件库计数器）。"""
    return PostgresTableRowCounter(settings.target_database_url)


# ---------------------------------------------------------------------------
# 结构化错误响应
# ---------------------------------------------------------------------------
def _error_response(exc: HTTPException) -> JSONResponse:
    error_code = exc.detail if isinstance(exc.detail, str) else "EXECUTION_REQUEST_REJECTED"
    body: dict[str, Any] = {
        "error_code": error_code,
        "message": _ERROR_MESSAGES.get(error_code, error_code),
    }
    detail_message = getattr(exc, "message", None)
    if detail_message:
        body["details"] = [str(detail_message)]
    return JSONResponse(
        status_code=exc.status_code,
        content=body,
        headers=getattr(exc, "headers", None),
    )


def _structured_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await func(*args, **kwargs)
        except ExecutionWorkflowError as exc:
            raise _workflow_http_error(exc) from exc
        except HTTPException as exc:
            return _error_response(exc)

    return wrapper


def _workflow_http_error(exc: ExecutionWorkflowError) -> HTTPException:
    status_code = (
        status.HTTP_404_NOT_FOUND if exc.code in _NOT_FOUND_CODES else status.HTTP_409_CONFLICT
    )
    http_error = HTTPException(status_code=status_code, detail=exc.code)
    http_error.message = exc.message  # type: ignore[attr-defined]
    return http_error


def _run_in_project(run: Any, project_id: uuid.UUID | None) -> bool:
    if project_id is None:
        return True
    return getattr(run, "project_id", None) in (None, project_id)


def _require_operator(user: UserContext) -> None:
    if RoleEnum.OPERATOR not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC_OPERATOR_ROLE_REQUIRED",
        )


# ---------------------------------------------------------------------------
# 查询
# ---------------------------------------------------------------------------
@router.get(
    "",
    response_model=ExecutionListResponse,
    summary="查询运行实例列表（含流水线名称、版本 SHA256、吞吐率与拒绝率）",
)
async def list_executions(
    status_filter: ExecutionStatusEnum | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
) -> Any:
    if user.project_id is not None and isinstance(store, SqlAlchemyExecutionStore):
        project_filter = (ExecutionRun.project_id == user.project_id) | (
            ExecutionRun.project_id.is_(None)
        )
        stmt = select(ExecutionRun).where(
            ExecutionRun.tenant_id == user.tenant_id,
            project_filter,
        )
        count_stmt = (
            select(func.count())
            .select_from(ExecutionRun)
            .where(
                ExecutionRun.tenant_id == user.tenant_id,
                project_filter,
            )
        )
        if status_filter is not None:
            stmt = stmt.where(ExecutionRun.status == status_filter)
            count_stmt = count_stmt.where(ExecutionRun.status == status_filter)
        stmt = stmt.order_by(ExecutionRun.created_at.desc()).limit(limit).offset(offset)
        records = list((await store.session.execute(stmt)).scalars().all())
        total = int((await store.session.execute(count_stmt)).scalar_one())
    else:
        records = await store.list_execution_runs(
            user.tenant_id,
            status=status_filter,
            limit=limit,
            offset=offset,
        )
        records = [record for record in records if _run_in_project(record, user.project_id)]
        total = (
            len(records)
            if user.project_id is not None
            else await store.count_execution_runs(user.tenant_id, status=status_filter)
        )
    items = [await _run_view(store, record) for record in records]
    return ExecutionListResponse(items=items, total=int(total))


@router.get(
    "/{run_id}",
    response_model=ExecutionDetailResponse,
    summary="查询运行详情（质量报告、根因诊断与三张表实时行数）",
)
@_structured_errors
async def get_execution_detail(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
    counter: TableRowCounter = Depends(execution_table_row_counter),
    redis: Any = Depends(get_redis_client),
) -> Any:
    run = await store.get_execution_run(run_id)
    if (
        run is None
        or getattr(run, "tenant_id", None) != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    version, pipeline = await _load_version_and_pipeline(store, run)
    target_ds = await _load_target_datasource(store, pipeline)
    counts = TableRowCounts()
    if version is not None:
        plan_payload = dict(getattr(version, "etl_plan_json", {}) or {})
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
    report = await store.get_quality_report(run_id)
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


# ---------------------------------------------------------------------------
# 人工紧急中断
# ---------------------------------------------------------------------------
@router.post(
    "/{run_id}/abort",
    response_model=AbortExecutionResponse,
    summary="OPERATOR 紧急中断正在运行的作业（硬中断并落证据）",
)
@_structured_errors
async def abort_execution(
    run_id: uuid.UUID,
    payload: AbortExecutionRequest,
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
    context: WorkerContext = Depends(get_worker_context),
) -> Any:
    _require_operator(user)
    run = await store.get_execution_run(run_id)
    if (
        run is None
        or getattr(run, "tenant_id", None) != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    if _status_of(run) not in ABORTABLE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="EXECUTION_NOT_ABORTABLE",
        )
    outcome = await abort_execution_workflow(
        run_id,
        operator_id=user.user_id,
        tenant_id=user.tenant_id,
        reason=payload.reason,
        context=context,
    )
    refreshed = await store.get_execution_run(run_id)
    version, pipeline = await _load_version_and_pipeline(store, refreshed)
    report = await store.get_quality_report(run_id)
    return AbortExecutionResponse(
        run=execution_run_view(
            refreshed,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        ledger_hash=outcome.ledger_hash,
        quality_report=quality_report_view(report),
        root_cause_diagnosis=_project_root_cause_diagnosis(refreshed),
        swap_executed=False,
    )


# ---------------------------------------------------------------------------
# 暂停 / 恢复 / 日志
# ---------------------------------------------------------------------------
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


def _append_log(run: Any, message: str, level: str = "INFO") -> None:
    logs = list(getattr(run, "log_tail", None) or [])
    logs.append(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": level,
            "message": message[:2000],
        }
    )
    run.log_tail = logs[-200:]


async def _control_run(
    run_id: uuid.UUID,
    *,
    pause: bool,
    user: UserContext,
    store: ExecutionStore,
    redis: Any,
) -> Any:
    _require_operator(user)
    run = await store.get_execution_run(run_id, for_update=True)
    if (
        run is None
        or getattr(run, "tenant_id", None) != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    if _status_of(run) not in _PAUSABLE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="EXECUTION_NOT_RUNNING",
        )
    run.paused = pause
    run.updated_at = datetime.now(UTC)
    _append_log(
        run,
        "操作员请求暂停，等待当前批次边界" if pause else "操作员请求恢复执行",
        "WARNING" if pause else "INFO",
    )
    await store.commit()
    key = f"etl:run:{run_id}:control"
    try:
        if pause:
            await redis.set(key, "pause", ex=86400)
        else:
            await redis.set(key, "run", ex=86400)
    except Exception:  # noqa: BLE001 - 控制旁路不可用时仅依赖 DB 标记
        logger.warning("execution_control_redis_unavailable run_id=%s", run_id)
    return run


@router.post(
    "/{run_id}/pause",
    summary="OPERATOR 暂停运行（在当前批次边界生效）",
)
async def pause_execution(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
    redis: Any = Depends(get_redis_client),
) -> Any:
    run = await _control_run(run_id, pause=True, user=user, store=store, redis=redis)
    return {"run": execution_run_view(run), "paused": True}


@router.post(
    "/{run_id}/resume",
    summary="OPERATOR 恢复运行",
)
async def resume_execution(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
    redis: Any = Depends(get_redis_client),
) -> Any:
    run = await _control_run(run_id, pause=False, user=user, store=store, redis=redis)
    return {"run": execution_run_view(run), "paused": False}


@router.get(
    "/{run_id}/logs",
    summary="查询运行日志（execution_runs.log_tail）",
)
async def get_execution_logs(
    run_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
) -> Any:
    run = await store.get_execution_run(run_id)
    if (
        run is None
        or getattr(run, "tenant_id", None) != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    return {
        "run_id": str(run_id),
        "items": list(getattr(run, "log_tail", None) or []),
    }


# ---------------------------------------------------------------------------
# 受管回滚
# ---------------------------------------------------------------------------
@router.post(
    "/{run_id}/rollback",
    response_model=RollbackExecutionResponse,
    summary="OPERATOR 受管回滚：签发单次令牌并清理影子表脏数据",
)
@_structured_errors
async def rollback_execution(
    run_id: uuid.UUID,
    payload: RollbackExecutionRequest | None = None,
    user: UserContext = Depends(get_project_user_context),
    store: ExecutionStore = Depends(get_execution_store),
    context: WorkerContext = Depends(get_worker_context),
    broker: ToolBroker = Depends(get_tool_broker),
    redis: Any = Depends(get_redis_client),
) -> Any:
    _require_operator(user)
    run = await store.get_execution_run(run_id)
    if (
        run is None
        or getattr(run, "tenant_id", None) != user.tenant_id
        or not _run_in_project(run, user.project_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EXECUTION_RUN_NOT_FOUND",
        )
    if _status_of(run) not in ROLLBACKABLE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="EXECUTION_NOT_ROLLBACKABLE",
        )
    version, pipeline = await _load_version_and_pipeline(store, run)
    if version is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PIPELINE_VERSION_NOT_FOUND",
        )
    preparation = await store.get_preparation(run.preparation_id)
    if preparation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PREPARATION_NOT_FOUND",
        )

    plan_payload = dict(getattr(version, "etl_plan_json", {}) or {})
    prep_scope = dict(getattr(preparation, "resource_scope_json", {}) or {})
    rollback_scope = {
        "target_table": prep_scope.get("target_table") or plan_payload.get("target_table"),
        "shadow_table": prep_scope.get("shadow_table") or plan_payload.get("shadow_table"),
        "error_table": prep_scope.get("error_table") or plan_payload.get("error_table"),
        "execution_run_id": str(run_id),
    }
    token_str, jti = await broker.issue_rollback_capability(
        store,
        preparation_id=run.preparation_id,
        execution_run_id=run_id,
        operator_context=user,
        artifact_sha256=str(version.version_sha256),
        scope=rollback_scope,
    )
    effective_context = context
    if context.control_redis is None or context.replay_guard is None:
        effective_context = replace(
            context,
            control_redis=(context.control_redis if context.control_redis is not None else redis),
            replay_guard=(
                context.replay_guard
                if context.replay_guard is not None
                else getattr(broker, "replay_guard", None)
            ),
        )
    outcome = await rollback_execution_workflow(
        run_id,
        user.user_id,
        token_str,
        context=effective_context,
    )
    refreshed = await store.get_execution_run(run_id)
    details = dict(outcome.details or {})
    return RollbackExecutionResponse(
        run=execution_run_view(
            refreshed,
            pipeline_id=getattr(pipeline, "id", None),
            pipeline_name=getattr(pipeline, "name", None),
            version_sha256=getattr(version, "version_sha256", None),
        ),
        ledger_hash=outcome.ledger_hash,
        capability_jti=jti,
        cleaned_shadow_rows=int(details.get("cleaned_shadow_rows", 0)),
        shadow_rows_before=int(details.get("shadow_rows_before", 0)),
        shadow_rows_after=int(details.get("shadow_rows_after", 0)),
        target_rows_before=int(details.get("target_rows_before", 0)),
        target_rows_after=int(details.get("target_rows_after", 0)),
        target_intact=bool(details.get("target_intact", False)),
        swap_executed=False,
    )


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


async def _run_view(store: ExecutionStore, run: Any) -> Any:
    version, _pipeline = await _load_version_and_pipeline(store, run)
    return execution_run_view(
        run,
        pipeline_id=getattr(_pipeline, "id", None),
        pipeline_name=getattr(_pipeline, "name", None),
        version_sha256=getattr(version, "version_sha256", None),
    )


async def _load_version_and_pipeline(
    store: ExecutionStore,
    run: Any,
) -> tuple[Any | None, Any | None]:
    version_id = getattr(run, "pipeline_version_id", None)
    if version_id is None:
        return None, None
    version = await store.get_pipeline_version(version_id)
    if version is None:
        return None, None
    pipeline = await store.get_pipeline(version.pipeline_id)
    return version, pipeline


async def _load_target_datasource(store: ExecutionStore, pipeline: Any) -> Any | None:
    if pipeline is None:
        return None
    return await store.get_datasource(pipeline.target_ds_id)


def _project_root_cause_diagnosis(run: Any) -> RootCauseDiagnosisSchema | None:
    """透传根因诊断 JSON（含异步 AI 增强状态与可选修复草案字段）。"""
    raw = getattr(run, "root_cause_diagnosis_json", None)
    if not isinstance(raw, Mapping) or not raw:
        return None
    payload = dict(raw)
    payload.setdefault("ai_enhanced", False)
    payload.setdefault("ai_analysis_status", "SKIPPED")
    payload.setdefault("suggested_etl_plan_patch", None)
    return root_cause_diagnosis_view(payload)


def _status_of(run: Any) -> ExecutionStatusEnum:
    value = getattr(run, "status", None)
    return ExecutionStatusEnum(getattr(value, "value", value))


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


#: 运行中心吞吐曲线最多回看的采样点数（与 Redis List 的 LTRIM 上限一致）。
_MAX_METRICS_SERIES_POINTS: int = 200


def _decode_metric_payload(raw: Any) -> dict[str, Any] | None:
    """把 Redis List 元素（JSON 字符串 / bytes / dict）解码为 dict。"""
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(raw, str):
        try:
            decoded = json.loads(raw)
        except (TypeError, ValueError):
            return None
        return dict(decoded) if isinstance(decoded, dict) else None
    return None


def _recorded_at(raw: Any, fallback: datetime) -> datetime:
    """解析采样时间戳；缺失/非法时退化为执行行上的真实时间。"""
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=UTC)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return fallback
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    return fallback


def _fallback_recorded_at(run: Any) -> datetime:
    for name in ("finished_at", "updated_at", "started_at", "created_at"):
        value = getattr(run, name, None)
        if isinstance(value, datetime):
            return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return datetime.now(UTC)


def _elapsed_seconds(run: Any) -> float:
    started = getattr(run, "started_at", None)
    finished = getattr(run, "finished_at", None)
    if isinstance(started, datetime) and isinstance(finished, datetime):
        delta = (finished - started).total_seconds()
        return max(delta, 0.0)
    return 0.0


async def _load_metrics_series(redis: Any, run: Any) -> list[ExecutionMetricPoint]:
    """读取 Worker 写入 Redis 的真实 micro-batch 采样序列。

    优先 ``etl:run:{run_id}:series``（``RPUSH`` 上限 200 点 / TTL 1 小时）。
    Redis 不可用或尚无采样时，退化为 ``execution_runs`` 行上的累计指标单点——
    **绝不伪造**吞吐趋势。Redis 故障只是旁路降级，不影响详情接口可用性。
    """
    run_id = getattr(run, "id", None)
    if run_id is None:
        return []
    fallback_at = _fallback_recorded_at(run)
    raw_items: list[Any] = []
    if redis is not None:
        try:
            raw_items = list(
                await redis.lrange(redis_metrics_series_key(run_id), 0, -1) or []
            )
        except Exception as exc:  # noqa: BLE001 —— 指标旁路，绝不阻断详情查询
            logger.warning(
                "metrics_series_unavailable run_id=%s error=%s",
                run_id,
                type(exc).__name__,
            )
            raw_items = []

    points: list[ExecutionMetricPoint] = []
    for raw in raw_items[-_MAX_METRICS_SERIES_POINTS:]:
        payload = _decode_metric_payload(raw)
        if payload is None:
            continue
        point = execution_metric_point_view(
            payload,
            recorded_at=_recorded_at(payload.get("recorded_at"), fallback_at),
        )
        if point is not None:
            points.append(point)
    if points:
        return points

    fallback = execution_metric_point_view(
        {
            "elapsed_seconds": _elapsed_seconds(run),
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
