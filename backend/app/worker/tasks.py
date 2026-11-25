"""Celery Worker 任务编排：Outbox Relay、数据面执行、受管回滚与人工中断闭环。

本模块是 ``Agent.md`` 红线第 1、2、6、8 条的**执行面**落地实现，严格遵循「控制面
与数据面绝对分离」：

1. ``outbox_relay_workflow``：轮询 ``transactional_outbox`` 中 ``status='PENDING'``
   的事件，投递给 ``execute_pipeline_workflow``，成功置 ``DISPATCHED``，失败按指数
   退避重试，超过上限置 ``FAILED_DEAD``（复用 :class:`OutboxService` 的真实语义）。
2. ``execute_pipeline_workflow``：Worker 端重新验签 Ed25519 单次 Capability Token
   （签名 + ``artifact_sha256`` + 租户/准备单/jti 绑定），**仅在内存中**调用
   :meth:`SecretProvider.resolve_secret_for_worker_only` 物化源端/目标端口令并替换
   HOCON 中的 ``${SECRET_*}`` 占位符（用完即焚，绝不打日志或落盘），随后调用
   :class:`SeaTunnelZetaClient` 执行影子表写入与错误表分流，每个 micro-batch 交给
   :class:`RuntimeSupervisor` 校验行数/字节/时长/放大比/拒绝率。
   - 监督硬中断：``ABORTED_BY_SUPERVISOR`` + ``QualityReport(swap_executed=False)``
     + ``RootCauseDiagnosis`` + ``EvidenceLedger(EXECUTION_ABORTED_BY_SUPERVISOR)``；
   - 质量达标：``QualityReport(swap_executed=True)`` → ``SWAPPING_ATOMIC`` →
     :meth:`AtomicSwapExecutor.execute_atomic_swap` → ``SUCCEEDED`` +
     ``EvidenceLedger(ATOMIC_SWAP_PUBLISHED)``。
3. ``rollback_execution_workflow``：验签后 ``ROLLING_BACK`` →
   :meth:`AtomicSwapExecutor.execute_managed_rollback`（清空影子表未发布脏数据并证明
   正式表内容指纹不变）→ ``ROLLED_BACK`` + ``MANAGED_ROLLBACK_COMPLETED``。
4. ``abort_execution_workflow``：``OPERATOR`` 人工紧急中断（取消真实引擎作业、落
   ``ABORTED_BY_SUPERVISOR`` 并为前端生成可解释诊断）。

所有对外可等待的编排函数（``*_workflow``）都可被 API / pytest 内联 ``await``；
``*_task`` 是对应的 Celery 同步入口（未安装 Celery 时仍可独立导入与单元测试）。
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import uuid
import warnings
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final, Protocol

from pydantic import ValidationError
from sqlalchemy import func, select, update

from app import models as _models  # noqa: F401  # 注册全部模型，保证外键可解析
from app.core.config import Settings, get_settings
from app.core.crypto_canonical import Ed25519KeyManager
from app.core.database import dispose_engine, get_session_factory
from app.core.redis_client import (
    REDIS_METRICS_SERIES_TTL_SECONDS,
    redis_metrics_series_key,
    redis_metrics_snapshot_key,
)
from app.core.secret_provider import (
    SECRET_REDACTION,
    BaseSecretProvider,
    SecretAccessPurpose,
    SecretProviderError,
    SqlAlchemySecretReferenceRepository,
    create_secret_provider,
    secret_access_scope,
)
from app.core.security import UserContext
from app.harness.capability_issuer import (
    HARNESS_TOOL_ROLLBACK,
    HARNESS_TOOL_SEATUNNEL,
    CapabilityClaimMismatchError,
    CapabilityExpiredError,
    CapabilityVerifier,
)
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.outbox_service import (
    DISPATCH_SEATUNNEL_JOB,
    OutboxDispatcher,
    OutboxRelayReport,
    OutboxService,
)
from app.harness.preparation_service import HarnessStore, SqlAlchemyHarnessStore
from app.harness.tool_broker import (
    SECURITY_REPLAY_BLOCKED,
    CapabilityReplayAttackError,
    ReplayGuard,
)
from app.langgraph_agent.llm_provider import (
    LlmConfigurationError,
    LlmProviderConfig,
    LlmRouter,
    SpecialistRole,
    create_llm_router_from_settings,
)
from app.models.enums import DataSourceTypeEnum, ExecutionStatusEnum, RoleEnum
from app.models.execution import ExecutionRun, QualityReport
from app.schemas.etl_plan import EtlPlan, QualityContract, RuntimeSupervisionContract
from app.supervision.monitor import (
    BreachType,
    BudgetBreach,
    HardAbortSignal,
    RuntimeSupervisor,
)
from app.supervision.rca_specialist import (
    DEFAULT_RCA_TIMEOUT_SECONDS,
    RcaDiagnosisSpecialist,
    mark_rca_failed,
    redact_sensitive_text,
)
from app.supervision.root_cause_diagnoser import RootCauseDiagnoser, RootCauseDiagnosis
from app.worker.atomic_swap import AtomicSwapExecutor, AtomicSwapReport, ManagedRollbackReport
from app.worker.seatunnel_client import (
    DEFAULT_MICRO_BATCH_SIZE,
    BatchMetricsSnapshot,
    ExecutionMode,
    JobExecutionStatus,
    SeaTunnelJobCanceledError,
    SeaTunnelZetaClient,
    StreamingSqlConnection,
    materialize_hocon_secrets,
    resolve_connection,
)

__all__ = [
    "AI_TASK_QUEUE",
    "ATOMIC_SWAP_PUBLISHED",
    "CELERY_TASK_REGISTRY",
    "ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME",
    "EXECUTION_ABORTED_BY_SUPERVISOR",
    "EXECUTION_FAILED_ENGINE",
    "EXECUTION_STARTED",
    "MANAGED_ROLLBACK_COMPLETED",
    "ROLLBACK_CAPABILITY_ISSUED",
    "ExecutionOutcome",
    "ExecutionStore",
    "ExecutionWorkflowError",
    "SqlAlchemyExecutionStore",
    "WorkerContext",
    "abort_execution_task",
    "abort_execution_workflow",
    "build_default_context",
    "enrich_root_cause_diagnosis_task",
    "enrich_root_cause_diagnosis_workflow",
    "execute_pipeline_task",
    "execute_pipeline_workflow",
    "issue_rollback_capability",
    "outbox_relay_task",
    "outbox_relay_workflow",
    "rollback_execution_task",
    "rollback_execution_workflow",
]

logger = logging.getLogger(__name__)

#: 独立低优先级 AI 队列与任务名（与 etl_agent / etl_agent_data_plane 隔离）。
AI_TASK_QUEUE: Final[str] = "etl_agent_ai"
ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME: Final[str] = (
    "app.worker.tasks.enrich_root_cause_diagnosis_task"
)

# ---------------------------------------------------------------------------
# 账本事件类型（与 execution_runs 状态机一一对应）
# ---------------------------------------------------------------------------
EXECUTION_STARTED: Final[str] = "EXECUTION_STARTED"
EXECUTION_ABORTED_BY_SUPERVISOR: Final[str] = "EXECUTION_ABORTED_BY_SUPERVISOR"
EXECUTION_FAILED_ENGINE: Final[str] = "EXECUTION_FAILED_ENGINE"
ATOMIC_SWAP_PUBLISHED: Final[str] = "ATOMIC_SWAP_PUBLISHED"
MANAGED_ROLLBACK_COMPLETED: Final[str] = "MANAGED_ROLLBACK_COMPLETED"
ROLLBACK_CAPABILITY_ISSUED: Final[str] = "ROLLBACK_CAPABILITY_ISSUED"

#: 允许受管回滚的前置状态（1.3.1 ExecutionRun 迁移矩阵）。
ROLLBACKABLE_STATUSES: Final[frozenset[ExecutionStatusEnum]] = frozenset(
    {
        ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
        ExecutionStatusEnum.FAILED_ENGINE,
    }
)
#: 允许人工紧急中断的前置状态（已进入原子 Swap 之后不再允许中断）。
ABORTABLE_STATUSES: Final[frozenset[ExecutionStatusEnum]] = frozenset(
    {
        ExecutionStatusEnum.QUEUED,
        ExecutionStatusEnum.STARTING,
        ExecutionStatusEnum.RUNNING_SHADOW,
        ExecutionStatusEnum.VERIFYING_QUALITY,
    }
)

_ENGINE_SECRET_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\b\s*[=:]\s*[^\s,;]+"
)
_REDIS_METRICS_TTL_SECONDS: Final[int] = 3600
#: 实时指标时间序列最多保留的微批采样点数（LTRIM 上限）。
_REDIS_METRICS_SERIES_MAX_POINTS: Final[int] = 200


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class ExecutionWorkflowError(RuntimeError):
    """Worker 编排前置条件不满足（非引擎故障）；``code`` 供 API 映射结构化错误。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# 持久化端口：HarnessStore 的超集（增加 execution_runs / quality_reports）
# ---------------------------------------------------------------------------
class ExecutionStore(HarnessStore, Protocol):
    """Worker / 运行中心所需的持久化端口（仅 I/O，业务编排全在服务层）。"""

    async def get_execution_run(
        self,
        run_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None: ...

    async def list_execution_runs(
        self,
        tenant_id: uuid.UUID,
        *,
        status: ExecutionStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[Any]: ...

    async def count_execution_runs(
        self,
        tenant_id: uuid.UUID,
        *,
        status: ExecutionStatusEnum | None = None,
    ) -> int: ...

    async def get_quality_report(self, execution_run_id: uuid.UUID) -> Any | None: ...

    async def add_quality_report(self, report: Any) -> Any: ...


class SqlAlchemyExecutionStore(SqlAlchemyHarnessStore):
    """``ExecutionStore`` 的 SQLAlchemy 2.0 异步实现。

    复用 :class:`SqlAlchemyHarnessStore` 的全部行锁 / 条件更新语义（准备单、令牌、
    Outbox、账本），仅补充 ``execution_runs`` 与 ``quality_reports`` 的读写。
    """

    async def get_execution_run(
        self,
        run_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        stmt = select(ExecutionRun).where(ExecutionRun.id == run_id)
        if for_update:
            stmt = stmt.with_for_update()
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_execution_runs(
        self,
        tenant_id: uuid.UUID,
        *,
        status: ExecutionStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[Any]:
        stmt = select(ExecutionRun).where(ExecutionRun.tenant_id == tenant_id)
        if status is not None:
            stmt = stmt.where(ExecutionRun.status == status)
        stmt = (
            stmt.order_by(ExecutionRun.created_at.desc())
            .limit(max(1, min(int(limit), 200)))
            .offset(max(0, int(offset)))
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def count_execution_runs(
        self,
        tenant_id: uuid.UUID,
        *,
        status: ExecutionStatusEnum | None = None,
    ) -> int:
        stmt = (
            select(func.count())
            .select_from(ExecutionRun)
            .where(ExecutionRun.tenant_id == tenant_id)
        )
        if status is not None:
            stmt = stmt.where(ExecutionRun.status == status)
        return int((await self.session.execute(stmt)).scalar_one())

    async def get_quality_report(self, execution_run_id: uuid.UUID) -> Any | None:
        stmt = select(QualityReport).where(QualityReport.execution_run_id == execution_run_id)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def add_quality_report(self, report: Any) -> Any:
        self.session.add(report)
        await self.session.flush()
        return report

    async def update_root_cause_diagnosis(
        self,
        run_id: uuid.UUID,
        tenant_id: uuid.UUID,
        diagnosis_json: dict[str, Any],
        *,
        updated_at: datetime | None = None,
    ) -> bool:
        """列级 SQL UPDATE：仅更新 ``root_cause_diagnosis_json`` 与 ``updated_at``。

        绝不触碰 ``status`` / ``finished_at``，防止与并发受管回滚发生写覆盖冲突。
        """
        resolved_updated_at = updated_at or datetime.now(UTC)
        stmt = (
            update(ExecutionRun)
            .where(
                ExecutionRun.id == run_id,
                ExecutionRun.tenant_id == tenant_id,
            )
            .values(
                root_cause_diagnosis_json=diagnosis_json,
                updated_at=resolved_updated_at,
            )
            .execution_options(synchronize_session=False)
        )
        result = await self.session.execute(stmt)
        return bool(getattr(result, "rowcount", 0))


# ---------------------------------------------------------------------------
# 依赖注入容器
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class WorkerContext:
    """一次 Worker 执行所需的全部协作对象（测试与 Celery 均通过它注入依赖）。"""

    store: ExecutionStore
    verifier: CapabilityVerifier
    ledger: EvidenceLedgerService
    secret_provider: BaseSecretProvider
    connection_factory: Callable[[Any], StreamingSqlConnection]
    client: SeaTunnelZetaClient
    batch_size: int = DEFAULT_MICRO_BATCH_SIZE
    metrics_sink: Callable[[uuid.UUID, BatchMetricsSnapshot], Awaitable[None]] | None = None
    control_redis: Any | None = None
    replay_guard: ReplayGuard | None = None
    rca_dispatcher: Callable[[uuid.UUID, uuid.UUID], Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.batch_size, int) or self.batch_size <= 0:
            raise ValueError("batch_size 必须为正整数")
        for name in ("connection_factory",):
            if not callable(getattr(self, name, None)):
                raise ValueError(f"{name} 必须可调用")


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    """一次执行的最终结果（供 Celery 返回值与 API 内联驱动复用）。"""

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
    ledger_hash: str | None
    execution_mode: str | None = None
    error: str | None = None
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": str(self.run_id),
            "status": self.status.value,
            "engine_job_id": self.engine_job_id,
            "read_rows": self.read_rows,
            "valid_write_rows": self.valid_write_rows,
            "error_redirect_rows": self.error_redirect_rows,
            "write_bytes": self.write_bytes,
            "rejection_rate": self.rejection_rate,
            "amplification_ratio": self.amplification_ratio,
            "quality_report_written": self.quality_report_written,
            "swap_executed": self.swap_executed,
            "ledger_hash": self.ledger_hash,
            "execution_mode": self.execution_mode,
            "error": self.error,
            "details": dict(self.details or {}),
        }


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------
def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> str:
    return str(value.value) if hasattr(value, "value") else str(value)


def _as_uuid(value: Any) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _as_decimal(value: float | None) -> Decimal | None:
    """把浮点指标转为高精度 ``Decimal``（最终由数据库列精度收敛，不做二次舍入）。"""
    if value is None:
        return None
    return Decimal(str(float(value)))


def _aware(value: Any, fallback: datetime | None = None) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value
    return fallback or datetime.now(UTC)


def _sanitize_error(exc: BaseException) -> str:
    """把引擎异常转为可落库文本：复用 ``rca_specialist.redact_sensitive_text`` 擦除全部凭据形态。"""
    raw = f"{type(exc).__name__}: {exc}"
    redacted = redact_sensitive_text(SECRET_REDACTION.redact(raw))
    redacted = _ENGINE_SECRET_PATTERN.sub(lambda m: f"{m.group(1)}=***", redacted)
    return redacted[:2000]


def _load_contracts(
    version: Any,
) -> tuple[EtlPlan, QualityContract, RuntimeSupervisionContract]:
    """从冻结版本重放结构化契约（任何非法都视为制品损坏）。"""
    try:
        plan = EtlPlan.model_validate(dict(_attr(version, "etl_plan_json") or {}))
        quality = QualityContract.model_validate(
            dict(_attr(version, "quality_contract_json") or {})
        )
        supervision = RuntimeSupervisionContract.model_validate(
            dict(_attr(version, "supervision_contract_json") or {})
        )
    except (ValidationError, TypeError, ValueError) as exc:
        raise ExecutionWorkflowError(
            "EXECUTION_ARTIFACT_INVALID",
            "冻结制品无法重放为合法 EtlPlan / QualityContract / RuntimeSupervisionContract",
        ) from exc
    return plan, quality, supervision


def _require_status(
    run: Any,
    allowed: frozenset[ExecutionStatusEnum],
    *,
    code: str,
) -> ExecutionStatusEnum:
    current = ExecutionStatusEnum(_enum_value(_attr(run, "status")))
    if current not in allowed:
        raise ExecutionWorkflowError(
            code,
            f"执行实例当前状态为 {current.value}，不允许该操作",
        )
    return current


# ---------------------------------------------------------------------------
# 受管回滚 Capability 签发（API 与演示编排共用）
# ---------------------------------------------------------------------------
async def issue_rollback_capability(
    *,
    broker: Any,
    redis: Any,
    store: ExecutionStore,
    run: Any,
    version: Any,
    preparation: Any,
    operator_id: uuid.UUID,
) -> tuple[str, dict[str, Any]]:
    """已弃用：请直接调用 ``ToolBroker.issue_rollback_capability``。

    保留本兼容包装仅供遗留调用方过渡，内部不再直接签发或预占 Redis，
    全部副作用收口至 ``ToolBroker.issue_rollback_capability``。
    """
    warnings.warn(
        "tasks.issue_rollback_capability 已弃用，请改用 ToolBroker.issue_rollback_capability",
        DeprecationWarning,
        stacklevel=2,
    )
    del redis  # Contract C：签发期不触碰 Redis，由 Worker 执行前 ReplayGuard.consume_once 消费
    scope = dict(_attr(preparation, "resource_scope_json", {}) or {})
    run_id = _as_uuid(_attr(run, "id"))
    rollback_scope = {
        "target_table": scope.get("target_table"),
        "shadow_table": scope.get("shadow_table"),
        "error_table": scope.get("error_table"),
        "execution_run_id": str(run_id),
    }
    operator_context = UserContext(
        user_id=operator_id,
        tenant_id=_as_uuid(_attr(run, "tenant_id")),
        username=str(operator_id),
        roles={RoleEnum.OPERATOR},
        project_id=_attr(run, "project_id", None),
    )
    token_str, jti = await broker.issue_rollback_capability(
        store,
        preparation_id=_as_uuid(_attr(run, "preparation_id")),
        execution_run_id=run_id,
        operator_context=operator_context,
        artifact_sha256=str(_attr(version, "version_sha256")),
        scope=rollback_scope,
    )
    return token_str, {"jti": jti, "scope": rollback_scope}


def broker_replay_error(jti: str) -> Exception:
    """延迟导入避免循环依赖：返回结构化的 403 重放攻击异常。"""
    from app.harness.tool_broker import CapabilityReplayAttackError

    return CapabilityReplayAttackError(jti, "回滚令牌已被消费（并发或重放）")


# ---------------------------------------------------------------------------
# Outbox Relay
# ---------------------------------------------------------------------------
async def outbox_relay_workflow(
    context: WorkerContext,
    *,
    limit: int = 50,
    now: datetime | None = None,
    dispatcher: OutboxDispatcher | None = None,
) -> OutboxRelayReport:
    """把 ``PENDING`` 的 Outbox 事件投递给 Celery 数据面队列（测试可注入 ``dispatcher``）。"""

    async def _default_celery_dispatcher(event: Any) -> None:
        event_type = _enum_value(_attr(event, "event_type"))
        if event_type != DISPATCH_SEATUNNEL_JOB:
            raise ExecutionWorkflowError(
                "OUTBOX_EVENT_UNSUPPORTED",
                f"未知的 Outbox 事件类型：{event_type}",
            )
        payload = dict(_attr(event, "payload_json", {}) or {})
        run_id_raw = payload.get("run_id")
        token_str = payload.get("capability_token_str")
        if not isinstance(run_id_raw, str) or not isinstance(token_str, str):
            raise ExecutionWorkflowError(
                "OUTBOX_PAYLOAD_INVALID",
                "Outbox 事件缺少 run_id / capability_token_str",
            )
        from app.worker.celery_app import celery_app

        if celery_app is None:
            raise ExecutionWorkflowError(
                "CELERY_UNAVAILABLE",
                "Celery 不可用，禁止降级为控制面内联执行数据面",
            )
        celery_app.send_task(
            "app.worker.tasks.execute_pipeline_task",
            args=[run_id_raw, token_str],
            queue="etl_agent_data_plane",
        )

    resolved_dispatcher = dispatcher or _default_celery_dispatcher
    return await OutboxService(ledger=context.ledger).relay_once(
        context.store,
        resolved_dispatcher,
        limit=limit,
        now=now,
    )


# ---------------------------------------------------------------------------
# 数据面执行
# ---------------------------------------------------------------------------
async def execute_pipeline_workflow(
    run_id: uuid.UUID,
    capability_token_str: str,
    *,
    context: WorkerContext,
) -> ExecutionOutcome:
    """执行一次影子表作业：验签 -> 物化凭据 -> 监督执行 -> 原子发布 / 硬中断。"""
    store = context.store
    run = await store.get_execution_run(run_id, for_update=True)
    if run is None:
        raise ExecutionWorkflowError("EXECUTION_RUN_NOT_FOUND", f"运行实例不存在：{run_id}")
    # 幂等保护：只有 QUEUED 的执行实例可以被 Worker 认领，重复投递不会二次执行。
    _require_status(
        run,
        frozenset({ExecutionStatusEnum.QUEUED}),
        code="EXECUTION_NOT_QUEUED",
    )

    version = await store.get_pipeline_version(_as_uuid(_attr(run, "pipeline_version_id")))
    if version is None:
        raise ExecutionWorkflowError("PIPELINE_VERSION_NOT_FOUND", "冻结制品不存在")
    pipeline = await store.get_pipeline(_as_uuid(_attr(version, "pipeline_id")))
    if pipeline is None:
        raise ExecutionWorkflowError("PIPELINE_NOT_FOUND", "流水线不存在")
    source_ds = await store.get_datasource(_as_uuid(_attr(pipeline, "source_ds_id")))
    target_ds = await store.get_datasource(_as_uuid(_attr(pipeline, "target_ds_id")))
    if source_ds is None or target_ds is None:
        raise ExecutionWorkflowError("DATASOURCE_NOT_FOUND", "源端或目标端数据源不存在")

    artifact_sha256 = str(_attr(version, "version_sha256"))
    tenant_id = _as_uuid(_attr(run, "tenant_id"))
    preparation_id = _as_uuid(_attr(run, "preparation_id"))
    operator_id = _as_uuid(_attr(run, "operator_id"))
    try:
        claims = context.verifier.verify(
            capability_token_str,
            expected_tool=HARNESS_TOOL_SEATUNNEL,
            expected_artifact_sha256=artifact_sha256,
            expected_tenant_id=tenant_id,
            expected_preparation_id=preparation_id,
        )
    except CapabilityExpiredError:
        now = datetime.now(UTC)
        run.status = ExecutionStatusEnum.FAILED_ENGINE
        run.finished_at = now
        run.updated_at = now
        _append_run_log(run, "Capability Token 已过期，运行实例已失败关闭", "ERROR")
        await _append_ledger(
            context,
            tenant_id=tenant_id,
            actor_id=operator_id,
            event_type=EXECUTION_FAILED_ENGINE,
            artifact_hash=artifact_sha256,
            payload={
                "execution_run_id": str(run_id),
                "preparation_id": str(preparation_id),
                "engine_error": "CAPABILITY_TOKEN_EXPIRED",
                "swap_executed": False,
            },
        )
        await store.commit()
        raise
    if claims.jti != str(_attr(run, "capability_jti")):
        raise ExecutionWorkflowError(
            "CAPABILITY_BINDING_MISMATCH",
            "Capability Token 的 jti 与执行实例绑定不一致",
        )

    replay_guard = context.replay_guard or ReplayGuard()
    try:
        await replay_guard.consume_once(
            store,
            context.control_redis,
            jti=claims.jti,
            run_id=run_id,
        )
    except CapabilityReplayAttackError:
        await store.rollback()
        refreshed_run = await store.get_execution_run(run_id, for_update=True)
        if refreshed_run is not None:
            now = datetime.now(UTC)
            refreshed_run.status = ExecutionStatusEnum.FAILED_ENGINE
            refreshed_run.finished_at = now
            refreshed_run.updated_at = now
            _append_run_log(refreshed_run, "Capability Token 重放拦截，运行实例已失败关闭", "ERROR")
        await _append_ledger(
            context,
            tenant_id=tenant_id,
            actor_id=operator_id,
            event_type=SECURITY_REPLAY_BLOCKED,
            artifact_hash=artifact_sha256,
            payload={
                "execution_run_id": str(run_id),
                "preparation_id": str(preparation_id),
                "capability_jti": claims.jti,
                "tool": HARNESS_TOOL_SEATUNNEL,
                "operator_id": str(operator_id),
                "reason": "Worker 端 ReplayGuard 拦截重复或未签发消费",
            },
        )
        await store.commit()
        raise

    plan, quality, supervision = _load_contracts(version)

    # ---------------------------------------------------- 1) STARTING
    run.status = ExecutionStatusEnum.STARTING
    run.started_at = datetime.now(UTC)
    run.updated_at = datetime.now(UTC)
    _append_run_log(run, "Worker 已认领执行单，正在验签并物化凭据")
    await store.commit()

    source_connection: StreamingSqlConnection | None = None
    target_connection: StreamingSqlConnection | None = None
    close_source = False
    try:
        # ------------------------------- 2) 内存物化凭据（绝不打日志/落盘）
        secrets = await _materialize_secrets(context, tenant_id, (source_ds, target_ds))
        source_password = secrets.get("SECRET_SOURCE_PASSWORD")
        target_password = secrets.get("SECRET_TARGET_PASSWORD")
        try:
            materialized_hocon = materialize_hocon_secrets(
                str(_attr(version, "hocon_content") or ""),
                secrets,
            )
        finally:
            # 物化文本只在本函数栈内可见；凭据字典立即从局部作用域擦除引用。
            secrets = {}

        mode = await context.client.detect_mode()
        target_connection = _open_datasource_connection(
            context.connection_factory,
            target_ds,
            password=target_password,
        )
        if mode is ExecutionMode.EMBEDDED:
            source_connection = _open_datasource_connection(
                context.connection_factory,
                source_ds,
                password=source_password,
            )
            close_source = True
        source_password = None
        target_password = None
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 —— STARTING 之后任何异常统一落 FAILED_ENGINE 并记账
        return await _finalize_engine_failure(
            context,
            run=run,
            quality=quality,
            supervision=supervision,
            target_connection=target_connection,
            plan=plan,
            error=_sanitize_error(exc),
            operator_id=operator_id,
            artifact_sha256=artifact_sha256,
        )

    try:
        supervisor = RuntimeSupervisor(supervision, job_canceller=context.client)
        batch_metrics: list[BatchMetricsSnapshot] = []

        async def on_metrics(snapshot: BatchMetricsSnapshot) -> None:
            if await _check_aborted(context, run_id):
                raise SeaTunnelJobCanceledError("运行已被人工紧急中断")
            await _wait_if_paused(context, run, run_id)
            batch_metrics.append(snapshot)
            _apply_metrics(run, snapshot)
            run.updated_at = datetime.now(UTC)
            throughput = (
                snapshot.read_rows / snapshot.elapsed_seconds
                if snapshot.elapsed_seconds > 0
                else 0.0
            )
            _append_run_log(
                run,
                f"批次完成：读取 {snapshot.read_rows} 行，有效 {snapshot.valid_write_rows}，"
                f"错误 {snapshot.error_redirect_rows}，吞吐 {throughput:.1f} rows/s",
            )
            await store.flush()
            await _publish_metrics(context, run_id, snapshot)

        # ------------------------------------ 3) RUNNING_SHADOW
        run.status = ExecutionStatusEnum.RUNNING_SHADOW
        run.updated_at = datetime.now(UTC)
        await store.commit()
        await _append_ledger(
            context,
            tenant_id=tenant_id,
            actor_id=operator_id,
            event_type=EXECUTION_STARTED,
            artifact_hash=artifact_sha256,
            payload={
                "execution_run_id": str(run_id),
                "preparation_id": str(_as_uuid(_attr(run, "preparation_id"))),
                "pipeline_version_id": str(_as_uuid(_attr(run, "pipeline_version_id"))),
                "capability_jti": claims.jti,
                "operator_id": str(operator_id),
                "target_table": plan.target_table,
                "shadow_table": plan.shadow_table,
                "error_table": plan.error_table,
                "execution_mode": mode.value,
                "batch_size": context.batch_size,
            },
        )
        await store.commit()

        try:
            result = await context.client.execute(
                plan=plan,
                quality=quality,
                source_connection=source_connection,
                target_connection=target_connection,
                hocon_text=materialized_hocon if mode is ExecutionMode.ZETA_REST else None,
                secrets=None,
                on_metrics=on_metrics,
                supervisor=supervisor,
                batch_size=context.batch_size,
            )
        except HardAbortSignal as signal:
            return await _finalize_hard_abort(
                context,
                run=run,
                plan=plan,
                quality=quality,
                supervision=supervision,
                target_connection=target_connection,
                signal=signal,
                operator_id=operator_id,
                artifact_sha256=artifact_sha256,
            )
        except SeaTunnelJobCanceledError as exc:
            if await _check_aborted(context, run_id):
                latest = await store.get_execution_run(run_id, for_update=True)
                target_run = latest or run
                return _outcome(
                    run_id=run_id,
                    run=target_run,
                    metrics=None,
                    mode=mode.value,
                    quality_report_written=bool(
                        await store.get_quality_report(run_id) is not None
                    ),
                    swap_executed=False,
                    ledger_hash=None,
                    engine_job_id=_attr(target_run, "engine_job_id"),
                    error="MANUAL_ABORT_BY_OPERATOR",
                )
            return await _finalize_engine_failure(
                context,
                run=run,
                quality=quality,
                supervision=supervision,
                target_connection=target_connection,
                plan=plan,
                error=_sanitize_error(exc),
                operator_id=operator_id,
                artifact_sha256=artifact_sha256,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 —— 引擎侧异常统一落 FAILED_ENGINE
            return await _finalize_engine_failure(
                context,
                run=run,
                quality=quality,
                supervision=supervision,
                target_connection=target_connection,
                plan=plan,
                error=_sanitize_error(exc),
                operator_id=operator_id,
                artifact_sha256=artifact_sha256,
            )

        if result.status is not JobExecutionStatus.FINISHED:
            return await _finalize_engine_failure(
                context,
                run=run,
                quality=quality,
                supervision=supervision,
                target_connection=target_connection,
                plan=plan,
                error=(
                    f"SeaTunnelJobStatusInvalid: job_id={result.job_id} "
                    f"status={result.status.value}"
                ),
                operator_id=operator_id,
                artifact_sha256=artifact_sha256,
            )

        # T4-03：进入 VERIFYING_QUALITY 前加行锁重查 status 与控制键
        if await _check_aborted(context, run_id):
            latest = await store.get_execution_run(run_id, for_update=True)
            target_run = latest or run
            return _outcome(
                run_id=run_id,
                run=target_run,
                metrics=result.metrics,
                mode=result.mode.value,
                quality_report_written=bool(
                    await store.get_quality_report(run_id) is not None
                ),
                swap_executed=False,
                ledger_hash=None,
                engine_job_id=result.job_id,
                error="MANUAL_ABORT_BY_OPERATOR",
            )

        run.engine_job_id = result.job_id
        _append_run_log(run, f"引擎作业已提交：job_id={result.job_id}")
        _apply_metrics(run, result.metrics)

        # ------------------------------------ 4) VERIFYING_QUALITY
        run.status = ExecutionStatusEnum.VERIFYING_QUALITY
        run.updated_at = datetime.now(UTC)
        await store.commit()

        max_rejection_rate = min(
            float(quality.max_rejection_rate),
            float(supervision.max_rejection_rate),
        )
        if result.metrics.read_rows > 0 and result.metrics.rejection_rate > max_rejection_rate:
            breach = BudgetBreach(
                breach_type=BreachType.REJECTION_RATE,
                metric_name="rejection_rate",
                observed_value=float(result.metrics.rejection_rate),
                threshold_limit=max_rejection_rate,
                message_zh=(
                    f"最终质量拒绝率 {result.metrics.rejection_rate:.2%} 超过阈值 "
                    f"{max_rejection_rate:.2%}，禁止原子 Swap"
                ),
            )
            signal = HardAbortSignal(
                breach=breach,
                snapshot=result.metrics,
                job_id=result.job_id,
                cancel_issued=False,
            )
            return await _finalize_hard_abort(
                context,
                run=run,
                plan=plan,
                quality=quality,
                supervision=supervision,
                target_connection=target_connection,
                signal=signal,
                operator_id=operator_id,
                artifact_sha256=artifact_sha256,
            )

        error_distribution, error_samples = await _collect_error_statistics(
            target_connection=target_connection,
            plan=plan,
            quality=quality,
            supervision=supervision,
        )
        should_swap = _enum_value(getattr(plan, "write_mode", "SHADOW_ATOMIC_SWAP")) == (
            "SHADOW_ATOMIC_SWAP"
        )
        report = _build_quality_report(
            run_id=run_id,
            metrics=result.metrics,
            swap_executed=should_swap,
            distribution=error_distribution,
            samples=error_samples,
        )
        await store.add_quality_report(report)

        # ------------------------------------ 5) SWAPPING_ATOMIC (仅 SHADOW_ATOMIC_SWAP)
        if result.status is not JobExecutionStatus.FINISHED:
            raise ExecutionWorkflowError(
                "EXECUTION_JOB_NOT_FINISHED",
                f"作业终态非 FINISHED（{result.status.value}），禁止原子 Swap",
            )
        # T4-03：进入 SWAPPING_ATOMIC 前加行锁重查 status 与控制键，已中断严禁 Swap
        if await _check_aborted(context, run_id):
            report.swap_executed = False
            await store.commit()
            latest = await store.get_execution_run(run_id, for_update=True)
            target_run = latest or run
            return _outcome(
                run_id=run_id,
                run=target_run,
                metrics=result.metrics,
                mode=result.mode.value,
                quality_report_written=True,
                swap_executed=False,
                ledger_hash=None,
                engine_job_id=result.job_id,
                error="MANUAL_ABORT_BY_OPERATOR",
            )

        if should_swap:
            run.status = ExecutionStatusEnum.SWAPPING_ATOMIC
            run.updated_at = datetime.now(UTC)
            await store.commit()

            executor = AtomicSwapExecutor(target_connection)
            try:
                swap_report: AtomicSwapReport = await executor.execute_atomic_swap(
                    plan.target_table,
                    plan.shadow_table,
                )
            except Exception as exc:  # noqa: BLE001 —— 原子切换失败必须落 FAILED_ENGINE
                report.swap_executed = False
                return await _finalize_engine_failure(
                    context,
                    run=run,
                    quality=quality,
                    supervision=supervision,
                    target_connection=target_connection,
                    plan=plan,
                    error=_sanitize_error(exc),
                    operator_id=operator_id,
                    artifact_sha256=artifact_sha256,
                )

            run.status = ExecutionStatusEnum.SUCCEEDED
            run.finished_at = datetime.now(UTC)
            run.updated_at = run.finished_at
            ledger_entry = await _append_ledger(
                context,
                tenant_id=tenant_id,
                actor_id=operator_id,
                event_type=ATOMIC_SWAP_PUBLISHED,
                artifact_hash=artifact_sha256,
                payload={
                    "execution_run_id": str(run_id),
                    "engine_job_id": result.job_id,
                    "execution_mode": result.mode.value,
                    "target_table": plan.target_table,
                    "shadow_table": plan.shadow_table,
                    "error_table": plan.error_table,
                    "published_rows": swap_report.published_rows,
                    "replaced_rows": swap_report.replaced_rows,
                    "post_swap_target_rows": swap_report.post_swap_target_rows,
                    "swap_strategy": swap_report.strategy.value,
                    "duration_ms": round(swap_report.duration_ms, 3),
                    "total_read_rows": result.metrics.read_rows,
                    "valid_write_rows": result.metrics.valid_write_rows,
                    "error_redirect_rows": result.metrics.error_redirect_rows,
                    "rejection_rate": result.metrics.rejection_rate,
                    "swap_executed": True,
                },
            )
            await store.commit()
            return _outcome(
                run_id=run_id,
                run=run,
                metrics=result.metrics,
                mode=result.mode.value,
                quality_report_written=True,
                swap_executed=True,
                ledger_hash=ledger_entry,
                engine_job_id=result.job_id,
            )

        # T4-06：APPEND 等非 SHADOW_ATOMIC_SWAP 模式不触发原子 Swap
        run.status = ExecutionStatusEnum.SUCCEEDED
        run.finished_at = datetime.now(UTC)
        run.updated_at = run.finished_at
        _append_run_log(run, f"写入模式为 {plan.write_mode}，跳过原子 Swap 并直接完成")
        ledger_entry = await _append_ledger(
            context,
            tenant_id=tenant_id,
            actor_id=operator_id,
            event_type=ATOMIC_SWAP_PUBLISHED,
            artifact_hash=artifact_sha256,
            payload={
                "execution_run_id": str(run_id),
                "engine_job_id": result.job_id,
                "execution_mode": result.mode.value,
                "target_table": plan.target_table,
                "shadow_table": plan.shadow_table,
                "error_table": plan.error_table,
                "write_mode": _enum_value(plan.write_mode),
                "total_read_rows": result.metrics.read_rows,
                "valid_write_rows": result.metrics.valid_write_rows,
                "error_redirect_rows": result.metrics.error_redirect_rows,
                "rejection_rate": result.metrics.rejection_rate,
                "swap_executed": False,
            },
        )
        await store.commit()
        return _outcome(
            run_id=run_id,
            run=run,
            metrics=result.metrics,
            mode=result.mode.value,
            quality_report_written=True,
            swap_executed=False,
            ledger_hash=ledger_entry,
            engine_job_id=result.job_id,
        )
    finally:
        if close_source and source_connection is not None:
            await source_connection.close()
        if target_connection is not None:
            await target_connection.close()


async def _finalize_hard_abort(
    context: WorkerContext,
    *,
    run: Any,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    target_connection: StreamingSqlConnection,
    signal: HardAbortSignal,
    operator_id: uuid.UUID,
    artifact_sha256: str,
) -> ExecutionOutcome:
    """监督硬中断收尾：状态、质量报告、根因诊断与账本必须一次性落库。"""
    run_id = _as_uuid(_attr(run, "id"))
    run.status = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    run.engine_job_id = signal.job_id or _attr(run, "engine_job_id")
    run.finished_at = datetime.now(UTC)
    run.updated_at = run.finished_at
    _apply_metrics(run, signal.snapshot)

    diagnosis = await _diagnose(
        target_connection=target_connection,
        plan=plan,
        quality=quality,
        supervision=supervision,
        signal=signal,
        metrics=signal.snapshot,
    )
    should_enrich = diagnosis is not None and _has_rca_diagnosis_model()
    if should_enrich and diagnosis is not None:
        diagnosis = diagnosis.model_copy(update={"ai_analysis_status": "PENDING"})
    run.root_cause_diagnosis_json = diagnosis.to_json_dict() if diagnosis is not None else None

    report = _build_quality_report(
        run_id=run_id,
        metrics=signal.snapshot,
        swap_executed=False,
        diagnosis=diagnosis,
    )
    await context.store.add_quality_report(report)

    tenant_id = _as_uuid(_attr(run, "tenant_id"))
    ledger_entry = await _append_ledger(
        context,
        tenant_id=tenant_id,
        actor_id=operator_id,
        event_type=EXECUTION_ABORTED_BY_SUPERVISOR,
        artifact_hash=artifact_sha256,
        payload={
            "execution_run_id": str(run_id),
            "engine_job_id": signal.job_id,
            "breach_type": signal.breach_type,
            "observed_value": signal.observed_value,
            "threshold_limit": signal.threshold_limit,
            "cancel_issued": signal.cancel_issued,
            "rejection_rate": signal.snapshot.rejection_rate,
            "read_rows": signal.snapshot.read_rows,
            "error_redirect_rows": signal.snapshot.error_redirect_rows,
            "dominant_error_code": (
                diagnosis.dominant_error_code if diagnosis is not None else None
            ),
            "swap_executed": False,
            "abort_source": "RUNTIME_SUPERVISOR",
        },
    )
    await context.store.commit()
    if should_enrich:
        await _dispatch_rca_enrichment(
            context,
            run_id=run_id,
            tenant_id=tenant_id,
        )
    logger.warning(
        "execution_aborted_by_supervisor run_id=%s breach=%s",
        run_id,
        signal.breach_type,
    )
    return _outcome(
        run_id=run_id,
        run=run,
        metrics=signal.snapshot,
        mode=None,
        quality_report_written=True,
        swap_executed=False,
        ledger_hash=ledger_entry,
        engine_job_id=signal.job_id,
        error=signal.breach_type,
    )


async def _finalize_engine_failure(
    context: WorkerContext,
    *,
    run: Any,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    target_connection: StreamingSqlConnection | None,
    error: str,
    operator_id: uuid.UUID,
    artifact_sha256: str,
) -> ExecutionOutcome:
    """引擎异常收尾：``FAILED_ENGINE`` + 诊断 + 账本（不执行原子 Swap）。"""
    run_id = _as_uuid(_attr(run, "id"))
    run.status = ExecutionStatusEnum.FAILED_ENGINE
    run.finished_at = datetime.now(UTC)
    run.updated_at = run.finished_at

    diagnosis = (
        await _diagnose(
            target_connection=target_connection,
            plan=plan,
            quality=quality,
            supervision=supervision,
            signal=None,
            metrics=None,
            engine_error=error,
        )
        if target_connection is not None
        else None
    )
    should_enrich = diagnosis is not None and _has_rca_diagnosis_model()
    if should_enrich and diagnosis is not None:
        diagnosis = diagnosis.model_copy(update={"ai_analysis_status": "PENDING"})
    run.root_cause_diagnosis_json = diagnosis.to_json_dict() if diagnosis is not None else None

    tenant_id = _as_uuid(_attr(run, "tenant_id"))
    ledger_entry = await _append_ledger(
        context,
        tenant_id=tenant_id,
        actor_id=operator_id,
        event_type=EXECUTION_FAILED_ENGINE,
        artifact_hash=artifact_sha256,
        payload={
            "execution_run_id": str(run_id),
            "engine_error": error,
            "error_table": plan.error_table,
            "swap_executed": False,
        },
    )
    await context.store.commit()
    if should_enrich:
        await _dispatch_rca_enrichment(
            context,
            run_id=run_id,
            tenant_id=tenant_id,
        )
    logger.error("execution_failed_engine run_id=%s", run_id)
    return _outcome(
        run_id=run_id,
        run=run,
        metrics=None,
        mode=None,
        quality_report_written=False,
        swap_executed=False,
        ledger_hash=ledger_entry,
        engine_job_id=_attr(run, "engine_job_id"),
        error=error,
    )


# ---------------------------------------------------------------------------
# 受管回滚
# ---------------------------------------------------------------------------
async def rollback_execution_workflow(
    run_id: uuid.UUID,
    operator_id: uuid.UUID,
    capability_token_str: str,
    *,
    context: WorkerContext,
) -> ExecutionOutcome:
    """验签后执行受管回滚：清理影子表未发布脏数据，正式表内容指纹必须不变。"""
    store = context.store
    run = await store.get_execution_run(run_id, for_update=True)
    if run is None:
        raise ExecutionWorkflowError("EXECUTION_RUN_NOT_FOUND", f"运行实例不存在：{run_id}")

    version = await store.get_pipeline_version(_as_uuid(_attr(run, "pipeline_version_id")))
    if version is None:
        raise ExecutionWorkflowError("PIPELINE_VERSION_NOT_FOUND", "冻结制品不存在")
    pipeline = await store.get_pipeline(_as_uuid(_attr(version, "pipeline_id")))
    if pipeline is None:
        raise ExecutionWorkflowError("PIPELINE_NOT_FOUND", "流水线不存在")
    target_ds = await store.get_datasource(_as_uuid(_attr(pipeline, "target_ds_id")))
    if target_ds is None:
        raise ExecutionWorkflowError("DATASOURCE_NOT_FOUND", "目标端数据源不存在")

    artifact_sha256 = str(_attr(version, "version_sha256"))
    claims = context.verifier.verify(
        capability_token_str,
        expected_tool=HARNESS_TOOL_ROLLBACK,
        expected_artifact_sha256=artifact_sha256,
        expected_tenant_id=_as_uuid(_attr(run, "tenant_id")),
        expected_preparation_id=_as_uuid(_attr(run, "preparation_id")),
    )
    if claims.sub != str(operator_id):
        raise ExecutionWorkflowError(
            "CAPABILITY_OPERATOR_MISMATCH",
            "Capability Token 的签发对象与本次回滚操作员不一致",
        )
    if claims.scope.get("execution_run_id") != str(run_id):
        raise CapabilityClaimMismatchError(
            "Token scope.execution_run_id 与当前运行实例不一致",
        )

    current = _require_status(
        run,
        ROLLBACKABLE_STATUSES,
        code="EXECUTION_NOT_ROLLBACKABLE",
    )
    replay_guard = context.replay_guard or ReplayGuard()
    try:
        await replay_guard.consume_once(
            store,
            context.control_redis,
            jti=claims.jti,
            run_id=run_id,
        )
    except CapabilityReplayAttackError:
        await store.rollback()
        await _append_ledger(
            context,
            tenant_id=_as_uuid(_attr(run, "tenant_id")),
            actor_id=operator_id,
            event_type=SECURITY_REPLAY_BLOCKED,
            artifact_hash=artifact_sha256,
            payload={
                "execution_run_id": str(run_id),
                "capability_jti": claims.jti,
                "tool": HARNESS_TOOL_ROLLBACK,
                "operator_id": str(operator_id),
                "reason": "回滚 Capability Token 重放被 ReplayGuard 拦截",
            },
        )
        await store.commit()
        raise
    plan, _quality, _supervision = _load_contracts(version)

    run.status = ExecutionStatusEnum.ROLLING_BACK
    run.updated_at = datetime.now(UTC)
    await store.commit()

    target_connection: StreamingSqlConnection | None = None
    try:
        target_connection = _open_datasource_connection(
            context.connection_factory,
            target_ds,
        )
        executor = AtomicSwapExecutor(target_connection)
        rollback_report: ManagedRollbackReport = await executor.execute_managed_rollback(
            plan.target_table,
            plan.shadow_table,
        )
    except Exception as exc:
        run.status = current
        run.updated_at = datetime.now(UTC)
        _append_run_log(
            run,
            f"受管回滚执行失败，已回退至 {current.value}：{_sanitize_error(exc)}",
            "ERROR",
        )
        await store.commit()
        raise
    finally:
        if target_connection is not None:
            await target_connection.close()

    run.status = ExecutionStatusEnum.ROLLED_BACK
    run.finished_at = datetime.now(UTC)
    run.updated_at = run.finished_at
    ledger_entry = await _append_ledger(
        context,
        tenant_id=_as_uuid(_attr(run, "tenant_id")),
        actor_id=operator_id,
        event_type=MANAGED_ROLLBACK_COMPLETED,
        artifact_hash=artifact_sha256,
        payload={
            "execution_run_id": str(run_id),
            "previous_status": current.value,
            "target_table": plan.target_table,
            "shadow_table": plan.shadow_table,
            "cleaned_shadow_rows": rollback_report.cleaned_shadow_rows,
            "shadow_rows_before": rollback_report.shadow_rows_before,
            "shadow_rows_after": rollback_report.shadow_rows_after,
            "target_rows_before": rollback_report.target_rows_before,
            "target_rows_after": rollback_report.target_rows_after,
            "target_intact": rollback_report.target_intact,
            "capability_jti": claims.jti,
            "operator_id": str(operator_id),
        },
    )
    await store.commit()
    return _outcome(
        run_id=run_id,
        run=run,
        metrics=None,
        mode=None,
        quality_report_written=False,
        swap_executed=False,
        ledger_hash=ledger_entry,
        engine_job_id=_attr(run, "engine_job_id"),
        details={
            "cleaned_shadow_rows": rollback_report.cleaned_shadow_rows,
            "shadow_rows_before": rollback_report.shadow_rows_before,
            "shadow_rows_after": rollback_report.shadow_rows_after,
            "target_rows_before": rollback_report.target_rows_before,
            "target_rows_after": rollback_report.target_rows_after,
            "target_intact": rollback_report.target_intact,
            "capability_jti": claims.jti,
        },
    )


# ---------------------------------------------------------------------------
# 人工紧急中断
# ---------------------------------------------------------------------------
async def abort_execution_workflow(
    run_id: uuid.UUID,
    *,
    operator_id: uuid.UUID,
    tenant_id: uuid.UUID,
    reason: str,
    context: WorkerContext,
) -> ExecutionOutcome:
    """``OPERATOR`` 人工紧急中断：取消真实引擎作业并落硬中断证据。"""
    store = context.store
    run = await store.get_execution_run(run_id, for_update=True)
    if run is None or _as_uuid(_attr(run, "tenant_id")) != tenant_id:
        raise ExecutionWorkflowError("EXECUTION_RUN_NOT_FOUND", f"运行实例不存在：{run_id}")
    current = _require_status(
        run,
        ABORTABLE_STATUSES,
        code="EXECUTION_NOT_ABORTABLE",
    )
    version = await store.get_pipeline_version(_as_uuid(_attr(run, "pipeline_version_id")))
    if version is None:
        raise ExecutionWorkflowError("PIPELINE_VERSION_NOT_FOUND", "冻结制品不存在")
    pipeline = await store.get_pipeline(_as_uuid(_attr(version, "pipeline_id")))
    if pipeline is None:
        raise ExecutionWorkflowError("PIPELINE_NOT_FOUND", "流水线不存在")
    target_ds = await store.get_datasource(_as_uuid(_attr(pipeline, "target_ds_id")))
    if target_ds is None:
        raise ExecutionWorkflowError("DATASOURCE_NOT_FOUND", "目标端数据源不存在")

    plan, quality, supervision = _load_contracts(version)
    artifact_sha256 = str(_attr(version, "version_sha256"))

    # T4-03：写入跨进程 Redis 控制键 etl:run:{run_id}:control = "abort" (EX 86400)
    if context.control_redis is not None:
        try:
            await context.control_redis.set(f"etl:run:{run_id}:control", "abort", ex=86400)
        except Exception as exc:  # noqa: BLE001 —— 控制旁路失败不得阻止状态落库
            logger.warning(
                "manual_abort_redis_control_failed run_id=%s error=%s",
                run_id,
                type(exc).__name__,
            )

    engine_job_id = _attr(run, "engine_job_id")
    cancel_issued = False
    if isinstance(engine_job_id, str) and engine_job_id:
        try:
            cancel_issued = bool(await context.client.cancel_job(engine_job_id))
        except Exception as exc:  # noqa: BLE001 —— 取消失败不得阻止状态落库
            logger.warning(
                "manual_abort_cancel_failed run_id=%s error=%s",
                run_id,
                type(exc).__name__,
            )

    snapshot = _snapshot_from_run(run)
    run.status = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    run.finished_at = datetime.now(UTC)
    run.updated_at = run.finished_at
    run.rejection_rate = _as_decimal(snapshot.rejection_rate)
    run.amplification_ratio = _as_decimal(snapshot.amplification_ratio)

    diagnosis = None
    target_connection = context.connection_factory(target_ds)
    try:
        diagnosis = await _diagnose(
            target_connection=target_connection,
            plan=plan,
            quality=quality,
            supervision=supervision,
            signal=None,
            metrics=snapshot,
            engine_error=f"MANUAL_ABORT_BY_OPERATOR: {reason}",
        )
    finally:
        await target_connection.close()
    run.root_cause_diagnosis_json = diagnosis.to_json_dict() if diagnosis is not None else None

    report = _build_quality_report(
        run_id=run_id,
        metrics=snapshot,
        swap_executed=False,
        diagnosis=diagnosis,
    )
    await store.add_quality_report(report)

    ledger_entry = await _append_ledger(
        context,
        tenant_id=tenant_id,
        actor_id=operator_id,
        event_type=EXECUTION_ABORTED_BY_SUPERVISOR,
        artifact_hash=artifact_sha256,
        payload={
            "execution_run_id": str(run_id),
            "previous_status": current.value,
            "engine_job_id": engine_job_id,
            "cancel_issued": cancel_issued,
            "abort_source": "MANUAL_OPERATOR_ABORT",
            "reason": reason[:512],
            "swap_executed": False,
        },
    )
    await store.commit()
    return _outcome(
        run_id=run_id,
        run=run,
        metrics=snapshot,
        mode=None,
        quality_report_written=True,
        swap_executed=False,
        ledger_hash=ledger_entry,
        engine_job_id=engine_job_id,
        error="MANUAL_ABORT_BY_OPERATOR",
    )


def _has_rca_diagnosis_model(settings: Settings | None = None) -> bool:
    """检查是否配置了可用的 ``RCA_DIAGNOSIS`` LLM 模型（``DETERMINISTIC`` 返回 ``False``）。"""
    resolved = settings or get_settings()
    try:
        config = LlmProviderConfig.from_settings(resolved)
    except LlmConfigurationError as exc:
        logger.warning("rca_llm_configuration_invalid error=%s", exc.code)
        return False
    return config.provider != "DETERMINISTIC"


async def _dispatch_rca_enrichment(
    context: WorkerContext,
    *,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
) -> bool:
    """在事务提交之后派发异步 RCA 任务；派发异常绝不阻断或回滚主状态落库。"""
    if context.rca_dispatcher is not None:
        try:
            outcome = context.rca_dispatcher(run_id, tenant_id)
            if inspect.isawaitable(outcome):
                await outcome
            return True
        except Exception as exc:  # noqa: BLE001 - 异步增强派发失败不得影响已提交收尾
            logger.warning(
                "rca_enrichment_dispatch_failed run_id=%s error=%s",
                run_id,
                type(exc).__name__,
            )
            return False

    try:
        from app.worker.celery_app import celery_app
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "rca_enrichment_celery_import_failed run_id=%s error=%s",
            run_id,
            type(exc).__name__,
        )
        return False

    if celery_app is None:
        logger.warning(
            "rca_enrichment_dispatch_skipped reason=celery_unavailable run_id=%s",
            run_id,
        )
        return False

    try:
        send_task = celery_app.send_task
        is_patched = "send_task" in vars(celery_app) or (
            getattr(send_task, "__qualname__", "") != "Celery.send_task"
        )
        if is_patched:
            send_task(
                ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
                args=[str(run_id), str(tenant_id)],
                queue=AI_TASK_QUEUE,
            )
            return True

        with celery_app.connection_for_write(connect_timeout=1) as conn:
            conn.ensure_connection(max_retries=0)
            send_task(
                ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
                args=[str(run_id), str(tenant_id)],
                queue=AI_TASK_QUEUE,
                connection=conn,
                retry=False,
                ignore_result=True,
            )
        return True
    except Exception as exc:  # noqa: BLE001 - Broker 不可用时仅告警，不回滚状态
        logger.warning(
            "rca_enrichment_dispatch_failed run_id=%s error=%s",
            run_id,
            type(exc).__name__,
        )
        return False


async def _write_diagnosis_columns(
    store: ExecutionStore,
    *,
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    diagnosis: RootCauseDiagnosis,
) -> bool:
    """列级回写诊断 JSON（仅更新 ``root_cause_diagnosis_json`` 与 ``updated_at``）。"""
    payload = diagnosis.to_json_dict()
    now = datetime.now(UTC)
    updater = getattr(store, "update_root_cause_diagnosis", None)
    if callable(updater):
        return bool(await updater(run_id, tenant_id, payload, updated_at=now))

    run = await store.get_execution_run(run_id)
    if run is None or _as_uuid(_attr(run, "tenant_id")) != tenant_id:
        return False
    run.root_cause_diagnosis_json = payload
    run.updated_at = now
    return True


async def enrich_root_cause_diagnosis_workflow(
    run_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    store: ExecutionStore,
    llm_router: LlmRouter | None = None,
    settings: Settings | None = None,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """异步只读根因诊断工作流：校验状态 -> 只读 Plan -> 专家推理 -> 列级回写。"""
    run = await store.get_execution_run(run_id)
    if run is None:
        return {
            "run_id": str(run_id),
            "ai_analysis_status": "SKIPPED",
            "ai_enhanced": False,
            "reason": "EXECUTION_RUN_NOT_FOUND",
            "updated": False,
        }
    if _as_uuid(_attr(run, "tenant_id")) != tenant_id:
        return {
            "run_id": str(run_id),
            "ai_analysis_status": "SKIPPED",
            "ai_enhanced": False,
            "reason": "TENANT_MISMATCH",
            "updated": False,
        }
    raw_diagnosis = _attr(run, "root_cause_diagnosis_json")
    if not isinstance(raw_diagnosis, Mapping) or not raw_diagnosis:
        return {
            "run_id": str(run_id),
            "ai_analysis_status": "SKIPPED",
            "ai_enhanced": False,
            "reason": "DIAGNOSIS_EMPTY",
            "updated": False,
        }
    try:
        diagnosis = RootCauseDiagnosis.model_validate(dict(raw_diagnosis))
    except (ValidationError, TypeError, ValueError):
        return {
            "run_id": str(run_id),
            "ai_analysis_status": "SKIPPED",
            "ai_enhanced": False,
            "reason": "DIAGNOSIS_INVALID",
            "updated": False,
        }

    resolved_settings = settings or get_settings()
    owns_router = llm_router is None
    router = llm_router
    if router is None:
        try:
            router = create_llm_router_from_settings(resolved_settings)
        except LlmConfigurationError as exc:
            logger.warning(
                "rca_enrichment_router_unavailable run_id=%s error=%s",
                run_id,
                exc.code,
            )
            router = LlmRouter()

    try:
        client = router.client_for(SpecialistRole.RCA_DIAGNOSIS)
        if client is None:
            updated = False
            if diagnosis.ai_analysis_status == "PENDING":
                skipped = diagnosis.model_copy(
                    update={"ai_analysis_status": "SKIPPED", "ai_enhanced": False}
                )
                updated = await _write_diagnosis_columns(
                    store,
                    run_id=run_id,
                    tenant_id=tenant_id,
                    diagnosis=skipped,
                )
                if updated:
                    await store.commit()
            return {
                "run_id": str(run_id),
                "ai_analysis_status": "SKIPPED",
                "ai_enhanced": False,
                "reason": "LLM_UNAVAILABLE",
                "updated": updated,
            }

        version = await store.get_pipeline_version(_as_uuid(_attr(run, "pipeline_version_id")))
        etl_plan_json = dict(_attr(version, "etl_plan_json") or {}) if version is not None else {}

        effective_timeout = (
            float(timeout_seconds)
            if timeout_seconds is not None
            else min(float(resolved_settings.etl_llm_timeout_seconds), DEFAULT_RCA_TIMEOUT_SECONDS)
        )
        specialist = RcaDiagnosisSpecialist(
            llm_client=client,
            timeout_seconds=effective_timeout,
        )
        try:
            updated_diagnosis = await specialist.enrich(
                diagnosis,
                etl_plan_json=etl_plan_json,
            )
        except Exception as exc:  # noqa: BLE001 - 超时/格式错误静默降级为 FAILED
            logger.warning(
                "rca_enrichment_failed run_id=%s error=%s",
                run_id,
                type(exc).__name__,
            )
            updated_diagnosis = mark_rca_failed(diagnosis)

        updated = await _write_diagnosis_columns(
            store,
            run_id=run_id,
            tenant_id=tenant_id,
            diagnosis=updated_diagnosis,
        )
        if updated:
            await store.commit()
        return {
            "run_id": str(run_id),
            "ai_analysis_status": updated_diagnosis.ai_analysis_status,
            "ai_enhanced": updated_diagnosis.ai_enhanced,
            "updated": updated,
        }
    finally:
        if owns_router and router is not None:
            await router.aclose()


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
async def _materialize_secrets(
    context: WorkerContext,
    tenant_id: uuid.UUID,
    datasources: Sequence[Any],
) -> dict[str, str]:
    """在受控上下文中解析源端 / 目标端口令，返回 ``{占位符: 明文}``（仅内存）。"""
    resolved: list[str] = []
    for datasource in datasources:
        secret_ref_id = _attr(datasource, "secret_ref_id")
        if secret_ref_id is None:
            raise ExecutionWorkflowError(
                "EXECUTION_SECRET_REFERENCE_MISSING",
                "数据源缺少受管凭据引用，禁止在无凭据的情况下启动作业",
            )
        reference = await context.store.get_secret_reference(_as_uuid(secret_ref_id))
        if reference is None:
            raise ExecutionWorkflowError(
                "EXECUTION_SECRET_REFERENCE_MISSING",
                "受管凭据引用不存在",
            )
        secret_uri = _attr(reference, "secret_uri")
        if not isinstance(secret_uri, str) or not secret_uri.strip():
            raise ExecutionWorkflowError(
                "EXECUTION_SECRET_REFERENCE_MISSING",
                "受管凭据引用缺少 secret_uri",
            )
        try:
            with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
                resolved.append(
                    await context.secret_provider.resolve_secret_for_worker_only(
                        secret_uri,
                        tenant_id,
                    )
                )
        except SecretProviderError as exc:
            raise ExecutionWorkflowError(
                "EXECUTION_SECRET_RESOLUTION_FAILED",
                f"受管凭据解析失败：{type(exc).__name__}",
            ) from exc
    if len(resolved) != 2:  # pragma: no cover - 调用方固定传入源端 + 目标端
        raise ExecutionWorkflowError(
            "EXECUTION_SECRET_RESOLUTION_FAILED",
            "源端与目标端凭据必须成对解析",
        )
    return {
        "SECRET_SOURCE_PASSWORD": resolved[0],
        "SECRET_TARGET_PASSWORD": resolved[1],
    }


def _apply_metrics(run: Any, snapshot: BatchMetricsSnapshot) -> None:
    run.read_rows = int(snapshot.read_rows)
    run.valid_write_rows = int(snapshot.valid_write_rows)
    run.error_redirect_rows = int(snapshot.error_redirect_rows)
    run.write_bytes = int(snapshot.write_bytes)
    run.rejection_rate = _as_decimal(snapshot.rejection_rate)
    run.amplification_ratio = _as_decimal(snapshot.amplification_ratio)
    if snapshot.elapsed_seconds > 0:
        run.avg_throughput_rps = _as_decimal(snapshot.read_rows / snapshot.elapsed_seconds)


def _snapshot_from_run(run: Any) -> BatchMetricsSnapshot:
    """由 ``execution_runs`` 的已落库指标重构快照（人工中断路径使用）。"""
    read_rows = int(_attr(run, "read_rows", 0) or 0)
    valid_rows = int(_attr(run, "valid_write_rows", 0) or 0)
    error_rows = int(_attr(run, "error_redirect_rows", 0) or 0)
    rejection = _attr(run, "rejection_rate", None)
    amplification = _attr(run, "amplification_ratio", None)
    started = _attr(run, "started_at", None)
    elapsed = 0.0
    if isinstance(started, datetime):
        elapsed = max((datetime.now(UTC) - _aware(started)).total_seconds(), 0.0)
    return BatchMetricsSnapshot(
        read_rows=read_rows,
        valid_write_rows=valid_rows,
        error_redirect_rows=error_rows,
        write_bytes=int(_attr(run, "write_bytes", 0) or 0),
        elapsed_seconds=elapsed,
        rejection_rate=(
            float(rejection)
            if rejection is not None
            else (0.0 if read_rows == 0 else error_rows / read_rows)
        ),
        amplification_ratio=float(amplification) if amplification is not None else 0.0,
    )


def _append_run_log(run: Any, message: str, level: str = "INFO") -> None:
    """把运维日志追加到 execution_runs.log_tail（最多 200 条，脱敏由调用方保证）。"""

    logs = list(getattr(run, "log_tail", None) or [])
    logs.append(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": level,
            "message": message[:2000],
        }
    )
    run.log_tail = logs[-200:]


async def _check_aborted(
    context: WorkerContext,
    run_id: uuid.UUID,
) -> bool:
    """检查跨进程 Redis 控制键 ``etl:run:{run_id}:control`` 及数据库 ``run.status``。"""
    redis = context.control_redis
    if redis is not None:
        try:
            control = await redis.get(f"etl:run:{run_id}:control")
        except Exception:  # noqa: BLE001 - 控制旁路失败不得中断状态检查
            control = None
        if isinstance(control, bytes):
            control = control.decode("utf-8", errors="ignore")
        if str(control or "").lower() == "abort":
            return True

    latest_run = await context.store.get_execution_run(run_id, for_update=True)
    if (
        latest_run is not None
        and _enum_value(_attr(latest_run, "status"))
        == ExecutionStatusEnum.ABORTED_BY_SUPERVISOR.value
    ):
        return True
    return False


async def _wait_if_paused(
    context: WorkerContext,
    run: Any,
    run_id: uuid.UUID,
) -> None:
    """批次边界检查暂停控制；没有 Redis 控制通道时直接返回。"""

    redis = context.control_redis
    if redis is None:
        return
    key = f"etl:run:{run_id}:control"
    try:
        control = await redis.get(key)
    except Exception:  # noqa: BLE001 - 控制旁路失败不得中断执行
        return
    if isinstance(control, bytes):
        control = control.decode("utf-8", errors="ignore")
    if str(control or "").lower() != "pause":
        return

    run.paused = True
    _append_run_log(run, "操作员请求暂停，已在当前批次边界暂停", "WARNING")
    await context.store.flush()
    while True:
        await asyncio.sleep(0.5)
        try:
            control = await redis.get(key)
        except Exception:  # noqa: BLE001
            break
        if isinstance(control, bytes):
            control = control.decode("utf-8", errors="ignore")
        if str(control or "").lower() != "pause":
            break
    run.paused = False
    _append_run_log(run, "暂停解除，继续执行", "INFO")
    await context.store.flush()


def _build_quality_report(
    *,
    run_id: uuid.UUID,
    metrics: BatchMetricsSnapshot,
    swap_executed: bool,
    diagnosis: Any | None = None,
    distribution: Mapping[str, int] | None = None,
    samples: Sequence[Mapping[str, Any]] | None = None,
) -> QualityReport:
    """构造 ``quality_reports`` 记录（错误码分布 / 脱敏样本来自真实错误表聚合）。"""
    resolved_distribution: dict[str, Any] = dict(distribution or {})
    resolved_samples: list[dict[str, Any]] = [dict(item) for item in (samples or ())]
    if diagnosis is not None and not resolved_distribution:
        resolved_distribution = dict(getattr(diagnosis, "error_code_distribution", {}) or {})
    if diagnosis is not None and not resolved_samples:
        resolved_samples = [
            dict(item) for item in (getattr(diagnosis, "sample_corrupted_values_masked", []) or ())
        ]
    return QualityReport(
        id=uuid.uuid4(),
        execution_run_id=run_id,
        total_read_rows=int(metrics.read_rows),
        valid_rows=int(metrics.valid_write_rows),
        error_rows=int(metrics.error_redirect_rows),
        rejection_rate=_as_decimal(metrics.rejection_rate) or Decimal("0"),
        error_code_distribution=resolved_distribution,
        violated_samples_masked=resolved_samples,
        swap_executed=bool(swap_executed),
        created_at=datetime.now(UTC),
    )


async def _collect_error_statistics(
    *,
    target_connection: StreamingSqlConnection,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """聚合错误分流表的真实错误码分布与脱敏样本（供 ``QualityReport`` 落库）。"""
    diagnoser = RootCauseDiagnoser(
        error_connection=target_connection,
        quality_contract=quality,
        supervision_contract=supervision,
    )
    try:
        return await diagnoser.collect_error_statistics(
            target_table=plan.target_table,
            error_table=plan.error_table,
        )
    except Exception as exc:  # noqa: BLE001 —— 统计失败不得阻断原子发布
        logger.warning("quality_error_statistics_failed error=%s", type(exc).__name__)
        return {}, []


async def _diagnose(
    *,
    target_connection: StreamingSqlConnection,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    signal: HardAbortSignal | None,
    metrics: BatchMetricsSnapshot | None,
    engine_error: str | None = None,
) -> Any | None:
    """生成可解释根因诊断；诊断失败绝不影响主状态迁移。"""
    diagnoser = RootCauseDiagnoser(
        error_connection=target_connection,
        quality_contract=quality,
        supervision_contract=supervision,
    )
    try:
        return await diagnoser.diagnose(
            target_table=plan.target_table,
            breach=signal,
            metrics=metrics,
            engine_error=engine_error,
            error_table=plan.error_table,
        )
    except (TypeError, ValueError):
        raise
    except Exception as exc:  # noqa: BLE001 —— 诊断是增强信息，不能阻断状态机
        logger.warning("root_cause_diagnosis_failed error=%s", type(exc).__name__)
        return None


async def _append_ledger(
    context: WorkerContext,
    *,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    event_type: str,
    artifact_hash: str,
    payload: Mapping[str, Any],
) -> str:
    entry = await context.ledger.append_event(
        context.store,
        tenant_id,
        actor_id,
        event_type,
        artifact_hash,
        payload,
        timestamp=datetime.now(UTC),
    )
    return str(_attr(entry, "current_hash"))


async def _publish_metrics(
    context: WorkerContext,
    run_id: uuid.UUID,
    snapshot: BatchMetricsSnapshot,
) -> None:
    """把实时指标写入 Redis（``etl:run:{run_id}:metrics``）；失败不影响执行。"""
    if context.metrics_sink is None:
        return
    try:
        await context.metrics_sink(run_id, snapshot)
    except Exception as exc:  # noqa: BLE001 —— 实时指标是旁路
        logger.warning("redis_metrics_publish_failed error=%s", type(exc).__name__)


def _outcome(
    *,
    run_id: uuid.UUID,
    run: Any,
    metrics: BatchMetricsSnapshot | None,
    mode: str | None,
    quality_report_written: bool,
    swap_executed: bool,
    ledger_hash: str | None,
    engine_job_id: str | None,
    error: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> ExecutionOutcome:
    snapshot = metrics or _snapshot_from_run(run)
    return ExecutionOutcome(
        run_id=run_id,
        status=ExecutionStatusEnum(_enum_value(_attr(run, "status"))),
        engine_job_id=engine_job_id,
        read_rows=snapshot.read_rows,
        valid_write_rows=snapshot.valid_write_rows,
        error_redirect_rows=snapshot.error_redirect_rows,
        write_bytes=snapshot.write_bytes,
        rejection_rate=snapshot.rejection_rate,
        amplification_ratio=snapshot.amplification_ratio,
        quality_report_written=quality_report_written,
        swap_executed=swap_executed,
        ledger_hash=ledger_hash,
        execution_mode=mode,
        error=error,
        details=dict(details or {}) or None,
    )


# ---------------------------------------------------------------------------
# 默认运行时装配（Celery / API 共用）
# ---------------------------------------------------------------------------
def build_key_manager(settings: Settings) -> Ed25519KeyManager:
    """构造进程内 Ed25519 密钥管理器（签发/验签/账本必须使用同一对密钥）。"""
    return Ed25519KeyManager(
        private_key_pem=settings.ed25519_private_key_pem,
        public_key_pem=settings.ed25519_public_key_pem,
        key_id=settings.ed25519_key_id,
    )


def build_redis_metrics_sink(
    redis: Any,
) -> Callable[[uuid.UUID, BatchMetricsSnapshot], Awaitable[None]]:
    """构造 Redis 实时指标写入器（最新快照 ``HSET`` + 时间序列 ``RPUSH/LTRIM``）。

    双写目的：
    - ``etl:run:{run_id}:metrics``（Hash）：运行中心读取**最新**累计指标；
    - ``etl:run:{run_id}:series``（List）：运行中心吞吐曲线的**真实历史采样**
      （最多保留 ``_REDIS_METRICS_SERIES_MAX_POINTS`` 点，TTL 1 小时）。

    两者都只是旁路缓存；Redis 故障由调用方 ``_publish_metrics`` 吞掉并降级。
    """

    async def sink(run_id: uuid.UUID, snapshot: BatchMetricsSnapshot) -> None:
        key = redis_metrics_snapshot_key(run_id)
        await redis.hset(key, mapping=snapshot.to_dict())
        await redis.expire(key, _REDIS_METRICS_TTL_SECONDS)
        await _append_metrics_series(redis, run_id, snapshot)

    return sink


async def _append_metrics_series(
    redis: Any,
    run_id: uuid.UUID,
    snapshot: BatchMetricsSnapshot,
) -> None:
    """追加一个微批采样点到 Redis List（失败的序列旁路不得影响主链路）。"""
    payload = dict(snapshot.to_dict())
    payload["avg_throughput_rps"] = (
        snapshot.read_rows / snapshot.elapsed_seconds if snapshot.elapsed_seconds > 0 else 0.0
    )
    payload["recorded_at"] = datetime.now(UTC).isoformat()
    series_key = redis_metrics_series_key(run_id)
    try:
        await redis.rpush(
            series_key,
            json.dumps(payload, ensure_ascii=False, sort_keys=True),
        )
        await redis.ltrim(series_key, -_REDIS_METRICS_SERIES_MAX_POINTS, -1)
        await redis.expire(series_key, REDIS_METRICS_SERIES_TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001 —— 序列旁路缓存
        logger.warning("redis_metrics_series_append_failed error=%s", type(exc).__name__)


def _open_datasource_connection(
    connection_factory: Callable[..., StreamingSqlConnection],
    datasource: Any,
    *,
    password: str | None = None,
) -> StreamingSqlConnection:
    """调用 ``connection_factory``，兼容仅接受单参数的测试工厂与支持内存 ``password`` 的生产工厂。"""
    try:
        params = inspect.signature(connection_factory).parameters
    except (TypeError, ValueError):
        params = {}
    if "password" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return connection_factory(datasource, password=password)
    return connection_factory(datasource)


def build_datasource_connection_factory(
    settings: Settings,
) -> Callable[..., StreamingSqlConnection]:
    """按数据源类型构造真实的数据面连接（嵌入式回退模式使用）。

    - ``POSTGRESQL`` / ``DORIS``：使用 ``extra_params['dsn']`` 或目标端控制台 DSN；
    - SQLite 仿真库：使用 ``extra_params['sqlite_path']``；
    - 其它（MySQL 等）：嵌入式 Runner 不支持 JDBC-over-MySQL，必须走 Zeta REST。
    """

    def factory(datasource: Any, *, password: str | None = None) -> StreamingSqlConnection:
        extra = dict(_attr(datasource, "extra_params", {}) or {})
        sqlite_path = extra.get("sqlite_path")
        if isinstance(sqlite_path, str) and sqlite_path.strip():
            return resolve_connection(sqlite_path.strip())
        dsn = extra.get("dsn")
        ds_type = _enum_value(_attr(datasource, "ds_type"))
        if isinstance(dsn, str) and dsn.strip():
            return resolve_connection(dsn.strip())
        if ds_type in {
            DataSourceTypeEnum.POSTGRESQL.value,
            DataSourceTypeEnum.DORIS.value,
        }:
            return resolve_connection(
                _postgres_dsn_from_settings(datasource, settings, password=password)
            )
        raise ExecutionWorkflowError(
            "EMBEDDED_DATASOURCE_UNSUPPORTED",
            f"嵌入式 Runner 不支持 {ds_type} 数据源：请启动 SeaTunnel Zeta 容器",
        )

    return factory


def _postgres_dsn_from_settings(
    datasource: Any,
    settings: Settings,
    *,
    password: str | None = None,
) -> str:
    """由数据源元数据拼装 PostgreSQL DSN；口令仅消费 ``_materialize_secrets`` 内存值（禁用 extra_params 明文旁路）。"""
    host = str(_attr(datasource, "host", "") or "localhost")
    port = int(_attr(datasource, "port", 0) or 5432)
    database = str(_attr(datasource, "database_name", "") or "postgres")
    username = str(_attr(datasource, "username", "") or "postgres")
    target = settings.target_database_url
    if target and f":{port}/" in target and database in target:
        # 与配置中一致的目标端仿真库：直接复用控制面已校验过的 DSN。
        return target.replace("postgresql+asyncpg://", "postgresql://", 1)
    credential = f"{username}:{password}@" if password else f"{username}@"
    return f"postgresql://{credential}{host}:{port}/{database}"


def _open_redis_client(settings: Settings) -> Any | None:
    """按配置构造 Async Redis 客户端（实时指标旁路）；依赖缺失时返回 ``None``。"""
    try:
        from redis.asyncio import Redis  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover - 生产环境必然安装 redis
        logger.warning("redis_client_unavailable：实时指标将只写入 execution_runs")
        return None
    try:
        return Redis.from_url(settings.redis_url, decode_responses=True)
    except Exception as exc:  # noqa: BLE001 - 指标旁路不得阻断执行
        logger.warning("redis_client_init_failed error=%s", type(exc).__name__)
        return None


@asynccontextmanager
async def build_default_context(
    settings: Settings | None = None,
    *,
    redis: Any | None = None,
) -> Any:
    """装配生产 WorkerContext（请求级/任务级 AsyncSession + 真实 Provider/Client）。

    ``redis`` 未注入时按配置自动建立连接（用于 ``etl:run:{run_id}:metrics`` 实时指标），
    连接失败只会失去指标旁路，绝不会阻断数据面执行。
    """
    resolved = settings or get_settings()
    factory = get_session_factory()
    resolved_redis = redis if redis is not None else _open_redis_client(resolved)
    owns_redis = redis is None and resolved_redis is not None
    async with factory() as session:
        key_manager = build_key_manager(resolved)
        provider = create_secret_provider(
            resolved,
            SqlAlchemySecretReferenceRepository(session),
        )
        client = SeaTunnelZetaClient(
            zeta_rest_url=resolved.seatunnel_rest_url,
            mode=resolved.seatunnel_execution_mode or None,
            request_timeout=resolved.seatunnel_request_timeout_seconds,
            poll_interval=resolved.seatunnel_poll_interval_seconds,
        )
        try:
            yield WorkerContext(
                store=SqlAlchemyExecutionStore(session),
                verifier=CapabilityVerifier(
                    key_manager,
                    ttl_seconds=resolved.capability_token_ttl_seconds,
                ),
                ledger=EvidenceLedgerService(key_manager),
                secret_provider=provider,
                connection_factory=build_datasource_connection_factory(resolved),
                client=client,
                batch_size=resolved.worker_batch_size,
                metrics_sink=(
                    build_redis_metrics_sink(resolved_redis) if resolved_redis is not None else None
                ),
                control_redis=resolved_redis,
                replay_guard=ReplayGuard(
                    redis_ttl_seconds=resolved.capability_replay_ttl_seconds,
                ),
            )
        finally:
            await client.aclose()
            await provider.aclose()
            if owns_redis and resolved_redis is not None:
                close = getattr(resolved_redis, "aclose", None)
                if callable(close):
                    await close()


async def _run_default(workflow: Callable[..., Awaitable[ExecutionOutcome]], *args: Any) -> Any:
    async with build_default_context() as context:
        return await workflow(*args, context=context)


def _run_celery_async(coroutine: Awaitable[Any]) -> Any:
    """Celery 同步任务统一驱动协程，并在任务结束时释放进程级 AsyncEngine。

    为什么必须释放：Celery 每个任务由 ``asyncio.run`` 新建事件循环，而进程级
    ``AsyncEngine`` 的连接池会把 asyncpg 连接绑定在**上一个**事件循环上；不释放
    时第二个任务复用旧连接会报 ``Event loop is closed`` /
    ``'NoneType' object has no attribute 'send'``，Outbox Relay 从第二次起全部失败。
    ``dispose_engine()`` 会清空单例，下一个任务重建引擎并绑定新循环。
    """

    async def _runner() -> Any:
        try:
            return await coroutine
        finally:
            await dispose_engine()

    return asyncio.run(_runner())


# ---------------------------------------------------------------------------
# Celery 同步入口（Celery 未安装时仍可直接调用，便于本地排查）
# ---------------------------------------------------------------------------
def outbox_relay_task(limit: int = 50) -> dict[str, Any]:
    """Celery 任务：投递一批 ``PENDING`` Outbox 事件。"""

    async def _runner() -> Any:
        async with build_default_context() as context:
            return await outbox_relay_workflow(context, limit=limit)

    report = _run_celery_async(_runner())
    return {
        "scanned": report.scanned,
        "dispatched": report.dispatched,
        "failed": report.failed,
        "dead_lettered": report.dead_lettered,
    }


def execute_pipeline_task(run_id: str, capability_token_str: str) -> dict[str, Any]:
    """Celery 任务：Verfied Worker 执行一次影子表作业。"""
    outcome = _run_celery_async(
        _run_default(
            execute_pipeline_workflow,
            uuid.UUID(str(run_id)),
            capability_token_str,
        )
    )
    return outcome.to_dict()


def rollback_execution_task(
    run_id: str,
    operator_id: str,
    capability_token_str: str,
) -> dict[str, Any]:
    """Celery 任务：执行受管回滚并清理影子表脏数据。"""
    outcome = _run_celery_async(
        _run_default(
            rollback_execution_workflow,
            uuid.UUID(str(run_id)),
            uuid.UUID(str(operator_id)),
            capability_token_str,
        )
    )
    return outcome.to_dict()


def abort_execution_task(
    run_id: str,
    operator_id: str,
    tenant_id: str,
    reason: str,
) -> dict[str, Any]:
    """Celery 任务：OPERATOR 人工紧急中断。"""

    async def _runner() -> Any:
        async with build_default_context() as context:
            return await abort_execution_workflow(
                uuid.UUID(str(run_id)),
                operator_id=uuid.UUID(str(operator_id)),
                tenant_id=uuid.UUID(str(tenant_id)),
                reason=reason,
                context=context,
            )

    return _run_celery_async(_runner()).to_dict()


def enrich_root_cause_diagnosis_task(run_id: str, tenant_id: str) -> dict[str, Any]:
    """Celery 任务：在独立 ``etl_agent_ai`` 队列异步执行只读根因诊断增强。"""

    async def _runner() -> dict[str, Any]:
        resolved = get_settings()
        factory = get_session_factory()
        async with factory() as session:
            return await enrich_root_cause_diagnosis_workflow(
                uuid.UUID(str(run_id)),
                uuid.UUID(str(tenant_id)),
                store=SqlAlchemyExecutionStore(session),
                settings=resolved,
            )

    return _run_celery_async(_runner())


#: 供 ``celery_app`` 注册的任务清单（名称 -> 可调用对象）。
CELERY_TASK_REGISTRY: Final[dict[str, Callable[..., Any]]] = {
    "app.worker.tasks.outbox_relay_task": outbox_relay_task,
    "app.worker.tasks.execute_pipeline_task": execute_pipeline_task,
    "app.worker.tasks.rollback_execution_task": rollback_execution_task,
    "app.worker.tasks.abort_execution_task": abort_execution_task,
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME: enrich_root_cause_diagnosis_task,
}
