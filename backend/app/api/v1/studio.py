"""Pipeline Studio API：会话编排、确定性门禁结果查询与不可变版本冻结。

端点（前缀 ``/api/v1/studio``）：

- ``POST /pipelines``：创建流水线与初始 ``ConversationSession``；
- ``POST /pipelines/{id}/chat``：发送自然语言需求，运行 LangGraph；缺参时返回
  ``INTERRUPTED_CLARIFICATION`` 与结构化表单；
- ``POST /pipelines/{id}/resume``：提交澄清回答或人工确认，从 Checkpoint 恢复；
- ``POST /pipelines/{id}/freeze-version``：门禁 PASSED 时按 1.3.2 公式计算 ``version_sha256``，
  写入不可变 ``pipeline_versions``，并在同一事务内向 ``evidence_ledger`` 追加
  ``ARTIFACT_VERSION_FROZEN`` 事件（链式哈希 + Ed25519 签名）；
- ``GET /pipelines/{id}/versions`` 与 ``GET /pipelines/{id}/versions/diff``：版本列表与差异。

安全约定：

- 所有端点按租户隔离（任何跨租户访问一律 404）；
- 冻结前会**重新执行**确定性门禁，禁止把非 PASSED 制品写入不可变表；
- 任何响应、异常与日志都不包含明文凭据；HOCON 中只有 ``${SECRET_*}`` 占位符。

说明：T4.1 将提供完整的 ``EvidenceLedgerService``；本模块先以内置的真实链式哈希 +
Ed25519 写入适配器满足 T3.4 的冻结闭环，后续可通过同一接口切换。
"""

from __future__ import annotations

import inspect
import logging
import uuid
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.crypto_canonical import Ed25519KeyManager
from app.core.database import get_db, get_session_factory
from app.core.redis_client import get_redis_client
from app.core.security import UserContext, get_current_user, require_roles
from app.harness.evidence_ledger import (
    EvidenceLedgerService,
    LedgerStore,
    build_ledger_block,
    get_evidence_ledger_service,
    get_ledger_key_manager,
)
from app.langgraph_agent.graph import (
    GraphConfigurationError,
    GraphRuntime,
    build_postgres_graph,
)
from app.langgraph_agent.llm_provider import LlmRouter, SpecialistRole
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateSeverity,
)
from app.langgraph_agent.state import EtlGraphState, build_initial_state
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import (
    ConversationRoleEnum,
    ConversationWorkflowStatusEnum,
    GateStatusEnum,
    PipelineStatusEnum,
    RoleEnum,
)
from app.models.harness import EvidenceLedger
from app.models.pipeline import (
    ConversationMessage,
    ConversationSession,
    Pipeline,
    PipelineVersion,
)
from app.schemas.etl_plan import EtlPlan, QualityContract, RuntimeSupervisionContract
from app.schemas.studio import (
    ChatRequest,
    ChatResponse,
    ClarificationRequestView,
    ConversationSessionResponse,
    CreatePipelineResponse,
    FreezeVersionRequest,
    FreezeVersionResponse,
    GateIssueView,
    GateReportView,
    PipelineCreateRequest,
    PipelineVersionDetailResponse,
    PipelineVersionListResponse,
    PipelineVersionSummary,
    ResumeRequest,
    StudioPipelineResponse,
    VersionDiffResponse,
    build_dag,
    build_schema_mapping_snapshot,
    compute_pipeline_version_sha256,
    diff_hocon,
    diff_quality_contracts,
    diff_schema_mappings,
)
from app.services.studio_events import (
    InMemoryStudioEventBus,
    RedisStreamStudioEventBus,
    StudioEventBus,
    format_sse_event,
    service_stage_for_node,
)

__all__ = [
    "ARTIFACT_VERSION_FROZEN",
    "LangGraphRunner",
    "SqlAlchemyStudioStore",
    "StudioGraphRunner",
    "StudioService",
    "StudioServiceFactory",
    "StudioStore",
    "build_frozen_ledger_entry",
    "get_graph_runner",
    "get_ledger_key_manager",
    "get_studio_event_bus",
    "get_studio_service",
    "get_studio_stream_factory",
    "get_studio_store",
    "router",
]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/studio", tags=["studio"])

ARTIFACT_VERSION_FROZEN = "ARTIFACT_VERSION_FROZEN"
_GATE_FAILED_STATUS = ConversationWorkflowStatusEnum.GATE_FAILED.value
_COMPLETED_STATUS = ConversationWorkflowStatusEnum.COMPLETED.value
_MAX_MESSAGE_LENGTH = 4000

#: LangGraph 顶层节点名（含注册名与函数名两种形态，兼容 partial 包装）。
_GRAPH_NODE_NAMES = frozenset(
    {
        "intent_recall",
        "intent_recall_node",
        "intent_parser",
        "intent_parser_node",
        "plan_generator",
        "plan_generator_node",
        "deterministic_gate",
        "deterministic_gate_node",
        "auto_repair",
        "auto_repair_node",
        "human_review",
        "human_review_node",
    }
)

#: SSE 心跳间隔（秒）；与 Redis ``XREAD BLOCK`` 保持同值。
_STUDIO_EVENT_BLOCK_SECONDS = 15
_STUDIO_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------
def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> str:
    if hasattr(value, "value"):
        return str(value.value)
    return str(value)


def _http_error(status_code: int, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=code)


def _profile_snapshot(profile: Any) -> dict[str, Any]:
    """把 ``MetadataProfile`` ORM 或字典快照统一转换为状态快照。"""
    schema_snapshot = _attr(profile, "schema_snapshot", {}) or {}
    if not isinstance(schema_snapshot, Mapping):
        schema_snapshot = {}
    columns = _attr(profile, "columns", None)
    if columns is None:
        columns = schema_snapshot.get("columns", [])
    primary_keys = _attr(profile, "primary_keys", None)
    if primary_keys is None:
        primary_keys = schema_snapshot.get("primary_keys", [])
    pii_columns = _attr(profile, "detected_pii_columns", None)
    if pii_columns is None:
        pii_columns = _attr(profile, "pii_columns", None)
    if pii_columns is None:
        pii_columns = schema_snapshot.get("detected_pii_columns", [])
    return {
        "table_name": str(_attr(profile, "table_name", "")),
        "columns": list(columns or []),
        "primary_keys": list(primary_keys or []),
        "detected_pii_columns": list(pii_columns or []),
        "approx_row_count": _attr(profile, "approx_row_count", None),
    }


def _target_profile_snapshot(
    profiles: Sequence[Any],
    message: str,
) -> dict[str, Any]:
    snapshots = [_profile_snapshot(profile) for profile in profiles]
    if not snapshots:
        raise _http_error(status.HTTP_409_CONFLICT, "TARGET_METADATA_PROFILE_MISSING")
    if len(snapshots) == 1:
        return snapshots[0]
    lowered = message.lower()
    matched = [
        snapshot
        for snapshot in snapshots
        if str(snapshot["table_name"]).lower() in lowered
        or str(snapshot["table_name"]).rsplit(".", 1)[-1].lower() in lowered
    ]
    if len(matched) == 1:
        return matched[0]
    raise _http_error(status.HTTP_409_CONFLICT, "TARGET_TABLE_AMBIGUOUS")


def _libpq_dsn(database_url: str) -> str:
    """把 SQLAlchemy URL 转换为 libpq DSN（供 AsyncPostgresSaver 使用）。"""
    if not isinstance(database_url, str) or not database_url.strip():
        raise GraphConfigurationError("POSTGRES_DSN_MISSING", "控制面数据库 URL 未配置")
    dsn = database_url.strip()
    for prefix in ("postgresql+asyncpg://", "postgresql+psycopg://", "postgresql+psycopg2://"):
        if dsn.startswith(prefix):
            return "postgresql://" + dsn[len(prefix) :]
    return dsn


def build_frozen_ledger_entry(
    *,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    artifact_hash: str,
    payload: Mapping[str, Any],
    seq_no: int,
    prev_hash: str,
    timestamp: datetime,
    key_manager: Ed25519KeyManager,
) -> dict[str, Any]:
    """兼容委托包装：直接复用 ``EvidenceLedgerService`` 的 ``build_ledger_block``。"""
    return build_ledger_block(
        tenant_id=tenant_id,
        actor_id=actor_id,
        event_type=ARTIFACT_VERSION_FROZEN,
        artifact_hash=artifact_hash,
        payload=payload,
        seq_no=seq_no,
        prev_hash=prev_hash,
        signing_key=key_manager,
        timestamp=timestamp,
    )


# ---------------------------------------------------------------------------
# 持久化端口与 SQLAlchemy 实现
# ---------------------------------------------------------------------------
class StudioStore(Protocol):
    """Studio 持久化端口；测试可注入等价内存实现，核心哈希/签名逻辑不在仓储中。"""

    async def create_pipeline(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        description: str | None,
        source_datasource_id: uuid.UUID,
        target_datasource_id: uuid.UUID,
        created_by: uuid.UUID,
        project_id: uuid.UUID | None = None,
    ) -> Any: ...

    async def get_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any | None: ...

    async def lock_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any | None: ...

    async def create_session(
        self,
        *,
        tenant_id: uuid.UUID,
        pipeline_id: uuid.UUID,
        thread_id: str,
        maker_id: uuid.UUID,
    ) -> Any: ...

    async def get_session(self, session_id: uuid.UUID, tenant_id: uuid.UUID) -> Any | None: ...

    async def get_latest_session(self, pipeline_id: uuid.UUID) -> Any | None: ...

    async def update_session(
        self,
        session_id: uuid.UUID,
        *,
        workflow_status: str,
        pending_clarification: Mapping[str, Any] | None,
    ) -> None: ...

    async def add_message(
        self,
        session_id: uuid.UUID,
        *,
        role: str,
        content: str,
        structured_payload: Mapping[str, Any] | None,
    ) -> None: ...

    async def list_profiles(self, datasource_id: uuid.UUID) -> list[Any]: ...

    async def get_datasource(
        self,
        datasource_id: uuid.UUID,
        tenant_id: uuid.UUID,
    ) -> Any | None: ...

    async def max_version_no(self, pipeline_id: uuid.UUID) -> int: ...

    async def find_version_by_sha256(self, version_sha256: str) -> Any | None: ...

    async def add_version(self, payload: Mapping[str, Any]) -> Any: ...

    async def get_version(self, version_id: uuid.UUID) -> Any | None: ...

    async def list_versions(self, pipeline_id: uuid.UUID) -> list[Any]: ...

    async def update_pipeline(
        self,
        pipeline_id: uuid.UUID,
        *,
        current_version_id: uuid.UUID | None = None,
        status: str | None = None,
    ) -> None: ...

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None: ...

    async def add_ledger_entry(self, payload: Mapping[str, Any]) -> Any: ...

    async def find_ledger_by_artifact(
        self,
        tenant_id: uuid.UUID,
        artifact_hash: str,
        event_type: str,
    ) -> Any | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SqlAlchemyStudioStore:
    """``StudioStore`` 的 SQLAlchemy 异步实现（请求级事务）。"""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    # ---------------------------------------------------------------- pipeline
    async def create_pipeline(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        description: str | None,
        source_datasource_id: uuid.UUID,
        target_datasource_id: uuid.UUID,
        created_by: uuid.UUID,
        project_id: uuid.UUID | None = None,
    ) -> Any:
        now = datetime.now(UTC)
        pipeline = Pipeline(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            project_id=project_id,
            name=name,
            description=description,
            source_ds_id=source_datasource_id,
            target_ds_id=target_datasource_id,
            current_version_id=None,
            created_by=created_by,
            status=PipelineStatusEnum.DRAFT,
            created_at=now,
            updated_at=now,
        )
        self._session.add(pipeline)
        await self._session.flush()
        return pipeline

    async def get_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any | None:
        result = await self._session.execute(
            select(Pipeline).where(
                Pipeline.id == pipeline_id,
                Pipeline.tenant_id == tenant_id,
            )
        )
        return result.scalar_one_or_none()

    async def lock_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any | None:
        result = await self._session.execute(
            select(Pipeline)
            .where(Pipeline.id == pipeline_id, Pipeline.tenant_id == tenant_id)
            .with_for_update()
        )
        return result.scalar_one_or_none()

    async def update_pipeline(
        self,
        pipeline_id: uuid.UUID,
        *,
        current_version_id: uuid.UUID | None = None,
        status: str | None = None,
    ) -> None:
        values: dict[str, Any] = {"updated_at": datetime.now(UTC)}
        if current_version_id is not None:
            values["current_version_id"] = current_version_id
        if status is not None:
            values["status"] = PipelineStatusEnum(status)
        await self._session.execute(
            update(Pipeline).where(Pipeline.id == pipeline_id).values(**values)
        )

    # ----------------------------------------------------------------- session
    async def create_session(
        self,
        *,
        tenant_id: uuid.UUID,
        pipeline_id: uuid.UUID,
        thread_id: str,
        maker_id: uuid.UUID,
    ) -> Any:
        now = datetime.now(UTC)
        session = ConversationSession(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            pipeline_id=pipeline_id,
            langgraph_thread_id=thread_id,
            maker_id=maker_id,
            workflow_status=ConversationWorkflowStatusEnum.RUNNING,
            pending_clarification=None,
            created_at=now,
            updated_at=now,
        )
        self._session.add(session)
        await self._session.flush()
        return session

    async def get_session(self, session_id: uuid.UUID, tenant_id: uuid.UUID) -> Any | None:
        result = await self._session.execute(
            select(ConversationSession).where(
                ConversationSession.id == session_id,
                ConversationSession.tenant_id == tenant_id,
            )
        )
        return result.scalar_one_or_none()

    async def get_latest_session(self, pipeline_id: uuid.UUID) -> Any | None:
        result = await self._session.execute(
            select(ConversationSession)
            .where(ConversationSession.pipeline_id == pipeline_id)
            .order_by(ConversationSession.updated_at.desc())
            .limit(1)
        )
        return result.scalar_one_or_none()

    async def update_session(
        self,
        session_id: uuid.UUID,
        *,
        workflow_status: str,
        pending_clarification: Mapping[str, Any] | None,
    ) -> None:
        await self._session.execute(
            update(ConversationSession)
            .where(ConversationSession.id == session_id)
            .values(
                workflow_status=ConversationWorkflowStatusEnum(workflow_status),
                pending_clarification=dict(pending_clarification)
                if pending_clarification
                else None,
                updated_at=datetime.now(UTC),
            )
        )

    async def add_message(
        self,
        session_id: uuid.UUID,
        *,
        role: str,
        content: str,
        structured_payload: Mapping[str, Any] | None,
    ) -> None:
        message = ConversationMessage(
            id=uuid.uuid4(),
            session_id=session_id,
            role=ConversationRoleEnum(role),
            content=content[:_MAX_MESSAGE_LENGTH],
            structured_payload=dict(structured_payload) if structured_payload else None,
            created_at=datetime.now(UTC),
        )
        self._session.add(message)
        await self._session.flush()

    # ---------------------------------------------------------------- metadata
    async def list_profiles(self, datasource_id: uuid.UUID) -> list[Any]:
        result = await self._session.execute(
            select(MetadataProfile)
            .where(MetadataProfile.datasource_id == datasource_id)
            .order_by(MetadataProfile.table_name.asc())
        )
        return list(result.scalars().all())

    async def get_datasource(
        self,
        datasource_id: uuid.UUID,
        tenant_id: uuid.UUID,
    ) -> Any | None:
        result = await self._session.execute(
            select(DataSource).where(
                DataSource.id == datasource_id,
                DataSource.tenant_id == tenant_id,
            )
        )
        return result.scalar_one_or_none()

    # ----------------------------------------------------------------- version
    async def max_version_no(self, pipeline_id: uuid.UUID) -> int:
        result = await self._session.execute(
            select(func.coalesce(func.max(PipelineVersion.version_no), 0)).where(
                PipelineVersion.pipeline_id == pipeline_id
            )
        )
        return int(result.scalar_one())

    async def find_version_by_sha256(self, version_sha256: str) -> Any | None:
        result = await self._session.execute(
            select(PipelineVersion).where(PipelineVersion.version_sha256 == version_sha256)
        )
        return result.scalar_one_or_none()

    async def add_version(self, payload: Mapping[str, Any]) -> Any:
        data = dict(payload)
        data.setdefault("created_at", datetime.now(UTC))
        version = PipelineVersion(**data)
        self._session.add(version)
        await self._session.flush()
        return version

    async def get_version(self, version_id: uuid.UUID) -> Any | None:
        result = await self._session.execute(
            select(PipelineVersion).where(PipelineVersion.id == version_id)
        )
        return result.scalar_one_or_none()

    async def list_versions(self, pipeline_id: uuid.UUID) -> list[Any]:
        result = await self._session.execute(
            select(PipelineVersion)
            .where(PipelineVersion.pipeline_id == pipeline_id)
            .order_by(PipelineVersion.version_no.desc())
        )
        return list(result.scalars().all())

    # ------------------------------------------------------------------ ledger
    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        stmt = (
            select(EvidenceLedger)
            .where(EvidenceLedger.tenant_id == tenant_id)
            .order_by(EvidenceLedger.seq_no.desc())
            .limit(1)
        )
        if for_update:
            stmt = stmt.with_for_update()
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def add_ledger_entry(self, payload: Mapping[str, Any]) -> Any:
        entry = EvidenceLedger(**dict(payload))
        self._session.add(entry)
        await self._session.flush()
        return entry

    async def find_ledger_by_artifact(
        self,
        tenant_id: uuid.UUID,
        artifact_hash: str,
        event_type: str,
    ) -> Any | None:
        result = await self._session.execute(
            select(EvidenceLedger)
            .where(
                EvidenceLedger.tenant_id == tenant_id,
                EvidenceLedger.artifact_hash == artifact_hash,
                EvidenceLedger.event_type == event_type,
            )
            .order_by(EvidenceLedger.seq_no.desc())
            .limit(1)
        )
        return result.scalar_one_or_none()

    async def commit(self) -> None:
        await self._session.commit()

    async def rollback(self) -> None:
        await self._session.rollback()


# ---------------------------------------------------------------------------
# LangGraph 运行器
# ---------------------------------------------------------------------------
class StudioGraphRunner(Protocol):
    """Chat/Resume/Freeze 使用的编排运行器端口。"""

    async def start(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]: ...

    async def resume(
        self,
        *,
        thread_id: str,
        resume_value: Mapping[str, Any],
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]: ...

    async def load_state(self, *, thread_id: str) -> Mapping[str, Any]: ...

    def astream_events(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> AsyncIterator[Mapping[str, Any]]: ...


class LangGraphRunner:
    """生产运行器：每次调用挂载 ``AsyncPostgresSaver`` 并编译状态机。"""

    def __init__(
        self,
        dsn: str,
        llm_client: Any | None = None,
        *,
        llm_router: LlmRouter | None = None,
    ) -> None:
        self._dsn = dsn
        self._llm_router = (
            llm_router
            if llm_router is not None
            else LlmRouter.from_single_client(llm_client)
        )
        self._llm_client = (
            llm_client
            if llm_client is not None
            else self._llm_router.client_for(SpecialistRole.PLAN_SYNTHESIS)
        )

    def _runtime(self, datasources: Mapping[str, Any]) -> GraphRuntime:
        mapping = {str(key): value for key, value in datasources.items()}
        return GraphRuntime(
            datasource_resolver=lambda datasource_id: mapping.get(datasource_id),
            llm_client=self._llm_client,
            llm_router=self._llm_router,
        )

    @staticmethod
    def _config(thread_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": thread_id}}

    async def start(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        async with build_postgres_graph(
            self._runtime(datasources),
            dsn=self._dsn,
        ) as graph:
            return await graph.ainvoke(state, self._config(thread_id))

    async def resume(
        self,
        *,
        thread_id: str,
        resume_value: Mapping[str, Any],
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        from langgraph.types import Command

        async with build_postgres_graph(
            self._runtime(datasources),
            dsn=self._dsn,
        ) as graph:
            return await graph.ainvoke(Command(resume=dict(resume_value)), self._config(thread_id))

    async def load_state(self, *, thread_id: str) -> Mapping[str, Any]:
        async with build_postgres_graph(
            GraphRuntime(datasource_resolver=lambda _: None),
            dsn=self._dsn,
        ) as graph:
            snapshot = await graph.aget_state(self._config(thread_id))
            values = dict(snapshot.values)
            interrupts = list(getattr(snapshot, "interrupts", ()) or ())
            if interrupts:
                values["__interrupt__"] = interrupts
            return values

    async def astream_events(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> AsyncIterator[Mapping[str, Any]]:
        """以 LangGraph 原生事件流运行图（节点 started/completed 实时可观测）。"""
        async with build_postgres_graph(
            self._runtime(datasources),
            dsn=self._dsn,
        ) as graph:
            async for event in graph.astream_events(
                state,
                self._config(thread_id),
                version="v2",
            ):
                yield event


def _resolve_llm_client_and_router(request: Request) -> tuple[Any | None, LlmRouter]:
    """优先从 ``app.state.llm_router`` 读取路由；仅注入 ``llm_client`` 时自动兼容包装。"""
    llm_router = getattr(request.app.state, "llm_router", None)
    llm_client = getattr(request.app.state, "llm_client", None)
    if isinstance(llm_router, LlmRouter):
        resolved_client = (
            llm_client
            if llm_client is not None
            else llm_router.client_for(SpecialistRole.PLAN_SYNTHESIS)
        )
        return resolved_client, llm_router
    return llm_client, LlmRouter.from_single_client(llm_client)


def get_graph_runner(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> StudioGraphRunner:
    """默认运行器依赖；测试可覆盖为内存 Checkpointer 实现。

    LLM 路由由应用 lifespan 统一创建/关闭，挂在 ``app.state.llm_router``；
    若仅注入旧的 ``app.state.llm_client`` 则自动包装为单客户端兼容路由。
    """
    llm_client, llm_router = _resolve_llm_client_and_router(request)
    return LangGraphRunner(
        _libpq_dsn(settings.control_database_url),
        llm_client=llm_client,
        llm_router=llm_router,
    )


# ---------------------------------------------------------------------------
# 服务层
# ---------------------------------------------------------------------------
class _StudioLedgerStoreAdapter:
    """将 ``StudioStore`` 适配为 ``LedgerStore``，兼容未声明 ``for_update`` 的测试桩。"""

    def __init__(self, store: StudioStore) -> None:
        self._store = store
        params = inspect.signature(store.latest_ledger_entry).parameters
        self._supports_for_update = "for_update" in params or any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()
        )

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        if self._supports_for_update:
            return await self._store.latest_ledger_entry(tenant_id, for_update=for_update)
        return await self._store.latest_ledger_entry(tenant_id)

    async def add_ledger_entry(self, entry: Mapping[str, Any]) -> Any:
        saved = await self._store.add_ledger_entry(entry)
        return saved if saved is not None else dict(entry)

    async def list_ledger_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> Sequence[Any]:
        reader = getattr(self._store, "list_ledger_entries", None)
        if callable(reader):
            return await reader(tenant_id, limit=limit, offset=offset)
        raise NotImplementedError("StudioStore does not implement list_ledger_entries")

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int:
        counter = getattr(self._store, "count_ledger_entries", None)
        if callable(counter):
            return int(await counter(tenant_id))
        raise NotImplementedError("StudioStore does not implement count_ledger_entries")


@dataclass(slots=True)
class _ChatContext:
    """一次 Chat 的准备工作（Pipeline / Session / 元数据 / 初始状态）。"""

    pipeline: Any
    session: Any
    datasources: dict[str, Any]
    state: EtlGraphState


@dataclass(slots=True)
class StudioService:
    """Studio 业务编排：持久化、LangGraph 运行、门禁复核与账本冻结。"""

    store: StudioStore
    runner: StudioGraphRunner
    key_manager: Ed25519KeyManager
    event_bus: StudioEventBus | None = None
    ledger_service: EvidenceLedgerService | None = None

    # --------------------------------------------------------------- pipeline
    async def create_pipeline(
        self,
        user: UserContext,
        payload: PipelineCreateRequest,
    ) -> CreatePipelineResponse:
        source = await self.store.get_datasource(payload.source_datasource_id, user.tenant_id)
        target = await self.store.get_datasource(payload.target_datasource_id, user.tenant_id)
        if source is None or target is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "DATASOURCE_NOT_FOUND")

        pipeline = await self.store.create_pipeline(
            tenant_id=user.tenant_id,
            name=payload.name,
            description=payload.description,
            source_datasource_id=payload.source_datasource_id,
            target_datasource_id=payload.target_datasource_id,
            created_by=user.user_id,
            project_id=user.project_id,
        )
        session = await self.store.create_session(
            tenant_id=user.tenant_id,
            pipeline_id=_attr(pipeline, "id"),
            thread_id=str(uuid.uuid4()),
            maker_id=user.user_id,
        )
        await self.store.commit()
        return CreatePipelineResponse(
            pipeline=_pipeline_response(pipeline),
            session=_session_response(session),
        )

    # ------------------------------------------------------------------- chat
    async def chat(
        self,
        pipeline_id: uuid.UUID,
        payload: ChatRequest,
        user: UserContext,
    ) -> ChatResponse:
        context = await self._prepare_chat(pipeline_id, payload, user)
        result = await self._run_graph(
            self.runner.start,
            thread_id=str(_attr(context.session, "langgraph_thread_id")),
            state=context.state,
            datasources=context.datasources,
        )
        response = _chat_response(context.pipeline, context.session, result)
        await self._persist_chat(context, payload, response)
        return response

    async def _prepare_chat(
        self,
        pipeline_id: uuid.UUID,
        payload: ChatRequest,
        user: UserContext,
    ) -> _ChatContext:
        pipeline = await self._require_pipeline(pipeline_id, user.tenant_id, user.project_id)
        session = await self.store.get_latest_session(pipeline_id)
        if session is None:
            session = await self.store.create_session(
                tenant_id=user.tenant_id,
                pipeline_id=pipeline_id,
                thread_id=str(uuid.uuid4()),
                maker_id=user.user_id,
            )
        source_snapshots, target_snapshot = await self._load_profiles(pipeline, payload.message)
        datasources = await self._load_datasources(pipeline, user.tenant_id)
        state = build_initial_state(
            thread_id=str(_attr(session, "langgraph_thread_id")),
            pipeline_id=str(pipeline_id),
            tenant_id=str(user.tenant_id),
            maker_id=str(user.user_id),
            user_request=payload.message,
            source_datasource_id=str(_attr(pipeline, "source_ds_id")),
            target_datasource_id=str(_attr(pipeline, "target_ds_id")),
            source_profile_snapshot=source_snapshots,
            target_profile_snapshot=target_snapshot,
            source_tables=[snapshot["table_name"] for snapshot in source_snapshots],
        )
        return _ChatContext(
            pipeline=pipeline,
            session=session,
            datasources=datasources,
            state=state,
        )

    async def _persist_chat(
        self,
        context: _ChatContext,
        payload: ChatRequest,
        response: ChatResponse,
    ) -> None:
        await self.store.add_message(
            _attr(context.session, "id"),
            role=ConversationRoleEnum.USER.value,
            content=payload.message,
            structured_payload=None,
        )
        await self._persist_session(context.session, response)
        await self.store.commit()

    # ------------------------------------------------------------- chat stream
    async def stream_chat(
        self,
        pipeline_id: uuid.UUID,
        payload: ChatRequest,
        user: UserContext,
    ) -> AsyncIterator[dict[str, Any]]:
        """运行 LangGraph 并逐事件产出 SSE 事件（不包含任何凭据/原始样本）。

        每个 LangGraph 节点开始/结束都会发布 ``node.started`` / ``node.completed``；
        澄清中断、门禁结果、候选制品与最终结果分别发布 ``clarification``、
        ``gate.completed``、``artifact.ready``、``run.completed``；异常发布
        ``run.failed``（只含稳定错误码）。
        """
        pipeline_key = str(pipeline_id)
        try:
            context = await self._prepare_chat(pipeline_id, payload, user)
        except HTTPException as exc:
            yield await self._emit(
                pipeline_key,
                "run.failed",
                status="failed",
                payload={
                    "error_code": str(exc.detail),
                    "http_status": exc.status_code,
                },
            )
            return
        except Exception as exc:  # noqa: BLE001 —— 只暴露稳定错误码
            logger.error("studio_stream_prepare_failed type=%s", type(exc).__name__)
            yield await self._emit(
                pipeline_key,
                "run.failed",
                status="failed",
                payload={"error_code": "GRAPH_EXECUTION_FAILED"},
            )
            return

        thread_id = str(_attr(context.session, "langgraph_thread_id"))
        try:
            yield await self._emit(
                pipeline_key,
                "node.started",
                node="prepare",
                status="started",
                payload={"stage": "profile"},
            )
            yield await self._emit(
                pipeline_key,
                "node.completed",
                node="prepare",
                status="completed",
                payload={"stage": "profile"},
            )

            streamer = getattr(self.runner, "astream_events", None)
            if callable(streamer):
                async for event in self._stream_graph_events(
                    pipeline_key,
                    streamer(
                        thread_id=thread_id,
                        state=context.state,
                        datasources=context.datasources,
                    ),
                ):
                    yield event
                result = await self._run_graph(
                    self.runner.load_state,
                    thread_id=thread_id,
                )
            else:  # pragma: no cover - 兼容测试注入的简化运行器
                result = await self._run_graph(
                    self.runner.start,
                    thread_id=thread_id,
                    state=context.state,
                    datasources=context.datasources,
                )

            response = _chat_response(context.pipeline, context.session, result)
            await self._persist_chat(context, payload, response)

            if response.clarification_request is not None:
                yield await self._emit(
                    pipeline_key,
                    "clarification",
                    status="interrupted",
                    payload=response.clarification_request.model_dump(mode="json"),
                )
            if response.candidate_etl_plan is not None or response.candidate_hocon:
                yield await self._emit(
                    pipeline_key,
                    "artifact.ready",
                    status=response.status.lower(),
                    payload={
                        "candidate_etl_plan": response.candidate_etl_plan,
                        "candidate_hocon": response.candidate_hocon,
                        "dag": response.dag.model_dump(mode="json")
                        if response.dag is not None
                        else None,
                        "gate_report": response.gate_report.model_dump(mode="json")
                        if response.gate_report is not None
                        else None,
                    },
                )
            yield await self._emit(
                pipeline_key,
                "run.completed",
                status=response.status,
                payload=response.model_dump(mode="json"),
            )
        except HTTPException as exc:
            await self._safe_rollback()
            yield await self._emit(
                pipeline_key,
                "run.failed",
                status="failed",
                payload={
                    "error_code": str(exc.detail),
                    "http_status": exc.status_code,
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("studio_stream_failed type=%s", type(exc).__name__)
            await self._safe_rollback()
            yield await self._emit(
                pipeline_key,
                "run.failed",
                status="failed",
                payload={"error_code": "GRAPH_EXECUTION_FAILED"},
            )

    async def _stream_graph_events(
        self,
        pipeline_key: str,
        source: AsyncIterator[Mapping[str, Any]],
    ) -> AsyncIterator[dict[str, Any]]:
        """把 LangGraph 原生事件流投影为 Studio 领域事件。"""
        async for raw in source:
            event_name = str(raw.get("event") or "")
            node_name = str(raw.get("name") or "")
            stage = service_stage_for_node(node_name)
            if event_name == "on_chain_start" and node_name in _GRAPH_NODE_NAMES:
                yield await self._emit(
                    pipeline_key,
                    "node.started",
                    node=node_name,
                    status="started",
                    payload={"stage": stage},
                )
            elif event_name == "on_chain_end" and node_name in _GRAPH_NODE_NAMES:
                yield await self._emit(
                    pipeline_key,
                    "node.completed",
                    node=node_name,
                    status="completed",
                    payload={"stage": stage},
                )
                if stage == "gate":
                    gate_event = _gate_event_from_node_output(raw)
                    if gate_event is not None:
                        yield await self._emit(
                            pipeline_key,
                            "gate.completed",
                            node=node_name,
                            status="passed" if gate_event["passed"] else "failed",
                            payload=gate_event,
                        )

    async def _emit(
        self,
        pipeline_id: str,
        event_type: str,
        *,
        node: str | None = None,
        status: str = "",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.event_bus is None:
            return {
                "event_id": "",
                "type": event_type,
                "node": node or "",
                "status": status,
                "payload": dict(payload or {}),
                "timestamp": datetime.now(UTC).isoformat(),
            }
        return await self.event_bus.publish(
            pipeline_id,
            event_type,
            node=node,
            status=status,
            payload=payload,
        )

    async def _safe_rollback(self) -> None:
        try:
            await self.store.rollback()
        except Exception as exc:  # noqa: BLE001
            logger.warning("studio_stream_rollback_failed type=%s", type(exc).__name__)

    # ----------------------------------------------------------------- resume
    async def resume(
        self,
        pipeline_id: uuid.UUID,
        payload: ResumeRequest,
        user: UserContext,
    ) -> ChatResponse:
        pipeline = await self._require_pipeline(pipeline_id, user.tenant_id, user.project_id)
        session = await self.store.get_latest_session(pipeline_id)
        if session is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "CONVERSATION_SESSION_NOT_FOUND")
        datasources = await self._load_datasources(pipeline, user.tenant_id)
        if payload.action is not None:
            resume_value: dict[str, Any] = {
                "action": payload.action,
                "fixes": dict(payload.answers),
            }
        else:
            resume_value = {"answers": dict(payload.answers)}
        result = await self._run_graph(
            self.runner.resume,
            thread_id=str(_attr(session, "langgraph_thread_id")),
            resume_value=resume_value,
            datasources=datasources,
        )
        response = _chat_response(pipeline, session, result)
        await self.store.add_message(
            _attr(session, "id"),
            role=ConversationRoleEnum.USER.value,
            content=f"resume action={payload.action or 'ANSWERS'}",
            structured_payload=dict(payload.answers) or None,
        )
        await self._persist_session(session, response)
        await self.store.commit()
        return response

    # ----------------------------------------------------------------- freeze
    async def freeze_version(
        self,
        pipeline_id: uuid.UUID,
        payload: FreezeVersionRequest,
        user: UserContext,
    ) -> FreezeVersionResponse:
        pipeline = await self._require_pipeline(pipeline_id, user.tenant_id, user.project_id)
        session = (
            await self.store.get_session(payload.session_id, user.tenant_id)
            if payload.session_id is not None
            else await self.store.get_latest_session(pipeline_id)
        )
        if session is None or str(_attr(session, "pipeline_id")) != str(pipeline_id):
            raise _http_error(status.HTTP_404_NOT_FOUND, "CONVERSATION_SESSION_NOT_FOUND")

        state = await self._run_graph(
            self.runner.load_state,
            thread_id=str(_attr(session, "langgraph_thread_id")),
        )
        if not state.get("gate_passed"):
            raise _http_error(status.HTTP_409_CONFLICT, "GATE_NOT_PASSED")

        plan, quality, supervision, hocon = _candidate_artifacts(state)
        source_snapshots = [
            snapshot
            for snapshot in (state.get("source_profile_snapshot") or [])
            if isinstance(snapshot, Mapping)
        ]
        target_snapshot = state.get("target_profile_snapshot")
        revalidation = DeterministicStaticGate.validate(
            plan,
            hocon,
            source_snapshots,
            target_snapshot if isinstance(target_snapshot, Mapping) else None,
            quality,
            intent_text=state.get("user_request"),
        )
        if not revalidation.passed:
            raise _http_error(status.HTTP_409_CONFLICT, "GATE_REVALIDATION_FAILED")

        schema_mapping = build_schema_mapping_snapshot(
            plan,
            source_snapshots,
            target_snapshot if isinstance(target_snapshot, Mapping) else None,
        )
        source_ds_id = uuid.UUID(str(_attr(pipeline, "source_ds_id")))
        target_ds_id = uuid.UUID(str(_attr(pipeline, "target_ds_id")))
        version_sha256 = compute_pipeline_version_sha256(
            plan=plan,
            quality=quality,
            supervision=supervision,
            hocon_text=hocon,
            schema_mapping=schema_mapping,
            source_datasource_id=source_ds_id,
            target_datasource_id=target_ds_id,
        )

        existing = await self.store.find_version_by_sha256(version_sha256)
        if existing is not None:
            return await self._existing_freeze_response(existing, pipeline, version_sha256)

        locked = await self.store.lock_pipeline(pipeline_id, user.tenant_id)
        if locked is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")
        version_no = await self.store.max_version_no(pipeline_id) + 1
        version_id = uuid.uuid4()
        ledger_payload = {
            "pipeline_id": str(pipeline_id),
            "pipeline_version_id": str(version_id),
            "version_no": version_no,
            "version_sha256": version_sha256,
            "gate_status": GateStatusEnum.PASSED.value,
            "gate_ast_digest": revalidation.ast_digest,
            "source_datasource_id": str(source_ds_id),
            "target_datasource_id": str(target_ds_id),
            "created_by": str(user.user_id),
        }
        version_record: dict[str, Any] = {
            "id": version_id,
            "pipeline_id": pipeline_id,
            "version_no": version_no,
            "version_sha256": version_sha256,
            "etl_plan_json": plan.model_dump(mode="json"),
            "hocon_content": hocon,
            "quality_contract_json": quality.model_dump(mode="json"),
            "supervision_contract_json": supervision.model_dump(mode="json"),
            "schema_mapping_json": schema_mapping,
            "gate_status": GateStatusEnum.PASSED,
            "gate_report_json": revalidation.model_dump(mode="json"),
            "created_by": user.user_id,
            "created_at": datetime.now(UTC),
        }
        ledger_service = self.ledger_service or EvidenceLedgerService(self.key_manager)
        ledger_store: LedgerStore = _StudioLedgerStoreAdapter(self.store)
        try:
            await self.store.add_version(version_record)
            ledger_entry = await ledger_service.append_event(
                ledger_store,
                user.tenant_id,
                user.user_id,
                ARTIFACT_VERSION_FROZEN,
                version_sha256,
                ledger_payload,
            )
            await self.store.update_pipeline(
                pipeline_id,
                current_version_id=version_id,
                status=PipelineStatusEnum.VERSION_FROZEN.value,
            )
            await self.store.commit()
        except IntegrityError:
            await self.store.rollback()
            existing = await self.store.find_version_by_sha256(version_sha256)
            if existing is not None:
                return await self._existing_freeze_response(
                    existing,
                    pipeline,
                    version_sha256,
                )
            raise _http_error(status.HTTP_409_CONFLICT, "VERSION_FREEZE_CONFLICT") from None
        except Exception:
            await self.store.rollback()
            raise

        return FreezeVersionResponse(
            pipeline_version_id=version_id,
            version_no=version_no,
            version_sha256=version_sha256,
            gate_status="PASSED",
            ledger_seq_no=int(_attr(ledger_entry, "seq_no")),
            ledger_hash=str(_attr(ledger_entry, "current_hash")),
        )

    async def _existing_freeze_response(
        self,
        version: Any,
        pipeline: Any,
        version_sha256: str,
    ) -> FreezeVersionResponse:
        if str(_attr(version, "pipeline_id")) != str(_attr(pipeline, "id")):
            raise _http_error(status.HTTP_409_CONFLICT, "VERSION_HASH_CONFLICT")
        ledger = await self.store.find_ledger_by_artifact(
            uuid.UUID(str(_attr(pipeline, "tenant_id"))),
            version_sha256,
            ARTIFACT_VERSION_FROZEN,
        )
        if ledger is None:
            raise _http_error(status.HTTP_409_CONFLICT, "LEDGER_BINDING_MISSING")
        return FreezeVersionResponse(
            pipeline_version_id=uuid.UUID(str(_attr(version, "id"))),
            version_no=int(_attr(version, "version_no")),
            version_sha256=version_sha256,
            gate_status="PASSED",
            ledger_seq_no=int(_attr(ledger, "seq_no")),
            ledger_hash=str(_attr(ledger, "current_hash")),
        )

    # ------------------------------------------------------------------ query
    async def list_versions(
        self,
        pipeline_id: uuid.UUID,
        user: UserContext,
    ) -> PipelineVersionListResponse:
        await self._require_pipeline(pipeline_id, user.tenant_id, user.project_id)
        versions = await self.store.list_versions(pipeline_id)
        items = [_version_summary(version) for version in versions]
        return PipelineVersionListResponse(items=items, total=len(items))

    async def get_version(
        self,
        pipeline_id: uuid.UUID,
        version_id: uuid.UUID,
        user: UserContext,
    ) -> PipelineVersionDetailResponse:
        await self._require_pipeline(pipeline_id, user.tenant_id, user.project_id)
        version = await self.store.get_version(version_id)
        if version is None or str(_attr(version, "pipeline_id")) != str(pipeline_id):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        summary = _version_summary(version)
        return PipelineVersionDetailResponse(
            **summary.model_dump(),
            etl_plan=dict(_attr(version, "etl_plan_json", {}) or {}),
            hocon_content=str(_attr(version, "hocon_content", "")),
            quality_contract=dict(_attr(version, "quality_contract_json", {}) or {}),
            supervision_contract=dict(_attr(version, "supervision_contract_json", {}) or {}),
            schema_mapping=dict(_attr(version, "schema_mapping_json", {}) or {}),
            gate_report=dict(_attr(version, "gate_report_json", {}) or {}),
        )

    async def diff_versions(
        self,
        pipeline_id: uuid.UUID,
        v1: uuid.UUID,
        v2: uuid.UUID,
        user: UserContext,
    ) -> VersionDiffResponse:
        await self._require_pipeline(pipeline_id, user.tenant_id, user.project_id)
        before = await self.store.get_version(v1)
        after = await self.store.get_version(v2)
        if (
            before is None
            or after is None
            or str(_attr(before, "pipeline_id")) != str(pipeline_id)
            or str(_attr(after, "pipeline_id")) != str(pipeline_id)
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        before_mapping = dict(_attr(before, "schema_mapping_json", {}) or {})
        after_mapping = dict(_attr(after, "schema_mapping_json", {}) or {})
        before_quality = dict(_attr(before, "quality_contract_json", {}) or {})
        after_quality = dict(_attr(after, "quality_contract_json", {}) or {})
        hocon_diff = diff_hocon(
            str(_attr(before, "hocon_content", "")),
            str(_attr(after, "hocon_content", "")),
        )
        return VersionDiffResponse(
            pipeline_id=pipeline_id,
            v1=_version_summary(before),
            v2=_version_summary(after),
            schema_mapping=diff_schema_mappings(before_mapping, after_mapping),
            quality_rules=diff_quality_contracts(before_quality, after_quality),
            hocon_diff=hocon_diff,
            hocon_identical=not hocon_diff,
        )

    # ---------------------------------------------------------------- internal
    async def _require_pipeline(
        self,
        pipeline_id: uuid.UUID,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID | None = None,
    ) -> Any:
        pipeline = await self.store.get_pipeline(pipeline_id, tenant_id)
        if pipeline is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")
        if project_id is not None and getattr(pipeline, "project_id", None) not in (
            None,
            project_id,
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")
        return pipeline

    async def _load_profiles(
        self,
        pipeline: Any,
        message: str,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        source_profiles = await self.store.list_profiles(_attr(pipeline, "source_ds_id"))
        target_profiles = await self.store.list_profiles(_attr(pipeline, "target_ds_id"))
        if not source_profiles:
            raise _http_error(status.HTTP_409_CONFLICT, "SOURCE_METADATA_PROFILE_MISSING")
        source_snapshots = [_profile_snapshot(profile) for profile in source_profiles]
        target_snapshot = _target_profile_snapshot(target_profiles, message)
        return source_snapshots, target_snapshot

    async def _load_datasources(
        self,
        pipeline: Any,
        tenant_id: uuid.UUID,
    ) -> dict[str, Any]:
        source = await self.store.get_datasource(_attr(pipeline, "source_ds_id"), tenant_id)
        target = await self.store.get_datasource(_attr(pipeline, "target_ds_id"), tenant_id)
        if source is None or target is None:
            raise _http_error(status.HTTP_409_CONFLICT, "DATASOURCE_NOT_FOUND")
        return {
            str(_attr(source, "id")): source,
            str(_attr(target, "id")): target,
        }

    async def _run_graph(self, method: Any, **kwargs: Any) -> Mapping[str, Any]:
        try:
            return await method(**kwargs)
        except GraphConfigurationError as exc:
            raise _http_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                exc.code,
            ) from exc
        except Exception as exc:  # noqa: BLE001 —— 只向客户端暴露稳定错误码
            logger.error("studio_graph_failure type=%s", type(exc).__name__)
            raise _http_error(status.HTTP_502_BAD_GATEWAY, "GRAPH_EXECUTION_FAILED") from exc

    async def _persist_session(self, session: Any, response: ChatResponse) -> None:
        pending = (
            response.clarification_request.model_dump(mode="json")
            if response.clarification_request is not None
            else None
        )
        workflow_status = (
            ConversationWorkflowStatusEnum.INTERRUPTED_CLARIFICATION.value
            if response.status == "INTERRUPTED_CLARIFICATION"
            else response.workflow_status
        )
        await self.store.update_session(
            _attr(session, "id"),
            workflow_status=workflow_status,
            pending_clarification=pending,
        )
        await self.store.add_message(
            _attr(session, "id"),
            role=ConversationRoleEnum.ASSISTANT.value,
            content=f"studio status={response.status}",
            structured_payload=response.model_dump(mode="json"),
        )


def get_studio_store(db: AsyncSession = Depends(get_db)) -> StudioStore:
    return SqlAlchemyStudioStore(db)


def get_studio_service(
    store: StudioStore = Depends(get_studio_store),
    runner: StudioGraphRunner = Depends(get_graph_runner),
    key_manager: Ed25519KeyManager = Depends(get_ledger_key_manager),
    ledger_service: EvidenceLedgerService = Depends(get_evidence_ledger_service),
) -> StudioService:
    return StudioService(
        store=store,
        runner=runner,
        key_manager=key_manager,
        ledger_service=ledger_service,
    )


#: 流式端点使用的服务作用域工厂（每次流式请求独立数据库会话）。
StudioServiceFactory = Callable[[], Any]


def get_studio_event_bus(
    settings: Settings = Depends(get_settings),
) -> StudioEventBus:
    """Studio 事件总线：Redis 可用时使用 Stream，否则降级为进程内缓冲。"""
    redis = get_redis_client(settings)
    if redis is None:
        return InMemoryStudioEventBus()
    return RedisStreamStudioEventBus(redis)


def get_studio_stream_factory(
    request: Request,
    settings: Settings = Depends(get_settings),
    key_manager: Ed25519KeyManager = Depends(get_ledger_key_manager),
    ledger_service: EvidenceLedgerService = Depends(get_evidence_ledger_service),
    event_bus: StudioEventBus = Depends(get_studio_event_bus),
) -> StudioServiceFactory:
    """构造流式请求专属的 ``StudioService`` 作用域。

    流式响应在依赖清理之后才迭代生成器，因此这里显式持有一个独立
    ``AsyncSession``，避免请求级会话提前关闭导致持久化失败。
    """
    llm_client, llm_router = _resolve_llm_client_and_router(request)
    dsn = _libpq_dsn(settings.control_database_url)

    def factory() -> Any:
        @asynccontextmanager
        async def scope() -> AsyncIterator[StudioService]:
            session_factory = get_session_factory()
            async with session_factory() as session:
                yield StudioService(
                    store=SqlAlchemyStudioStore(session),
                    runner=LangGraphRunner(
                        dsn,
                        llm_client=llm_client,
                        llm_router=llm_router,
                    ),
                    key_manager=key_manager,
                    event_bus=event_bus,
                    ledger_service=ledger_service,
                )

        return scope()

    return factory


# ---------------------------------------------------------------------------
# 响应构造
# ---------------------------------------------------------------------------
def _pipeline_response(pipeline: Any) -> StudioPipelineResponse:
    created_at = _attr(pipeline, "created_at") or datetime.now(UTC)
    return StudioPipelineResponse(
        id=uuid.UUID(str(_attr(pipeline, "id"))),
        tenant_id=uuid.UUID(str(_attr(pipeline, "tenant_id"))),
        name=str(_attr(pipeline, "name")),
        description=_attr(pipeline, "description"),
        source_datasource_id=uuid.UUID(str(_attr(pipeline, "source_ds_id"))),
        target_datasource_id=uuid.UUID(str(_attr(pipeline, "target_ds_id"))),
        current_version_id=(
            uuid.UUID(str(_attr(pipeline, "current_version_id")))
            if _attr(pipeline, "current_version_id") is not None
            else None
        ),
        created_by=uuid.UUID(str(_attr(pipeline, "created_by"))),
        status=PipelineStatusEnum(_enum_value(_attr(pipeline, "status", "DRAFT"))),
        created_at=created_at,
        updated_at=_attr(pipeline, "updated_at") or created_at,
    )


def _session_response(session: Any) -> ConversationSessionResponse:
    created_at = _attr(session, "created_at") or datetime.now(UTC)
    return ConversationSessionResponse(
        id=uuid.UUID(str(_attr(session, "id"))),
        pipeline_id=uuid.UUID(str(_attr(session, "pipeline_id"))),
        langgraph_thread_id=str(_attr(session, "langgraph_thread_id")),
        maker_id=uuid.UUID(str(_attr(session, "maker_id"))),
        workflow_status=_enum_value(
            _attr(session, "workflow_status", ConversationWorkflowStatusEnum.RUNNING.value)
        ),
        pending_clarification=_attr(session, "pending_clarification"),
        created_at=created_at,
        updated_at=_attr(session, "updated_at") or created_at,
    )


def _version_summary(version: Any) -> PipelineVersionSummary:
    return PipelineVersionSummary(
        id=uuid.UUID(str(_attr(version, "id"))),
        pipeline_id=uuid.UUID(str(_attr(version, "pipeline_id"))),
        version_no=int(_attr(version, "version_no")),
        version_sha256=str(_attr(version, "version_sha256")),
        gate_status=_enum_value(_attr(version, "gate_status")),
        created_by=uuid.UUID(str(_attr(version, "created_by"))),
        created_at=_attr(version, "created_at") or datetime.now(UTC),
    )


def _candidate_artifacts(
    state: Mapping[str, Any],
) -> tuple[EtlPlan, QualityContract, RuntimeSupervisionContract, str]:
    plan_payload = state.get("candidate_etl_plan")
    quality_payload = state.get("candidate_quality_contract")
    supervision_payload = state.get("candidate_supervision_contract")
    hocon_text = state.get("candidate_hocon")
    if not isinstance(plan_payload, Mapping) or not isinstance(quality_payload, Mapping):
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_ARTIFACT_MISSING")
    if not isinstance(supervision_payload, Mapping):
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_SUPERVISION_MISSING")
    if not isinstance(hocon_text, str) or not hocon_text.strip():
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_HOCON_MISSING")
    try:
        plan = EtlPlan.model_validate(plan_payload)
        quality = QualityContract.model_validate(quality_payload)
        supervision = RuntimeSupervisionContract.model_validate(supervision_payload)
    except ValidationError as exc:
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_ARTIFACT_INVALID") from exc
    return plan, quality, supervision, hocon_text


def _clarification_view(payload: Mapping[str, Any]) -> ClarificationRequestView:
    questions = payload.get("questions") or []
    gate_errors = payload.get("gate_errors") or []
    try:
        return ClarificationRequestView(
            request_id=str(payload.get("request_id") or "clarify"),
            reason=str(payload.get("reason") or "MISSING_SLOTS"),
            questions=list(questions),
            gate_errors=[
                GateIssueView(**issue) for issue in gate_errors if isinstance(issue, Mapping)
            ],
        )
    except ValidationError as exc:
        raise _http_error(
            status.HTTP_502_BAD_GATEWAY,
            "CLARIFICATION_PAYLOAD_INVALID",
        ) from exc


def _gate_event_from_node_output(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    """从 ``deterministic_gate`` 节点输出中提取可安全广播的门禁摘要。"""
    data = raw.get("data")
    output = data.get("output") if isinstance(data, Mapping) else None
    if not isinstance(output, Mapping):
        return None
    errors = [
        issue for issue in output.get("gate_validation_errors") or [] if isinstance(issue, Mapping)
    ]
    warnings = [
        issue
        for issue in output.get("gate_validation_warnings") or []
        if isinstance(issue, Mapping)
    ]
    p0_blocked = any(
        str(issue.get("severity") or "") == GateSeverity.P0_BLOCKED.value for issue in errors
    )
    can_auto_repair = bool(errors) and not p0_blocked and all(
        bool(issue.get("repairable")) for issue in errors
    )
    return {
        "passed": bool(output.get("gate_passed")),
        "error_codes": [str(issue.get("code") or "") for issue in errors],
        "warning_codes": [str(issue.get("code") or "") for issue in warnings],
        "ast_digest": str(output.get("gate_ast_digest") or ""),
        "can_auto_repair": can_auto_repair,
    }


def _gate_report(state: Mapping[str, Any]) -> GateReportView | None:
    digest = state.get("gate_ast_digest")
    if not isinstance(digest, str) or not digest:
        return None
    errors = [
        GateIssueView(**issue)
        for issue in state.get("gate_validation_errors") or []
        if isinstance(issue, Mapping)
    ]
    warnings = [
        GateIssueView(**issue)
        for issue in state.get("gate_validation_warnings") or []
        if isinstance(issue, Mapping)
    ]
    p0_blocked = any(issue.severity == GateSeverity.P0_BLOCKED.value for issue in errors)
    can_auto_repair = bool(errors) and not p0_blocked and all(issue.repairable for issue in errors)
    return GateReportView(
        passed=bool(state.get("gate_passed")),
        errors=errors,
        warnings=warnings,
        ast_digest=digest,
        can_auto_repair=can_auto_repair,
    )


def _chat_response(
    pipeline: Any,
    session: Any,
    state: Mapping[str, Any],
) -> ChatResponse:
    interrupts = list(state.get("__interrupt__") or [])
    clarification: ClarificationRequestView | None = None
    if interrupts:
        payload = getattr(interrupts[0], "value", None)
        if isinstance(payload, Mapping):
            clarification = _clarification_view(payload)
        response_status = "INTERRUPTED_CLARIFICATION"
    elif state.get("gate_passed"):
        response_status = "COMPLETED"
    elif _enum_value(state.get("workflow_status")) == _GATE_FAILED_STATUS:
        response_status = "GATE_FAILED"
    else:
        response_status = "RUNNING"

    plan_payload = state.get("candidate_etl_plan")
    plan = None
    if isinstance(plan_payload, Mapping):
        try:
            plan = EtlPlan.model_validate(plan_payload)
        except ValidationError:
            plan = None
    hocon = state.get("candidate_hocon")
    if not isinstance(hocon, str):
        hocon = None

    workflow_status = _enum_value(
        state.get("workflow_status", ConversationWorkflowStatusEnum.RUNNING.value)
    )
    fallback_note = state.get("generation_fallback_note")
    raw_trace = state.get("specialist_trace")
    specialist_trace = [
        dict(entry)
        for entry in (raw_trace or [])
        if isinstance(entry, Mapping)
    ]
    return ChatResponse(
        status=response_status,  # type: ignore[arg-type]
        pipeline_id=uuid.UUID(str(_attr(pipeline, "id"))),
        session_id=uuid.UUID(str(_attr(session, "id"))),
        thread_id=str(_attr(session, "langgraph_thread_id")),
        workflow_status=workflow_status,
        generation_provider=str(state.get("generation_provider") or "DETERMINISTIC"),
        generation_fallback_note=(
            str(fallback_note) if isinstance(fallback_note, str) and fallback_note else None
        ),
        clarification_request=clarification,
        candidate_etl_plan=plan.model_dump(mode="json") if plan is not None else None,
        candidate_hocon=hocon,
        dag=build_dag(plan) if plan is not None else None,
        gate_report=_gate_report(state) if plan is not None else None,
        specialist_trace=specialist_trace,
    )


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------
@router.post(
    "/pipelines",
    response_model=CreatePipelineResponse,
    status_code=status.HTTP_201_CREATED,
    summary="创建 Pipeline 与对话会话",
)
async def create_pipeline(
    payload: PipelineCreateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    service: StudioService = Depends(get_studio_service),
) -> CreatePipelineResponse:
    return await service.create_pipeline(user, payload)


@router.post(
    "/pipelines/{pipeline_id}/chat",
    response_model=ChatResponse,
    summary="发送自然语言需求并运行 LangGraph",
)
async def chat(
    pipeline_id: uuid.UUID,
    payload: ChatRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    service: StudioService = Depends(get_studio_service),
) -> ChatResponse:
    return await service.chat(pipeline_id, payload, user)


@router.post(
    "/pipelines/{pipeline_id}/chat/stream",
    summary="流式运行 LangGraph 并通过 SSE 推送节点状态",
    response_class=StreamingResponse,
)
async def chat_stream(
    pipeline_id: uuid.UUID,
    payload: ChatRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    factory: StudioServiceFactory = Depends(get_studio_stream_factory),
) -> StreamingResponse:
    async def event_source() -> AsyncIterator[str]:
        async with factory() as service:
            async for event in service.stream_chat(pipeline_id, payload, user):
                yield format_sse_event(event)

    return StreamingResponse(
        event_source(),
        media_type="text/event-stream",
        headers=_STUDIO_SSE_HEADERS,
    )


@router.get(
    "/pipelines/{pipeline_id}/events",
    summary="订阅 Pipeline 节点事件（支持 Last-Event-ID 回放）",
    response_class=StreamingResponse,
)
async def stream_pipeline_events(
    pipeline_id: uuid.UUID,
    request: Request,
    last_event_id: str | None = Query(default=None, description="从该事件之后开始回放"),
    last_event_header: str | None = Header(default=None, alias="Last-Event-ID"),
    user: UserContext = Depends(get_current_user),
    store: StudioStore = Depends(get_studio_store),
    event_bus: StudioEventBus = Depends(get_studio_event_bus),
) -> StreamingResponse:
    pipeline = await store.get_pipeline(pipeline_id, user.tenant_id)
    if pipeline is None or (
        user.project_id is not None
        and getattr(pipeline, "project_id", None) not in (None, user.project_id)
    ):
        raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")

    cursor = last_event_id or last_event_header

    async def event_source() -> AsyncIterator[str]:
        nonlocal cursor
        yield "retry: 3000\n\n"
        while True:
            if await request.is_disconnected():
                return
            events = await event_bus.read(
                pipeline_id,
                cursor,
                block_ms=_STUDIO_EVENT_BLOCK_SECONDS * 1000,
            )
            if not events:
                yield ": keep-alive\n\n"
                continue
            for event in events:
                cursor = str(event.get("event_id") or cursor or "")
                yield format_sse_event(event)

    return StreamingResponse(
        event_source(),
        media_type="text/event-stream",
        headers=_STUDIO_SSE_HEADERS,
    )


@router.post(
    "/pipelines/{pipeline_id}/resume",
    response_model=ChatResponse,
    summary="提交澄清表单或人工确认并恢复状态机",
)
async def resume(
    pipeline_id: uuid.UUID,
    payload: ResumeRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    service: StudioService = Depends(get_studio_service),
) -> ChatResponse:
    return await service.resume(pipeline_id, payload, user)


@router.post(
    "/pipelines/{pipeline_id}/freeze-version",
    response_model=FreezeVersionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="冻结不可变 PipelineVersion 并写入证据账本",
)
async def freeze_version(
    pipeline_id: uuid.UUID,
    payload: FreezeVersionRequest | None = None,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    service: StudioService = Depends(get_studio_service),
) -> FreezeVersionResponse:
    return await service.freeze_version(
        pipeline_id,
        payload or FreezeVersionRequest(),
        user,
    )


@router.get(
    "/pipelines/{pipeline_id}/versions",
    response_model=PipelineVersionListResponse,
    summary="查询不可变版本列表",
)
async def list_versions(
    pipeline_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    service: StudioService = Depends(get_studio_service),
) -> PipelineVersionListResponse:
    return await service.list_versions(pipeline_id, user)


@router.get(
    "/pipelines/{pipeline_id}/versions/diff",
    response_model=VersionDiffResponse,
    summary="比较两个不可变版本",
)
async def diff_versions(
    pipeline_id: uuid.UUID,
    v1: uuid.UUID = Query(..., description="基线版本 ID"),
    v2: uuid.UUID = Query(..., description="目标版本 ID"),
    user: UserContext = Depends(get_current_user),
    service: StudioService = Depends(get_studio_service),
) -> VersionDiffResponse:
    return await service.diff_versions(pipeline_id, v1, v2, user)


@router.get(
    "/pipelines/{pipeline_id}/versions/{version_id}",
    response_model=PipelineVersionDetailResponse,
    summary="查询单个不可变版本详情",
)
async def get_version(
    pipeline_id: uuid.UUID,
    version_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    service: StudioService = Depends(get_studio_service),
) -> PipelineVersionDetailResponse:
    return await service.get_version(pipeline_id, version_id, user)
