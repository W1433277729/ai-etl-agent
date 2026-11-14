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

import hashlib
import logging
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Protocol

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.crypto_canonical import Ed25519KeyManager, canonical_json_bytes
from app.core.database import get_db
from app.core.security import UserContext, get_current_user, require_roles
from app.langgraph_agent.graph import (
    GraphConfigurationError,
    GraphRuntime,
    build_postgres_graph,
)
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

__all__ = [
    "ARTIFACT_VERSION_FROZEN",
    "LangGraphRunner",
    "SqlAlchemyStudioStore",
    "StudioGraphRunner",
    "StudioService",
    "StudioStore",
    "build_frozen_ledger_entry",
    "get_graph_runner",
    "get_ledger_key_manager",
    "get_studio_service",
    "get_studio_store",
    "router",
]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/studio", tags=["studio"])

ARTIFACT_VERSION_FROZEN = "ARTIFACT_VERSION_FROZEN"
_ZERO_HASH = "0" * 64
_GATE_FAILED_STATUS = ConversationWorkflowStatusEnum.GATE_FAILED.value
_COMPLETED_STATUS = ConversationWorkflowStatusEnum.COMPLETED.value
_MAX_MESSAGE_LENGTH = 4000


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
    """按 1.3.4 公式构造一条 ``ARTIFACT_VERSION_FROZEN`` 账本记录。"""
    if seq_no < 1:
        raise ValueError("ledger seq_no 必须从 1 开始")
    if len(prev_hash) != 64:
        raise ValueError("prev_hash 必须是 64 位十六进制字符串")
    timestamp_iso = (
        timestamp.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )
    canonical_payload = canonical_json_bytes(dict(payload)).decode("utf-8")
    preimage = (
        f"{prev_hash}|{seq_no}|{tenant_id}|{timestamp_iso}|{actor_id}|"
        f"{ARTIFACT_VERSION_FROZEN}|{artifact_hash}|{canonical_payload}"
    ).encode()
    current_hash = hashlib.sha256(preimage).hexdigest()
    signature = key_manager.sign_detached(current_hash.encode("utf-8"))
    return {
        "tenant_id": tenant_id,
        "seq_no": seq_no,
        "prev_hash": prev_hash,
        "current_hash": current_hash,
        "timestamp_iso": timestamp,
        "actor_id": actor_id,
        "event_type": ARTIFACT_VERSION_FROZEN,
        "artifact_hash": artifact_hash,
        "payload_canonical_json": canonical_payload,
        "ed25519_signature": signature,
    }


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

    async def latest_ledger_entry(self, tenant_id: uuid.UUID) -> Any | None: ...

    async def add_ledger_entry(self, payload: Mapping[str, Any]) -> None: ...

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
    ) -> Any:
        now = datetime.now(UTC)
        pipeline = Pipeline(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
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
    async def latest_ledger_entry(self, tenant_id: uuid.UUID) -> Any | None:
        result = await self._session.execute(
            select(EvidenceLedger)
            .where(EvidenceLedger.tenant_id == tenant_id)
            .order_by(EvidenceLedger.seq_no.desc())
            .limit(1)
            .with_for_update()
        )
        return result.scalar_one_or_none()

    async def add_ledger_entry(self, payload: Mapping[str, Any]) -> None:
        entry = EvidenceLedger(**dict(payload))
        self._session.add(entry)
        await self._session.flush()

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


class LangGraphRunner:
    """生产运行器：每次调用挂载 ``AsyncPostgresSaver`` 并编译状态机。"""

    def __init__(self, dsn: str, llm_client: Any | None = None) -> None:
        self._dsn = dsn
        self._llm_client = llm_client

    def _runtime(self, datasources: Mapping[str, Any]) -> GraphRuntime:
        mapping = {str(key): value for key, value in datasources.items()}
        return GraphRuntime(
            datasource_resolver=lambda datasource_id: mapping.get(datasource_id),
            llm_client=self._llm_client,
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
            return dict(snapshot.values)


def get_graph_runner(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> StudioGraphRunner:
    """默认运行器依赖；测试可覆盖为内存 Checkpointer 实现。

    LLM 客户端由应用 lifespan 统一创建/关闭，挂在 ``app.state.llm_client``；
    未启用模型时为 ``None``，运行器自动走确定性合成。
    """
    llm_client = getattr(request.app.state, "llm_client", None)
    return LangGraphRunner(
        _libpq_dsn(settings.control_database_url),
        llm_client=llm_client,
    )


@lru_cache(maxsize=4)
def _key_manager_for(
    private_key_pem: str | None,
    public_key_pem: str | None,
    key_id: str,
) -> Ed25519KeyManager:
    return Ed25519KeyManager(
        private_key_pem=private_key_pem,
        public_key_pem=public_key_pem,
        key_id=key_id,
    )


def get_ledger_key_manager(
    settings: Settings = Depends(get_settings),
) -> Ed25519KeyManager:
    """证据账本签名密钥；测试可覆盖为固定密钥对以验证签名。"""
    return _key_manager_for(
        settings.ed25519_private_key_pem,
        settings.ed25519_public_key_pem,
        settings.ed25519_key_id,
    )


# ---------------------------------------------------------------------------
# 服务层
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class StudioService:
    """Studio 业务编排：持久化、LangGraph 运行、门禁复核与账本冻结。"""

    store: StudioStore
    runner: StudioGraphRunner
    key_manager: Ed25519KeyManager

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
        pipeline = await self._require_pipeline(pipeline_id, user.tenant_id)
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
        result = await self._run_graph(
            self.runner.start,
            thread_id=str(_attr(session, "langgraph_thread_id")),
            state=state,
            datasources=datasources,
        )
        response = _chat_response(pipeline, session, result)
        await self.store.add_message(
            _attr(session, "id"),
            role=ConversationRoleEnum.USER.value,
            content=payload.message,
            structured_payload=None,
        )
        await self._persist_session(session, response)
        await self.store.commit()
        return response

    # ----------------------------------------------------------------- resume
    async def resume(
        self,
        pipeline_id: uuid.UUID,
        payload: ResumeRequest,
        user: UserContext,
    ) -> ChatResponse:
        pipeline = await self._require_pipeline(pipeline_id, user.tenant_id)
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
        pipeline = await self._require_pipeline(pipeline_id, user.tenant_id)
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
        ledger_entry = await self._next_ledger_entry(
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            artifact_hash=version_sha256,
            payload=ledger_payload,
        )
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
        try:
            await self.store.add_version(version_record)
            await self.store.add_ledger_entry(ledger_entry)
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
            ledger_seq_no=int(ledger_entry["seq_no"]),
            ledger_hash=str(ledger_entry["current_hash"]),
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

    async def _next_ledger_entry(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_id: uuid.UUID,
        artifact_hash: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        previous = await self.store.latest_ledger_entry(tenant_id)
        seq_no = int(_attr(previous, "seq_no", 0)) + 1 if previous is not None else 1
        prev_hash = str(_attr(previous, "current_hash")) if previous is not None else _ZERO_HASH
        return build_frozen_ledger_entry(
            tenant_id=tenant_id,
            actor_id=actor_id,
            artifact_hash=artifact_hash,
            payload=payload,
            seq_no=seq_no,
            prev_hash=prev_hash,
            timestamp=datetime.now(UTC),
            key_manager=self.key_manager,
        )

    # ------------------------------------------------------------------ query
    async def list_versions(
        self,
        pipeline_id: uuid.UUID,
        user: UserContext,
    ) -> PipelineVersionListResponse:
        await self._require_pipeline(pipeline_id, user.tenant_id)
        versions = await self.store.list_versions(pipeline_id)
        items = [_version_summary(version) for version in versions]
        return PipelineVersionListResponse(items=items, total=len(items))

    async def get_version(
        self,
        pipeline_id: uuid.UUID,
        version_id: uuid.UUID,
        user: UserContext,
    ) -> PipelineVersionDetailResponse:
        await self._require_pipeline(pipeline_id, user.tenant_id)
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
        await self._require_pipeline(pipeline_id, user.tenant_id)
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
    async def _require_pipeline(self, pipeline_id: uuid.UUID, tenant_id: uuid.UUID) -> Any:
        pipeline = await self.store.get_pipeline(pipeline_id, tenant_id)
        if pipeline is None:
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
) -> StudioService:
    return StudioService(store=store, runner=runner, key_manager=key_manager)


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
