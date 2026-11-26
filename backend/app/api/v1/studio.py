"""Pipeline Studio API：薄路由定义（会话编排、流水线列表/详情、流式 SSE 与版本冻结）。"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.core.projects import get_project_user_context
from app.core.redis_client import get_redis_client
from app.core.security import UserContext, require_roles
from app.langgraph_agent.runner import LangGraphRunner, get_graph_runner
from app.models.enums import RoleEnum
from app.schemas.studio import (
    ChatRequest,
    ChatResponse,
    CreatePipelineResponse,
    FreezeVersionRequest,
    FreezeVersionResponse,
    PipelineCreateRequest,
    PipelineListResponse,
    PipelineVersionDetailResponse,
    PipelineVersionListResponse,
    ResumeRequest,
    StudioPipelineResponse,
    VersionDiffResponse,
)
from app.services.studio_events import (
    InMemoryStudioEventBus,
    RedisStreamStudioEventBus,
    StudioEventBus,
    format_sse_event,
)
from app.services.studio_service import (
    ARTIFACT_VERSION_FROZEN,
    StudioService,
    ensure_pipeline_access,
)

__all__ = [
    "ARTIFACT_VERSION_FROZEN",
    "LangGraphRunner",
    "StudioService",
    "StudioServiceFactory",
    "get_graph_runner",
    "get_studio_event_bus",
    "get_studio_service",
    "get_studio_stream_factory",
    "router",
]

router = APIRouter(prefix="/api/v1/studio", tags=["studio"])

#: SSE 心跳间隔（秒）；与 Redis ``XREAD BLOCK`` 保持同值。
_STUDIO_EVENT_BLOCK_SECONDS = 15
_STUDIO_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}

#: 流式端点使用的服务作用域工厂（每次流式请求独立数据库会话）。
StudioServiceFactory = Callable[[], Any]


def get_studio_service(
    db: AsyncSession = Depends(get_db),
    runner: LangGraphRunner = Depends(get_graph_runner),
) -> StudioService:
    """构造请求级 ``StudioService``（直接注入 ``AsyncSession``）。"""
    return StudioService(db=db, runner=runner)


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
    event_bus: StudioEventBus = Depends(get_studio_event_bus),
) -> StudioServiceFactory:
    """构造流式请求专属的 ``StudioService`` 作用域。

    流式响应在依赖清理之后才迭代生成器，因此这里显式持有一个独立
    ``AsyncSession``，避免请求级会话提前关闭导致持久化失败。
    """
    runner = get_graph_runner(request, settings)

    def factory() -> Any:
        @asynccontextmanager
        async def scope() -> AsyncIterator[StudioService]:
            session_factory = get_session_factory()
            async with session_factory() as session:
                yield StudioService(
                    db=session,
                    runner=runner,
                    event_bus=event_bus,
                )

        return scope()

    return factory


@router.get(
    "/pipelines",
    response_model=PipelineListResponse,
    summary="查询租户/项目下的 Pipeline 列表",
)
async def list_pipelines(
    user: UserContext = Depends(get_project_user_context),
    service: StudioService = Depends(get_studio_service),
) -> PipelineListResponse:
    return await service.list_pipelines(user)


@router.get(
    "/pipelines/{pipeline_id}",
    response_model=StudioPipelineResponse,
    summary="查询 Pipeline 详情",
)
async def get_pipeline(
    pipeline_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    service: StudioService = Depends(get_studio_service),
) -> StudioPipelineResponse:
    return await service.get_pipeline(pipeline_id, user)


@router.post(
    "/pipelines",
    response_model=CreatePipelineResponse,
    status_code=status.HTTP_201_CREATED,
    summary="创建 Pipeline 与对话会话",
)
async def create_pipeline(
    payload: PipelineCreateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.DEVELOPER)),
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
    user: UserContext = Depends(require_roles(RoleEnum.DEVELOPER)),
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
    user: UserContext = Depends(require_roles(RoleEnum.DEVELOPER)),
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
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
    event_bus: StudioEventBus = Depends(get_studio_event_bus),
) -> StreamingResponse:
    await ensure_pipeline_access(db, pipeline_id, user.tenant_id, user.project_id)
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
    user: UserContext = Depends(require_roles(RoleEnum.DEVELOPER)),
    service: StudioService = Depends(get_studio_service),
) -> ChatResponse:
    return await service.resume(pipeline_id, payload, user)


@router.post(
    "/pipelines/{pipeline_id}/freeze-version",
    response_model=FreezeVersionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="冻结不可变 PipelineVersion 并写入审计日志",
)
async def freeze_version(
    pipeline_id: uuid.UUID,
    payload: FreezeVersionRequest | None = None,
    user: UserContext = Depends(require_roles(RoleEnum.DEVELOPER)),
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
    user: UserContext = Depends(get_project_user_context),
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
    user: UserContext = Depends(get_project_user_context),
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
    user: UserContext = Depends(get_project_user_context),
    service: StudioService = Depends(get_studio_service),
) -> PipelineVersionDetailResponse:
    return await service.get_version(pipeline_id, version_id, user)
