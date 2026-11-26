"""LangGraph 编排运行器：封装 AsyncPostgresSaver 挂载、图执行、中断恢复与事件流。"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, Request

from app.core.config import Settings, get_settings
from app.langgraph_agent.graph import (
    GraphConfigurationError,
    GraphRuntime,
    build_etl_graph,
    build_postgres_graph,
)
from app.langgraph_agent.llm_provider import LlmRouter, SpecialistRole
from app.langgraph_agent.state import EtlGraphState

__all__ = [
    "LangGraphRunner",
    "get_graph_runner",
    "libpq_dsn",
    "resolve_llm_client_and_router",
]


def libpq_dsn(database_url: str) -> str:
    """把 SQLAlchemy URL 转换为 libpq DSN（供 AsyncPostgresSaver 使用）。"""
    if not isinstance(database_url, str) or not database_url.strip():
        raise GraphConfigurationError("POSTGRES_DSN_MISSING", "控制面数据库 URL 未配置")
    dsn = database_url.strip()
    for prefix in ("postgresql+asyncpg://", "postgresql+psycopg://", "postgresql+psycopg2://"):
        if dsn.startswith(prefix):
            return "postgresql://" + dsn[len(prefix) :]
    return dsn


class LangGraphRunner:
    """生产运行器：优先复用注入的共享 Checkpointer，否则按次挂载 ``AsyncPostgresSaver``。"""

    def __init__(
        self,
        dsn: str,
        llm_client: Any | None = None,
        *,
        llm_router: LlmRouter | None = None,
        checkpointer: Any | None = None,
    ) -> None:
        self._dsn = dsn
        self._checkpointer = checkpointer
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

    @asynccontextmanager
    async def _compiled_graph(
        self,
        datasources: Mapping[str, Any] | None = None,
    ) -> AsyncIterator[Any]:
        runtime = (
            self._runtime(datasources)
            if datasources is not None
            else GraphRuntime(datasource_resolver=lambda _: None)
        )
        if self._checkpointer is not None:
            yield build_etl_graph(runtime, checkpointer=self._checkpointer)
            return
        async with build_postgres_graph(runtime, dsn=self._dsn) as graph:
            yield graph

    async def start(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """从初始状态启动 LangGraph 编排。"""
        async with self._compiled_graph(datasources) as graph:
            return await graph.ainvoke(state, self._config(thread_id))

    async def resume(
        self,
        *,
        thread_id: str,
        resume_value: Mapping[str, Any],
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """从人工澄清或审批中断点恢复执行。"""
        from langgraph.types import Command

        async with self._compiled_graph(datasources) as graph:
            return await graph.ainvoke(Command(resume=dict(resume_value)), self._config(thread_id))

    async def load_state(self, *, thread_id: str) -> Mapping[str, Any]:
        """读取指定 thread_id 的最新 Checkpoint 状态。"""
        async with self._compiled_graph() as graph:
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
        async with self._compiled_graph(datasources) as graph:
            async for event in graph.astream_events(
                state,
                self._config(thread_id),
                version="v2",
            ):
                yield event


def resolve_llm_client_and_router(request: Request) -> tuple[Any | None, LlmRouter]:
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
) -> LangGraphRunner:
    """FastAPI 依赖：构造绑定当前应用 LLM 路由与共享 Checkpointer 的 ``LangGraphRunner``。"""
    llm_client, llm_router = resolve_llm_client_and_router(request)
    checkpointer = getattr(request.app.state, "checkpointer", None)
    return LangGraphRunner(
        libpq_dsn(settings.control_database_url),
        llm_client=llm_client,
        llm_router=llm_router,
        checkpointer=checkpointer,
    )
