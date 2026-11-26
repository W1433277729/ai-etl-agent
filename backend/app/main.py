"""FastAPI 应用入口：CORS、生命周期、路由装配与统一异常处理。

安全约定：
- 启动时安装日志明文脱敏过滤器（``install_log_redaction``）；
- 关闭时释放数据库连接池；
- 未捕获异常统一返回 ``INTERNAL_SERVER_ERROR``，**绝不把异常原文透出给客户端**；
- 仅非生产环境开放宽松 CORS，生产环境必须由网关显式配置来源。
"""

from __future__ import annotations

import asyncio
import logging
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Windows 默认 ProactorEventLoop 与 psycopg 异步模式不兼容（LangGraph
# AsyncPostgresSaver 需要 SelectorEventLoop）。必须在事件循环创建前设置策略。
if sys.platform == "win32" and hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from app import models as _models  # noqa: F401  # 注册全部 18 张表，保证外键可解析
from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.database import dispose_engine
from app.core.observability import (
    bind_observability_context,
    render_prometheus_metrics,
)
from app.core.secret_provider import install_log_redaction
from app.langgraph_agent.graph import open_postgres_checkpointer
from app.langgraph_agent.llm_provider import (
    LlmConfigurationError,
    LlmRouter,
    SpecialistRole,
    create_llm_router_from_settings,
)
from app.langgraph_agent.runner import libpq_dsn

__all__ = ["app", "create_app"]

logger = logging.getLogger(__name__)

APP_VERSION = "0.1.0"


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    install_log_redaction()
    settings: Settings = getattr(application.state, "settings", None) or get_settings()

    # LLM Provider 生命周期：进程内单例路由，跨请求复用，关闭时去重释放连接池。
    # 生产环境配置错误 fail fast；开发/测试记录结构化告警并回退空路由（确定性引擎）。
    llm_router = LlmRouter()
    try:
        llm_router = create_llm_router_from_settings(settings)
    except LlmConfigurationError as exc:
        if settings.is_production:
            raise
        logger.error(
            "llm_provider_config_invalid code=%s fallback=DETERMINISTIC",
            exc.code,
        )
    llm_client = llm_router.client_for(SpecialistRole.PLAN_SYNTHESIS)
    application.state.llm_router = llm_router
    application.state.llm_client = llm_client

    checkpointer_pool: Any | None = None
    checkpointer: Any | None = None
    if settings.app_env != "test":
        try:
            checkpointer_pool, checkpointer = await open_postgres_checkpointer(
                libpq_dsn(settings.control_database_url),
                min_size=settings.checkpointer_pool_min_size,
                max_size=settings.checkpointer_pool_max_size,
            )
        except Exception as exc:
            if settings.is_production:
                raise
            logger.warning(
                "checkpointer_pool_init_failed env=%s error=%s fallback=per_request",
                settings.app_env,
                type(exc).__name__,
            )
    application.state.checkpointer_pool = checkpointer_pool
    application.state.checkpointer = checkpointer

    logger.info(
        "application_startup name=%s llm_provider=%s checkpointer_pooled=%s",
        application.title,
        type(llm_client).__name__ if llm_client is not None else "DETERMINISTIC",
        checkpointer is not None,
    )
    try:
        yield
    finally:
        try:
            await llm_router.aclose()
        except Exception as exc:  # noqa: BLE001 —— 关闭失败不得掩盖正常退出
            logger.warning(
                "llm_client_close_failed error=%s",
                type(exc).__name__,
            )
        if checkpointer_pool is not None:
            try:
                await checkpointer_pool.close()
            except Exception as exc:  # noqa: BLE001 —— 关闭失败不得阻断引擎释放
                logger.warning(
                    "checkpointer_pool_close_failed error=%s",
                    type(exc).__name__,
                )
        application.state.checkpointer_pool = None
        application.state.checkpointer = None
        await dispose_engine()
        logger.info("application_shutdown")


def create_app(settings: Settings | None = None) -> FastAPI:
    """构造 FastAPI 应用；``settings`` 便于测试注入隔离配置。"""
    resolved = settings or get_settings()

    application = FastAPI(
        title=resolved.app_name,
        version=APP_VERSION,
        lifespan=_lifespan,
        docs_url="/docs",
        redoc_url=None,
        openapi_url="/openapi.json",
    )
    # lifespan 与依赖注入共享同一份 Settings / LLM 路由、客户端与 Checkpointer 实例。
    application.state.settings = resolved
    application.state.llm_router = LlmRouter()
    application.state.llm_client = None
    application.state.checkpointer_pool = None
    application.state.checkpointer = None

    if not resolved.is_production:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            # Bearer 令牌走 Authorization 头，不依赖 Cookie，因此关闭 credentials
            # 以符合 CORS 规范（通配来源 + 携带凭据会被浏览器拒绝）。
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    application.include_router(api_router)

    @application.middleware("http")
    async def observability_request_id_middleware(
        request: Request,
        call_next: Any,
    ) -> Response:
        request_id = (request.headers.get("X-Request-ID") or "").strip() or uuid.uuid4().hex[:16]
        with bind_observability_context(trace_id=request_id):
            response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    @application.get("/healthz", tags=["system"], summary="健康检查")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    if resolved.metrics_enabled:

        @application.get("/metrics", tags=["system"], summary="Prometheus 监控指标")
        async def metrics() -> Response:
            payload, content_type = render_prometheus_metrics()
            return Response(content=payload, media_type=content_type)

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        # 只记录路径与异常类型，避免把可能含敏感信息的异常原文写进日志。
        logger.error(
            "unhandled_exception path=%s type=%s",
            request.url.path,
            exc.__class__.__name__,
        )
        return JSONResponse(
            status_code=500,
            content={"detail": "INTERNAL_SERVER_ERROR"},
        )

    return application


app = create_app()

if __name__ == "__main__":
    # 本地开发入口：``python -m app.main``（生产请用 uvicorn/gunicorn 多进程托管）。
    # 监听地址取自 API_HOST / API_PORT（默认 0.0.0.0:8000），便于 Docker 与局域网前端访问；
    # 需要仅本机访问时把 API_HOST 设为 127.0.0.1 即可，无需改代码。
    _dev_settings = get_settings()
    uvicorn.run(app, host=_dev_settings.api_host, port=_dev_settings.api_port)
