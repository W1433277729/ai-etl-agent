"""API v1 路由汇总（控制面唯一注册入口）。

``main.create_app`` 只需 ``include_router(api_router)``，新增控制面模块时在此处
统一装配，避免入口文件散落 ``include_router`` 调用。

注意：各子路由自身已带完整前缀（``/api/v1/...``），因此聚合路由不再叠加 prefix。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.auth import router as auth_router
from app.api.v1.benchmark_api import router as benchmark_router
from app.api.v1.datasources import router as datasources_router
from app.api.v1.executions import router as executions_router
from app.api.v1.harness_api import router as harness_router
from app.api.v1.overview import router as overview_router
from app.api.v1.projects import router as projects_router
from app.api.v1.schedules import router as schedules_router
from app.api.v1.pipelines import router as pipelines_router
from app.api.v1.studio import router as studio_router
from app.api.v1.users import router as users_router

__all__ = ["api_router", "router"]

api_router = APIRouter()
api_router.include_router(auth_router)
api_router.include_router(datasources_router)
api_router.include_router(overview_router)
api_router.include_router(projects_router)
api_router.include_router(schedules_router)
api_router.include_router(pipelines_router)
api_router.include_router(studio_router)
api_router.include_router(users_router)
api_router.include_router(harness_router)
api_router.include_router(executions_router)
api_router.include_router(benchmark_router)

# 兼容别名：``from app.api.v1.router import router``
router = api_router
