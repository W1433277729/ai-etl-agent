"""API v1 路由汇总（控制面唯一注册入口）。"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.approvals import router as approvals_router
from app.api.v1.auth import router as auth_router
from app.api.v1.datasources import router as datasources_router
from app.api.v1.executions import router as executions_router
from app.api.v1.overview import router as overview_router
from app.api.v1.projects import router as projects_router
from app.api.v1.studio import router as studio_router
from app.api.v1.users import router as users_router

__all__ = ["api_router", "router"]

api_router = APIRouter()
api_router.include_router(auth_router)
api_router.include_router(datasources_router)
api_router.include_router(overview_router)
api_router.include_router(projects_router)
api_router.include_router(studio_router)
api_router.include_router(users_router)
api_router.include_router(approvals_router)
api_router.include_router(executions_router)

router = api_router
