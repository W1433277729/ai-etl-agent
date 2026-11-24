"""项目上下文依赖：解析并校验当前请求的项目边界。"""

from __future__ import annotations

import uuid

from fastapi import Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import UserContext, get_current_user
from app.models.tenant_user import Project, ProjectMember


async def default_project_id(db: AsyncSession, tenant_id: uuid.UUID) -> uuid.UUID | None:
    """返回租户默认项目 ID；没有项目时返回 ``None``。"""

    project_id = (
        await db.execute(
            select(Project.id).where(
                Project.tenant_id == tenant_id,
                Project.code == "default",
                Project.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    return project_id


async def resolve_project_id(
    db: AsyncSession,
    user: UserContext,
    project_id: uuid.UUID | None,
) -> uuid.UUID | None:
    """校验项目归属与成员关系；``None`` 表示不过滤（兼容演示/旧数据）。"""

    if project_id is None:
        return None
    project = (
        await db.execute(
            select(Project.id).where(
                Project.id == project_id,
                Project.tenant_id == user.tenant_id,
                Project.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if project is None:
        raise HTTPException(status_code=404, detail="PROJECT_NOT_FOUND")
    membership = (
        await db.execute(
            select(ProjectMember.id).where(
                ProjectMember.project_id == project_id,
                ProjectMember.user_id == user.user_id,
            )
        )
    ).scalar_one_or_none()
    if membership is None:
        raise HTTPException(status_code=403, detail="PROJECT_ACCESS_DENIED")
    return project_id


async def get_current_project_id(
    x_project_id: str | None = Header(default=None, alias="X-Project-Id"),
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> uuid.UUID | None:
    """读取 ``X-Project-Id``；未传时回退到 token 中的默认项目。"""

    candidate: uuid.UUID | None = user.project_id
    if x_project_id:
        try:
            candidate = uuid.UUID(x_project_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="PROJECT_ID_INVALID") from None
    return await resolve_project_id(db, user, candidate)
