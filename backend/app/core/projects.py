"""项目上下文依赖：解析目标项目、校验成员归属并加载项目级角色。"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import UserContext, get_current_user
from app.models.enums import RoleEnum
from app.models.tenant_user import Project, ProjectMember

__all__ = [
    "default_project_id",
    "get_current_project_id",
    "get_project_user_context",
    "require_project_roles",
    "resolve_project_id",
    "resolve_project_user_context",
]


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


def _parse_project_header(
    x_project_id: str | None,
    fallback: uuid.UUID | None,
) -> uuid.UUID | None:
    if x_project_id is not None and x_project_id.strip():
        try:
            return uuid.UUID(x_project_id.strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="PROJECT_ID_INVALID") from None
    return fallback


async def resolve_project_user_context(
    db: AsyncSession,
    user: UserContext,
    project_id: uuid.UUID | None,
) -> UserContext:
    """校验项目归属与成员关系，并用目标项目内角色覆盖 ``UserContext.roles``。

    当 ``project_id`` 为 ``None`` 时保持向后兼容，直接返回原 ``UserContext``
    （不触发数据库查询），供全局端点与未启用项目隔离的单元测试使用。
    """
    if project_id is None:
        return user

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

    role_rows = (
        await db.execute(
            select(ProjectMember.role).where(
                ProjectMember.tenant_id == user.tenant_id,
                ProjectMember.project_id == project_id,
                ProjectMember.user_id == user.user_id,
            )
        )
    ).scalars().all()
    project_roles = {RoleEnum(role) for role in role_rows}
    if not project_roles:
        raise HTTPException(status_code=403, detail="PROJECT_ACCESS_DENIED")

    return UserContext(
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        username=user.username,
        roles=project_roles,
        project_id=project_id,
    )


async def resolve_project_id(
    db: AsyncSession,
    user: UserContext,
    project_id: uuid.UUID | None,
) -> uuid.UUID | None:
    """校验项目归属与成员关系；``None`` 表示不过滤（兼容演示/旧数据）。"""

    resolved = await resolve_project_user_context(db, user, project_id)
    return resolved.project_id


async def get_project_user_context(
    x_project_id: str | None = Header(default=None, alias="X-Project-Id"),
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UserContext:
    """统一项目级鉴权依赖：解析 ``X-Project-Id``（或 token 默认项目），验证成员并加载项目角色。"""

    candidate = _parse_project_header(x_project_id, user.project_id)
    return await resolve_project_user_context(db, user, candidate)


async def get_current_project_id(
    project_user: UserContext = Depends(get_project_user_context),
) -> uuid.UUID | None:
    """读取 ``X-Project-Id``；未传时回退到 token 中的默认项目。"""

    return project_user.project_id


def require_project_roles(*allowed_roles: RoleEnum) -> Callable[..., Awaitable[UserContext]]:
    """项目作用域角色守卫：按目标项目加载后的真实角色校验权限。"""

    if not allowed_roles:
        raise ValueError("require_project_roles 至少需要一个角色")
    allowed = frozenset(allowed_roles)

    async def _guard(
        user: UserContext = Depends(get_project_user_context),
    ) -> UserContext:
        if not user.roles.intersection(allowed):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="RBAC_INSUFFICIENT_ROLE",
            )
        return user

    return _guard
