"""租户用户与角色管理 API。

仅 SECURITY_APPROVER 可执行写操作；所有已认证用户可读取本租户用户列表。
用户身份仍然以 ``users`` 表为准，角色绑定复用 ``project_members``（当前为租户级角色）。
"""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import default_project_id
from app.core.security import UserContext, get_current_user, hash_password, require_roles
from app.models.enums import RoleEnum
from app.models.tenant_user import ProjectMember, User
from app.schemas.user import (
    UserAdminView,
    UserCreateRequest,
    UserListResponse,
    UserPasswordResetRequest,
    UserRolesUpdateRequest,
    UserUpdateRequest,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/users", tags=["users"])

_MANAGER_ROLES = (RoleEnum.SECURITY_APPROVER,)


def _view(user: User, roles: list[RoleEnum]) -> UserAdminView:
    return UserAdminView(
        id=user.id,
        tenant_id=user.tenant_id,
        username=user.username,
        email=user.email,
        display_name=user.display_name,
        is_active=user.is_active,
        roles=sorted(set(roles), key=lambda role: role.value),
        created_at=getattr(user, "created_at", None),
    )


async def _roles_for_users(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    user_ids: list[uuid.UUID],
) -> dict[uuid.UUID, list[RoleEnum]]:
    roles: dict[uuid.UUID, list[RoleEnum]] = {user_id: [] for user_id in user_ids}
    if not user_ids:
        return roles
    rows = (
        await db.execute(
            select(ProjectMember.user_id, ProjectMember.role).where(
                ProjectMember.tenant_id == tenant_id,
                ProjectMember.user_id.in_(user_ids),
            )
        )
    ).all()
    for user_id, role in rows:
        roles.setdefault(user_id, []).append(role)
    return roles


async def _get_tenant_user(db: AsyncSession, tenant_id: uuid.UUID, user_id: uuid.UUID) -> User:
    user = (
        await db.execute(
            select(User).where(User.id == user_id, User.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")
    return user


async def _replace_roles(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    roles: list[RoleEnum],
) -> list[RoleEnum]:
    unique_roles = sorted(set(roles), key=lambda role: role.value)
    if not unique_roles:
        raise HTTPException(status_code=422, detail="USER_ROLES_REQUIRED")
    project_id = await default_project_id(db, tenant_id)
    await db.execute(
        delete(ProjectMember).where(
            ProjectMember.tenant_id == tenant_id,
            ProjectMember.user_id == user_id,
            or_(
                ProjectMember.project_id == project_id,
                ProjectMember.project_id.is_(None),
            ),
        )
    )
    for role in unique_roles:
        db.add(
            ProjectMember(
                tenant_id=tenant_id,
                project_id=project_id,
                user_id=user_id,
                role=role,
            )
        )
    await db.flush()
    return unique_roles


@router.get("", response_model=UserListResponse, summary="查询租户用户与角色")
async def list_users(
    include_inactive: bool = Query(default=True),
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UserListResponse:
    stmt = select(User).where(User.tenant_id == user.tenant_id)
    if not include_inactive:
        stmt = stmt.where(User.is_active.is_(True))
    users = list((await db.execute(stmt.order_by(User.username.asc()))).scalars())
    role_map = await _roles_for_users(db, user.tenant_id, [item.id for item in users])
    items = [_view(item, role_map.get(item.id, [])) for item in users]
    return UserListResponse(items=items, total=len(items))


@router.post(
    "",
    response_model=UserAdminView,
    status_code=status.HTTP_201_CREATED,
    summary="创建租户用户并绑定角色",
)
async def create_user(
    payload: UserCreateRequest,
    user: UserContext = Depends(require_roles(*_MANAGER_ROLES)),
    db: AsyncSession = Depends(get_db),
) -> UserAdminView:
    existing = (
        await db.execute(select(User.id).where(User.username == payload.username))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="USERNAME_ALREADY_EXISTS")

    created = User(
        tenant_id=user.tenant_id,
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        display_name=payload.display_name,
        is_active=True,
    )
    db.add(created)
    try:
        await db.flush()
        roles = await _replace_roles(db, user.tenant_id, created.id, payload.roles)
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="USER_ALREADY_EXISTS") from None
    except Exception:
        await db.rollback()
        raise

    logger.info(
        "USER_CREATED tenant_id=%s actor_id=%s user_id=%s roles=%s",
        user.tenant_id,
        user.user_id,
        created.id,
        ",".join(role.value for role in roles),
    )
    return _view(created, roles)


@router.patch("/{user_id}", response_model=UserAdminView, summary="更新用户资料或启停账号")
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdateRequest,
    user: UserContext = Depends(require_roles(*_MANAGER_ROLES)),
    db: AsyncSession = Depends(get_db),
) -> UserAdminView:
    target = await _get_tenant_user(db, user.tenant_id, user_id)
    if target.id == user.user_id and payload.is_active is False:
        raise HTTPException(status_code=409, detail="USER_CANNOT_DISABLE_SELF")
    if payload.email is not None:
        target.email = payload.email
    if payload.display_name is not None:
        target.display_name = payload.display_name
    if payload.is_active is not None:
        target.is_active = payload.is_active
    await db.commit()
    roles = (await _roles_for_users(db, user.tenant_id, [target.id])).get(target.id, [])
    return _view(target, roles)


@router.post(
    "/{user_id}/reset-password",
    response_model=UserAdminView,
    summary="管理员重置用户密码",
)
async def reset_user_password(
    user_id: uuid.UUID,
    payload: UserPasswordResetRequest,
    user: UserContext = Depends(require_roles(*_MANAGER_ROLES)),
    db: AsyncSession = Depends(get_db),
) -> UserAdminView:
    target = await _get_tenant_user(db, user.tenant_id, user_id)
    target.password_hash = hash_password(payload.new_password)
    await db.commit()
    roles = (await _roles_for_users(db, user.tenant_id, [target.id])).get(target.id, [])
    logger.info(
        "USER_PASSWORD_RESET tenant_id=%s actor_id=%s user_id=%s",
        user.tenant_id,
        user.user_id,
        target.id,
    )
    return _view(target, roles)


@router.put("/{user_id}/roles", response_model=UserAdminView, summary="替换用户角色")
async def update_user_roles(
    user_id: uuid.UUID,
    payload: UserRolesUpdateRequest,
    user: UserContext = Depends(require_roles(*_MANAGER_ROLES)),
    db: AsyncSession = Depends(get_db),
) -> UserAdminView:
    target = await _get_tenant_user(db, user.tenant_id, user_id)
    if target.id == user.user_id:
        raise HTTPException(status_code=409, detail="USER_CANNOT_MUTATE_OWN_ROLES")
    roles = await _replace_roles(db, user.tenant_id, target.id, payload.roles)
    await db.commit()
    logger.info(
        "USER_ROLES_UPDATED tenant_id=%s actor_id=%s user_id=%s roles=%s",
        user.tenant_id,
        user.user_id,
        target.id,
        ",".join(role.value for role in roles),
    )
    return _view(target, roles)
