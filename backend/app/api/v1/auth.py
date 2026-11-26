"""多租户认证与演示角色 API。

- ``POST /api/v1/auth/login``          : 真实用户登录（开发环境兼容演示账号）
- ``GET  /api/v1/auth/me``             : 当前用户信息
- ``GET  /api/v1/auth/demo-personas``  : 返回 5 个独立角色演示账号（不含密码）

生产环境（``APP_ENV=production``）下只允许 ``users`` 表中的真实账号登录，
demo 登录与账号列表会被拒绝。
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.core.projects import get_project_user_context
from app.core.security import (
    UserContext,
    authenticate_persona,
    create_access_token,
    get_demo_persona,
    get_demo_personas,
    verify_password,
)
from app.models.enums import RoleEnum
from app.models.tenant_user import Project, ProjectMember, User
from app.schemas.auth import (
    DemoPersonaResponse,
    LoginRequest,
    TokenResponse,
    UserProfileResponse,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


async def _authenticate_user_in_session(
    db: AsyncSession,
    username: str,
    password: str,
) -> tuple[UserContext, str] | None:
    user = (
        await db.execute(select(User).where(User.username == username))
    ).scalar_one_or_none()
    if user is None or not user.is_active or not user.password_hash:
        return None
    if not verify_password(password, user.password_hash):
        return None
    memberships = (
        await db.execute(
            select(
                ProjectMember.role,
                ProjectMember.project_id,
                Project.code,
                Project.is_active,
            )
            .outerjoin(
                Project,
                (Project.id == ProjectMember.project_id)
                & (Project.tenant_id == user.tenant_id),
            )
            .where(
                ProjectMember.tenant_id == user.tenant_id,
                ProjectMember.user_id == user.id,
            )
            .order_by(ProjectMember.created_at.asc(), ProjectMember.id.asc())
        )
    ).all()
    if not memberships:
        return None

    active_project_rows = [
        (RoleEnum(role), pid, code)
        for role, pid, code, is_active in memberships
        if pid is not None and is_active is True
    ]
    if active_project_rows:
        default_pid = next(
            (pid for _role, pid, code in active_project_rows if code == "default"),
            None,
        )
        project_id = default_pid if default_pid is not None else active_project_rows[0][1]
        roles = {role for role, pid, _code in active_project_rows if pid == project_id}
    else:
        global_rows = [
            RoleEnum(role) for role, pid, _code, _is_active in memberships if pid is None
        ]
        if not global_rows:
            return None
        project_id = None
        roles = set(global_rows)

    if not roles:
        return None
    return (
        UserContext(
            user_id=user.id,
            tenant_id=user.tenant_id,
            username=user.username,
            roles=roles,
            project_id=project_id,
        ),
        user.display_name,
    )


async def _authenticate_db_user(
    username: str,
    password: str,
    *,
    db: AsyncSession | None = None,
) -> tuple[UserContext, str] | None:
    """从 ``users`` 表校验真实账号；数据库不可用时返回 ``None`` 由调用方决定降级策略。"""

    try:
        if db is not None:
            return await _authenticate_user_in_session(db, username, password)
        factory = get_session_factory()
        async with factory() as session:
            return await _authenticate_user_in_session(session, username, password)
    except Exception as exc:  # noqa: BLE001 - 登录降级路径不得泄露数据库细节
        logger.warning("db_login_unavailable error=%s", type(exc).__name__)
        return None


async def _display_name_for(
    user: UserContext,
    *,
    db: AsyncSession | None = None,
) -> str | None:
    """尽量从数据库补齐展示名；失败时由调用方回退到用户名。"""

    try:
        stmt = select(User.display_name).where(
            User.id == user.user_id,
            User.tenant_id == user.tenant_id,
        )
        if db is not None:
            display_name = (await db.execute(stmt)).scalar_one_or_none()
            return str(display_name) if display_name else None
        factory = get_session_factory()
        async with factory() as session:
            display_name = (await session.execute(stmt)).scalar_one_or_none()
            return str(display_name) if display_name else None
    except Exception:  # noqa: BLE001
        return None


def _assert_demo_mode(settings: Settings) -> None:
    """生产环境禁止 demo 账号绕过真实身份体系。"""
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DEMO_AUTH_DISABLED_IN_PRODUCTION",
        )


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="用户登录（开发环境兼容演示账号）",
)
async def login(
    payload: LoginRequest,
    settings: Settings = Depends(get_settings),
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    # 开发/测试环境保留演示账号快捷登录，避免本地无数据库时无法演示。
    if not settings.is_production:
        demo_user = authenticate_persona(payload.username, payload.password)
        if demo_user is not None:
            persona = get_demo_persona(demo_user.username)
            display_name = (
                persona.display_name if persona is not None else demo_user.username
            )
            access_token = create_access_token(demo_user, settings=settings)
            return TokenResponse(
                access_token=access_token,
                token_type="bearer",  # noqa: S106 - OAuth2 token_type 固定值，不是密码
                user_id=demo_user.user_id,
                tenant_id=demo_user.tenant_id,
                roles=sorted(demo_user.roles, key=lambda role: role.value),
                display_name=display_name,
                project_id=demo_user.project_id,
            )

    if settings.is_production and get_demo_persona(payload.username) is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DEMO_AUTH_DISABLED_IN_PRODUCTION",
        )

    db_result = await _authenticate_db_user(payload.username, payload.password, db=db)
    if db_result is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_INVALID_CREDENTIALS",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user, display_name = db_result
    access_token = create_access_token(user, settings=settings)
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",  # noqa: S106 - OAuth2 token_type 固定值，不是密码
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        roles=sorted(user.roles, key=lambda role: role.value),
        display_name=display_name,
        project_id=user.project_id,
    )


@router.get("/me", response_model=UserProfileResponse, summary="当前用户信息")
async def me(
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> UserProfileResponse:
    persona = get_demo_persona(user.username)
    if persona is not None:
        display_name = persona.display_name
    else:
        display_name = await _display_name_for(user, db=db) or user.username
    return UserProfileResponse(
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        username=user.username,
        display_name=display_name,
        roles=sorted(user.roles, key=lambda role: role.value),
        project_id=user.project_id,
    )


@router.get(
    "/demo-personas",
    response_model=list[DemoPersonaResponse],
    summary="3 角色演示账号（仅非生产环境开启）",
)
async def demo_personas(
    settings: Settings = Depends(get_settings),
) -> list[DemoPersonaResponse]:
    if settings.app_env not in {"development", "test"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DEMO_AUTH_DISABLED",
        )
    return [
        DemoPersonaResponse(
            username=persona.user.username,
            display_name=persona.display_name,
            user_id=persona.user.user_id,
            tenant_id=persona.user.tenant_id,
            roles=sorted(persona.user.roles, key=lambda role: role.value),
        )
        for persona in get_demo_personas()
    ]
