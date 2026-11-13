"""多租户认证与演示角色 API。

- ``POST /api/v1/auth/login``          : 演示账号登录，签发 JWT
- ``GET  /api/v1/auth/me``             : 当前用户信息
- ``GET  /api/v1/auth/demo-personas``  : 返回 5 个独立角色演示账号（不含密码）

生产环境（``APP_ENV=production``）下 demo 登录与账号列表会被拒绝。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import Settings, get_settings
from app.core.security import (
    UserContext,
    authenticate_persona,
    create_access_token,
    get_current_user,
    get_demo_persona,
    get_demo_personas,
)
from app.schemas.auth import (
    DemoPersonaResponse,
    LoginRequest,
    TokenResponse,
    UserProfileResponse,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _assert_demo_mode(settings: Settings) -> None:
    """生产环境禁止 demo 账号绕过真实身份体系。"""
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DEMO_AUTH_DISABLED_IN_PRODUCTION",
        )


@router.post("/login", response_model=TokenResponse, summary="演示账号登录")
async def login(
    payload: LoginRequest,
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    _assert_demo_mode(settings)

    user = authenticate_persona(payload.username, payload.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="AUTH_INVALID_CREDENTIALS",
            headers={"WWW-Authenticate": "Bearer"},
        )

    persona = get_demo_persona(user.username)
    display_name = persona.display_name if persona is not None else user.username
    access_token = create_access_token(user, settings=settings)

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",  # noqa: S106 - OAuth2 token_type 固定值，不是密码
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        roles=sorted(user.roles, key=lambda role: role.value),
        display_name=display_name,
    )


@router.get("/me", response_model=UserProfileResponse, summary="当前用户信息")
async def me(user: UserContext = Depends(get_current_user)) -> UserProfileResponse:
    persona = get_demo_persona(user.username)
    display_name = persona.display_name if persona is not None else user.username
    return UserProfileResponse(
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        username=user.username,
        display_name=display_name,
        roles=sorted(user.roles, key=lambda role: role.value),
    )


@router.get(
    "/demo-personas",
    response_model=list[DemoPersonaResponse],
    summary="5 个独立角色演示账号",
)
async def demo_personas(
    settings: Settings = Depends(get_settings),
) -> list[DemoPersonaResponse]:
    _assert_demo_mode(settings)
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
