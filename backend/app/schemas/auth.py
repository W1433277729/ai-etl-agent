"""认证相关 Pydantic v2 Schema。"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import RoleEnum


class _AuthSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(_AuthSchema):
    """用户名密码登录请求。"""

    username: Annotated[
        str,
        StringConstraints(min_length=1, max_length=64, strip_whitespace=True),
    ]
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(_AuthSchema):
    """登录成功响应（任务卡契约）。"""

    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token_type 固定值，不是密码
    user_id: UUID
    tenant_id: UUID
    roles: list[RoleEnum]
    display_name: str
    project_id: UUID | None = None


class UserProfileResponse(_AuthSchema):
    """``/me`` 当前用户信息。"""

    user_id: UUID
    tenant_id: UUID
    username: str
    display_name: str
    roles: list[RoleEnum]
    project_id: UUID | None = None


class DemoPersonaResponse(_AuthSchema):
    """演示账号信息；严禁包含密码或密码哈希。"""

    username: str
    display_name: str
    user_id: UUID
    tenant_id: UUID
    roles: list[RoleEnum]
