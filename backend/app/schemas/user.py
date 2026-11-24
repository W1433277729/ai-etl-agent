"""用户与角色管理 Schema。"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import RoleEnum

Username = Annotated[
    str,
    StringConstraints(min_length=3, max_length=64, strip_whitespace=True),
]
DisplayName = Annotated[
    str,
    StringConstraints(min_length=1, max_length=128, strip_whitespace=True),
]
Email = Annotated[
    str,
    StringConstraints(min_length=3, max_length=255, strip_whitespace=True),
]
Password = Annotated[str, StringConstraints(min_length=8, max_length=256)]


class _UserSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UserAdminView(_UserSchema):
    id: UUID
    tenant_id: UUID
    username: str
    email: str
    display_name: str
    is_active: bool
    roles: list[RoleEnum]
    created_at: datetime | None = None


class UserListResponse(_UserSchema):
    items: list[UserAdminView]
    total: int


class UserCreateRequest(_UserSchema):
    username: Username
    email: Email
    display_name: DisplayName
    password: Password
    roles: list[RoleEnum] = Field(min_length=1)


class UserUpdateRequest(_UserSchema):
    email: Email | None = None
    display_name: DisplayName | None = None
    is_active: bool | None = None


class UserPasswordResetRequest(_UserSchema):
    new_password: Password


class UserRolesUpdateRequest(_UserSchema):
    roles: list[RoleEnum] = Field(min_length=1)
