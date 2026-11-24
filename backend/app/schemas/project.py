"""项目与项目成员 Schema。"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import RoleEnum

ProjectName = Annotated[
    str, StringConstraints(min_length=1, max_length=128, strip_whitespace=True)
]
ProjectCode = Annotated[
    str,
    StringConstraints(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
]


class _ProjectSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProjectView(_ProjectSchema):
    id: UUID
    tenant_id: UUID
    name: str
    code: str
    description: str | None = None
    is_active: bool
    member_count: int = 0
    created_at: datetime | None = None


class ProjectListResponse(_ProjectSchema):
    items: list[ProjectView]
    total: int


class ProjectCreateRequest(_ProjectSchema):
    name: ProjectName
    code: ProjectCode
    description: str | None = Field(default=None, max_length=1024)


class ProjectUpdateRequest(_ProjectSchema):
    name: ProjectName | None = None
    description: str | None = Field(default=None, max_length=1024)
    is_active: bool | None = None


class ProjectMemberView(_ProjectSchema):
    user_id: UUID
    username: str
    display_name: str
    email: str
    is_active: bool
    roles: list[RoleEnum]


class ProjectMemberListResponse(_ProjectSchema):
    items: list[ProjectMemberView]
    total: int


class ProjectMemberUpsertRequest(_ProjectSchema):
    roles: list[RoleEnum] = Field(min_length=1)
