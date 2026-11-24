"""Pipeline 调度配置 Schema。"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

CronExpression = Annotated[str, StringConstraints(min_length=5, max_length=128)]
Timezone = Annotated[str, StringConstraints(min_length=1, max_length=64)]


class _ScheduleSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PipelineScheduleView(_ScheduleSchema):
    id: UUID
    tenant_id: UUID
    project_id: UUID | None = None
    pipeline_id: UUID
    pipeline_version_id: UUID | None = None
    cron_expression: str
    timezone: str
    enabled: bool
    created_by: UUID
    created_at: datetime | None = None
    updated_at: datetime | None = None


class PipelineScheduleListResponse(_ScheduleSchema):
    items: list[PipelineScheduleView]
    total: int


class PipelineScheduleCreateRequest(_ScheduleSchema):
    cron_expression: CronExpression
    timezone: Timezone = "UTC"
    enabled: bool = True
    pipeline_version_id: UUID | None = None


class PipelineScheduleUpdateRequest(_ScheduleSchema):
    cron_expression: CronExpression | None = None
    timezone: Timezone | None = None
    enabled: bool | None = None
