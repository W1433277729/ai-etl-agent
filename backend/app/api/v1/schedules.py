"""Pipeline 调度配置 API（Cron 策略存储与查询）。"""

from __future__ import annotations

import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import get_current_project_id
from app.core.security import UserContext, get_current_user, require_roles
from app.models.enums import RoleEnum
from app.models.pipeline import Pipeline, PipelineSchedule, PipelineVersion
from app.schemas.schedule import (
    PipelineScheduleCreateRequest,
    PipelineScheduleListResponse,
    PipelineScheduleUpdateRequest,
    PipelineScheduleView,
)

router = APIRouter(prefix="/api/v1/studio", tags=["schedules"])

_CRON_PATTERN = re.compile(r"^\s*\S+\s+\S+\s+\S+\s+\S+\s+\S+\s*$")


def _view(schedule: PipelineSchedule) -> PipelineScheduleView:
    return PipelineScheduleView(
        id=schedule.id,
        tenant_id=schedule.tenant_id,
        project_id=getattr(schedule, "project_id", None),
        pipeline_id=schedule.pipeline_id,
        pipeline_version_id=schedule.pipeline_version_id,
        cron_expression=schedule.cron_expression,
        timezone=schedule.timezone,
        enabled=schedule.enabled,
        created_by=schedule.created_by,
        created_at=getattr(schedule, "created_at", None),
        updated_at=getattr(schedule, "updated_at", None),
    )


def _validate_cron(value: str) -> str:
    if not _CRON_PATTERN.match(value):
        raise HTTPException(status_code=422, detail="CRON_EXPRESSION_INVALID")
    return value.strip()


async def _pipeline_or_404(
    db: AsyncSession,
    user: UserContext,
    pipeline_id: uuid.UUID,
    project_id: uuid.UUID | None,
) -> Pipeline:
    pipeline = (
        await db.execute(
            select(Pipeline).where(
                Pipeline.id == pipeline_id,
                Pipeline.tenant_id == user.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if pipeline is None:
        raise HTTPException(status_code=404, detail="PIPELINE_NOT_FOUND")
    if project_id is not None and getattr(pipeline, "project_id", None) not in (
        None,
        project_id,
    ):
        raise HTTPException(status_code=404, detail="PIPELINE_NOT_FOUND")
    return pipeline


@router.get(
    "/pipelines/{pipeline_id}/schedules",
    response_model=PipelineScheduleListResponse,
    summary="查询 Pipeline 调度策略",
)
async def list_schedules(
    pipeline_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> PipelineScheduleListResponse:
    await _pipeline_or_404(db, user, pipeline_id, project_id)
    schedules = list(
        (
            await db.execute(
                select(PipelineSchedule)
                .where(
                    PipelineSchedule.pipeline_id == pipeline_id,
                    PipelineSchedule.tenant_id == user.tenant_id,
                )
                .order_by(PipelineSchedule.created_at.asc())
            )
        ).scalars()
    )
    return PipelineScheduleListResponse(
        items=[_view(schedule) for schedule in schedules],
        total=len(schedules),
    )


@router.post(
    "/pipelines/{pipeline_id}/schedules",
    response_model=PipelineScheduleView,
    status_code=status.HTTP_201_CREATED,
    summary="创建或更新 Pipeline 调度策略",
)
async def create_schedule(
    pipeline_id: uuid.UUID,
    payload: PipelineScheduleCreateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    db: AsyncSession = Depends(get_db),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> PipelineScheduleView:
    pipeline = await _pipeline_or_404(db, user, pipeline_id, project_id)
    version_id = payload.pipeline_version_id
    if version_id is not None:
        version = (
            await db.execute(
                select(PipelineVersion.id).where(
                    PipelineVersion.id == version_id,
                    PipelineVersion.pipeline_id == pipeline.id,
                )
            )
        ).scalar_one_or_none()
        if version is None:
            raise HTTPException(status_code=404, detail="PIPELINE_VERSION_NOT_FOUND")

    schedule = PipelineSchedule(
        tenant_id=user.tenant_id,
        project_id=getattr(pipeline, "project_id", None),
        pipeline_id=pipeline.id,
        pipeline_version_id=version_id,
        cron_expression=_validate_cron(payload.cron_expression),
        timezone=payload.timezone,
        enabled=payload.enabled,
        created_by=user.user_id,
    )
    db.add(schedule)
    await db.commit()
    return _view(schedule)


@router.patch(
    "/schedules/{schedule_id}",
    response_model=PipelineScheduleView,
    summary="更新调度策略",
)
async def update_schedule(
    schedule_id: uuid.UUID,
    payload: PipelineScheduleUpdateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    db: AsyncSession = Depends(get_db),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> PipelineScheduleView:
    schedule = (
        await db.execute(
            select(PipelineSchedule).where(
                PipelineSchedule.id == schedule_id,
                PipelineSchedule.tenant_id == user.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if schedule is None:
        raise HTTPException(status_code=404, detail="SCHEDULE_NOT_FOUND")
    if project_id is not None and getattr(schedule, "project_id", None) not in (
        None,
        project_id,
    ):
        raise HTTPException(status_code=404, detail="SCHEDULE_NOT_FOUND")
    if payload.cron_expression is not None:
        schedule.cron_expression = _validate_cron(payload.cron_expression)
    if payload.timezone is not None:
        schedule.timezone = payload.timezone
    if payload.enabled is not None:
        schedule.enabled = payload.enabled
    await db.commit()
    return _view(schedule)


@router.delete(
    "/schedules/{schedule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="删除调度策略",
)
async def delete_schedule(
    schedule_id: uuid.UUID,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    db: AsyncSession = Depends(get_db),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> None:
    schedule = (
        await db.execute(
            select(PipelineSchedule).where(
                PipelineSchedule.id == schedule_id,
                PipelineSchedule.tenant_id == user.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if schedule is None:
        raise HTTPException(status_code=404, detail="SCHEDULE_NOT_FOUND")
    if project_id is not None and getattr(schedule, "project_id", None) not in (
        None,
        project_id,
    ):
        raise HTTPException(status_code=404, detail="SCHEDULE_NOT_FOUND")
    await db.delete(schedule)
    await db.commit()
