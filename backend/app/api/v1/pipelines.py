"""Pipeline 列表与详情（供 Studio 历史流水线复用）。"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import get_current_project_id
from app.core.security import UserContext, get_current_user
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.studio import (
    PipelineListItem,
    PipelineListResponse,
    StudioPipelineResponse,
)

router = APIRouter(prefix="/api/v1/studio", tags=["pipelines"])


def _allowed(pipeline: Pipeline, user: UserContext, project_id: uuid.UUID | None) -> bool:
    if pipeline.tenant_id != user.tenant_id:
        return False
    if project_id is not None and getattr(pipeline, "project_id", None) not in (
        None,
        project_id,
    ):
        return False
    return True


@router.get(
    "/pipelines",
    response_model=PipelineListResponse,
    summary="查询租户/项目下的 Pipeline 列表",
)
async def list_pipelines(
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> PipelineListResponse:
    stmt = select(Pipeline).where(Pipeline.tenant_id == user.tenant_id)
    if project_id is not None:
        stmt = stmt.where(
            (Pipeline.project_id == project_id) | (Pipeline.project_id.is_(None))
        )
    pipelines = list(
        (await db.execute(stmt.order_by(Pipeline.updated_at.desc()).limit(200))).scalars()
    )
    items: list[PipelineListItem] = []
    for pipeline in pipelines:
        version_total = int(
            (
                await db.execute(
                    select(func.count()).select_from(PipelineVersion).where(
                        PipelineVersion.pipeline_id == pipeline.id
                    )
                )
            ).scalar_one()
        )
        current_sha = None
        if pipeline.current_version_id is not None:
            current_sha = (
                await db.execute(
                    select(PipelineVersion.version_sha256).where(
                        PipelineVersion.id == pipeline.current_version_id
                    )
                )
            ).scalar_one_or_none()
        base = StudioPipelineResponse.model_validate(pipeline)
        items.append(
            PipelineListItem(
                **base.model_dump(),
                project_id=getattr(pipeline, "project_id", None),
                current_version_sha256=current_sha,
                version_total=version_total,
            )
        )
    return PipelineListResponse(items=items, total=len(items))


@router.get(
    "/pipelines/{pipeline_id}",
    response_model=StudioPipelineResponse,
    summary="查询 Pipeline 详情",
)
async def get_pipeline(
    pipeline_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> StudioPipelineResponse:
    pipeline = (
        await db.execute(
            select(Pipeline).where(
                Pipeline.id == pipeline_id,
                Pipeline.tenant_id == user.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if pipeline is None or not _allowed(pipeline, user, project_id):
        raise HTTPException(status_code=404, detail="PIPELINE_NOT_FOUND")
    return StudioPipelineResponse.model_validate(pipeline)
