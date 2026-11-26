"""总览工作台聚合指标 API。

``GET /api/v1/overview/summary`` 在单个请求内聚合当前租户的资产与运行态势：

- 数据源总数、类型分布、环境分布；
- Pipeline 总数；
- 待审批单数（``PENDING`` + ``PARTIALLY_APPROVED``）；
- 执行运行总数、状态分布与成功率；
- 已探查元数据快照总数。

所有统计均为租户级聚合查询，不返回任何凭据、样本或业务数据明细。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Final

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.security import UserContext
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import ApprovalStatusEnum, ExecutionStatusEnum
from app.models.execution import ExecutionRun
from app.models.harness import PipelineApproval
from app.models.pipeline import Pipeline

__all__ = [
    "OverviewSummaryResponse",
    "router",
]

router = APIRouter(prefix="/api/v1/overview", tags=["overview"])

_PENDING_APPROVAL_STATUSES: Final[tuple[ApprovalStatusEnum, ...]] = (
    ApprovalStatusEnum.PENDING,
    ApprovalStatusEnum.PARTIALLY_APPROVED,
)


class OverviewSummaryResponse(BaseModel):
    """总览工作台聚合指标响应。"""

    model_config = ConfigDict(extra="forbid")

    tenant_id: uuid.UUID
    datasource_total: int = Field(ge=0)
    datasource_type_distribution: dict[str, int] = Field(default_factory=dict)
    datasource_environment_distribution: dict[str, int] = Field(default_factory=dict)
    pipeline_total: int = Field(ge=0)
    pending_approval_total: int = Field(ge=0)
    execution_total: int = Field(ge=0)
    execution_status_distribution: dict[str, int] = Field(default_factory=dict)
    execution_success_rate: float = Field(ge=0, le=1)
    metadata_profile_total: int = Field(ge=0)
    generated_at: datetime


def _project_filter(column: Any, project_id: uuid.UUID | None) -> tuple[Any, ...]:
    if project_id is None:
        return ()
    return ((column == project_id) | column.is_(None),)


async def _grouped_count(
    db: AsyncSession,
    column: Any,
    *criteria: Any,
) -> dict[str, int]:
    statement = select(column, func.count()).where(*criteria).group_by(column)
    rows = (await db.execute(statement)).all()
    distribution: dict[str, int] = {}
    for key, count in rows:
        label = getattr(key, "value", key)
        distribution[str(label)] = int(count)
    return distribution


async def _scalar_count(db: AsyncSession, statement: Any) -> int:
    value = (await db.execute(statement)).scalar_one()
    return int(value or 0)


@router.get(
    "/summary",
    response_model=OverviewSummaryResponse,
    summary="总览工作台聚合指标",
)
async def get_overview_summary(
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> OverviewSummaryResponse:
    tenant_id = user.tenant_id
    project_id = user.project_id

    ds_project = _project_filter(DataSource.project_id, project_id)
    exec_project = _project_filter(ExecutionRun.project_id, project_id)
    pipeline_project = _project_filter(Pipeline.project_id, project_id)
    approval_project = _project_filter(PipelineApproval.project_id, project_id)

    type_distribution = await _grouped_count(
        db,
        DataSource.ds_type,
        DataSource.tenant_id == tenant_id,
        *ds_project,
    )
    environment_distribution = await _grouped_count(
        db,
        DataSource.environment,
        DataSource.tenant_id == tenant_id,
        *ds_project,
    )
    execution_distribution = await _grouped_count(
        db,
        ExecutionRun.status,
        ExecutionRun.tenant_id == tenant_id,
        *exec_project,
    )
    pipeline_total = await _scalar_count(
        db,
        select(func.count())
        .select_from(Pipeline)
        .where(Pipeline.tenant_id == tenant_id, *pipeline_project),
    )
    pending_approval_total = await _scalar_count(
        db,
        select(func.count())
        .select_from(PipelineApproval)
        .where(
            PipelineApproval.tenant_id == tenant_id,
            PipelineApproval.status.in_(_PENDING_APPROVAL_STATUSES),
            *approval_project,
        ),
    )
    metadata_profile_total = await _scalar_count(
        db,
        select(func.count())
        .select_from(MetadataProfile)
        .join(DataSource, MetadataProfile.datasource_id == DataSource.id)
        .where(DataSource.tenant_id == tenant_id, *ds_project),
    )

    execution_total = sum(execution_distribution.values())
    succeeded = execution_distribution.get(ExecutionStatusEnum.SUCCEEDED.value, 0)
    success_rate = round(succeeded / execution_total, 4) if execution_total else 0.0

    return OverviewSummaryResponse(
        tenant_id=tenant_id,
        datasource_total=sum(type_distribution.values()),
        datasource_type_distribution=type_distribution,
        datasource_environment_distribution=environment_distribution,
        pipeline_total=pipeline_total,
        pending_approval_total=pending_approval_total,
        execution_total=execution_total,
        execution_status_distribution=execution_distribution,
        execution_success_rate=success_rate,
        metadata_profile_total=metadata_profile_total,
        generated_at=datetime.now(UTC),
    )
