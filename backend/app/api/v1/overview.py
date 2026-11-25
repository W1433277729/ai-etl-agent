"""总览工作台聚合指标 API。

``GET /api/v1/overview/summary`` 在单个请求内聚合当前租户的资产与运行态势：

- 数据源总数、类型分布、环境分布；
- Pipeline 总数；
- 待审批准备单数（``FROZEN_PENDING_APPROVAL`` + ``PARTIALLY_APPROVED``）；
- 执行运行总数、状态分布与成功率；
- 已探查元数据快照总数。

所有统计均为租户级聚合查询，不返回任何凭据、样本或业务数据明细。
"""

from __future__ import annotations

import inspect
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.security import UserContext
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import ExecutionStatusEnum, PreparationStatusEnum
from app.models.execution import ExecutionRun
from app.models.harness import Preparation
from app.models.pipeline import Pipeline

__all__ = [
    "OverviewCounts",
    "OverviewRepository",
    "OverviewSummaryResponse",
    "SqlAlchemyOverviewRepository",
    "get_overview_repository",
    "router",
]

router = APIRouter(prefix="/api/v1/overview", tags=["overview"])

_PENDING_APPROVAL_STATUSES: Final[tuple[PreparationStatusEnum, ...]] = (
    PreparationStatusEnum.FROZEN_PENDING_APPROVAL,
    PreparationStatusEnum.PARTIALLY_APPROVED,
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


@dataclass(frozen=True, slots=True)
class OverviewCounts:
    """聚合查询的中间结果。"""

    datasource_type_distribution: dict[str, int] = field(default_factory=dict)
    datasource_environment_distribution: dict[str, int] = field(default_factory=dict)
    pipeline_total: int = 0
    pending_approval_total: int = 0
    execution_status_distribution: dict[str, int] = field(default_factory=dict)
    metadata_profile_total: int = 0

    @property
    def datasource_total(self) -> int:
        return sum(self.datasource_type_distribution.values())


class OverviewRepository(Protocol):
    """总览聚合数据访问端口。"""

    async def summarize(
        self,
        tenant_id: uuid.UUID,
        *,
        project_id: uuid.UUID | None = None,
    ) -> OverviewCounts:
        """返回当前租户（或项目）的聚合计数。"""
        ...


def _project_filter(column: Any, project_id: uuid.UUID | None) -> tuple[Any, ...]:
    if project_id is None:
        return ()
    return ((column == project_id) | column.is_(None),)


class SqlAlchemyOverviewRepository:
    """基于 ``AsyncSession`` 的真实聚合查询实现。"""

    def __init__(self, session: AsyncSession) -> None:
        if session is None:
            raise ValueError("OverviewRepository 需要有效的 AsyncSession")
        self._session = session

    async def summarize(
        self,
        tenant_id: uuid.UUID,
        *,
        project_id: uuid.UUID | None = None,
    ) -> OverviewCounts:
        ds_project = _project_filter(DataSource.project_id, project_id)
        exec_project = _project_filter(ExecutionRun.project_id, project_id)
        pipeline_project = _project_filter(Pipeline.project_id, project_id)
        prep_project = _project_filter(Preparation.project_id, project_id)

        type_distribution = await self._grouped_count(
            DataSource.ds_type,
            DataSource.tenant_id == tenant_id,
            *ds_project,
        )
        environment_distribution = await self._grouped_count(
            DataSource.environment,
            DataSource.tenant_id == tenant_id,
            *ds_project,
        )
        execution_distribution = await self._grouped_count(
            ExecutionRun.status,
            ExecutionRun.tenant_id == tenant_id,
            *exec_project,
        )
        pipeline_total = await self._scalar_count(
            select(func.count())
            .select_from(Pipeline)
            .where(Pipeline.tenant_id == tenant_id, *pipeline_project)
        )
        pending_approval_total = await self._scalar_count(
            select(func.count())
            .select_from(Preparation)
            .where(
                Preparation.tenant_id == tenant_id,
                Preparation.status.in_(_PENDING_APPROVAL_STATUSES),
                *prep_project,
            )
        )
        metadata_profile_total = await self._scalar_count(
            select(func.count())
            .select_from(MetadataProfile)
            .join(DataSource, MetadataProfile.datasource_id == DataSource.id)
            .where(DataSource.tenant_id == tenant_id, *ds_project)
        )
        return OverviewCounts(
            datasource_type_distribution=type_distribution,
            datasource_environment_distribution=environment_distribution,
            pipeline_total=pipeline_total,
            pending_approval_total=pending_approval_total,
            execution_status_distribution=execution_distribution,
            metadata_profile_total=metadata_profile_total,
        )

    async def _grouped_count(self, column: Any, *criteria: Any) -> dict[str, int]:
        statement = select(column, func.count()).where(*criteria).group_by(column)
        rows = (await self._session.execute(statement)).all()
        distribution: dict[str, int] = {}
        for key, count in rows:
            label = getattr(key, "value", key)
            distribution[str(label)] = int(count)
        return distribution

    async def _scalar_count(self, statement: Any) -> int:
        value = (await self._session.execute(statement)).scalar_one()
        return int(value or 0)


def get_overview_repository(
    db: AsyncSession = Depends(get_db),
) -> OverviewRepository:
    """默认总览聚合实现（每个请求一个 AsyncSession）。"""
    return SqlAlchemyOverviewRepository(db)


@router.get(
    "/summary",
    response_model=OverviewSummaryResponse,
    summary="总览工作台聚合指标",
)
async def get_overview_summary(
    user: UserContext = Depends(get_project_user_context),
    repository: OverviewRepository = Depends(get_overview_repository),
) -> OverviewSummaryResponse:
    if user.project_id is not None and "project_id" in inspect.signature(repository.summarize).parameters:
        counts = await repository.summarize(user.tenant_id, project_id=user.project_id)
    else:
        counts = await repository.summarize(user.tenant_id)
    distribution = dict(counts.execution_status_distribution)
    execution_total = sum(distribution.values())
    succeeded = distribution.get(ExecutionStatusEnum.SUCCEEDED.value, 0)
    success_rate = round(succeeded / execution_total, 4) if execution_total else 0.0

    return OverviewSummaryResponse(
        tenant_id=user.tenant_id,
        datasource_total=counts.datasource_total,
        datasource_type_distribution=dict(counts.datasource_type_distribution),
        datasource_environment_distribution=dict(counts.datasource_environment_distribution),
        pipeline_total=counts.pipeline_total,
        pending_approval_total=counts.pending_approval_total,
        execution_total=execution_total,
        execution_status_distribution=distribution,
        execution_success_rate=success_rate,
        metadata_profile_total=counts.metadata_profile_total,
        generated_at=datetime.now(UTC),
    )
