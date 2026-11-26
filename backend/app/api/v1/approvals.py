"""轻量审批与审计日志 API。

端点（前缀 ``/api/v1``）：
- ``POST /api/v1/approvals``：提交发布审批申请（PDP 风险评级 + 写入审计日志）
- ``GET  /api/v1/approvals``：查询审批单列表
- ``POST /api/v1/approvals/{approval_id}/decide``：审批人批准或驳回（禁止自批）
- ``GET  /api/v1/audit-logs``：查询只追加审计日志
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.security import UserContext, require_roles
from app.models.enums import ApprovalStatusEnum, RoleEnum
from app.schemas.approval import (
    ApprovalCreateRequest,
    ApprovalDecisionRequest,
    ApprovalListResponse,
    ApprovalView,
    AuditLogListResponse,
    approval_view,
    audit_log_view,
)
from app.services.approval_service import approval_service
from app.services.audit_service import audit_service

__all__ = ["router"]

router = APIRouter(prefix="/api/v1", tags=["approvals"])


@router.post(
    "/approvals",
    response_model=ApprovalView,
    status_code=status.HTTP_201_CREATED,
    summary="提交流水线版本发布审批",
)
async def create_approval(
    payload: ApprovalCreateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.DEVELOPER, RoleEnum.ADMIN)),
    db: AsyncSession = Depends(get_db),
) -> ApprovalView:
    record = await approval_service.submit_approval(
        db,
        user=user,
        pipeline_version_id=payload.pipeline_version_id,
        comment=payload.comment,
    )
    return approval_view(record)


@router.get(
    "/approvals",
    response_model=ApprovalListResponse,
    summary="查询审批单列表",
)
async def list_approvals(
    status_filter: ApprovalStatusEnum | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> ApprovalListResponse:
    items, total = await approval_service.list_approvals(
        db,
        user=user,
        status_filter=status_filter,
        limit=limit,
        offset=offset,
    )
    return ApprovalListResponse(
        items=[approval_view(item) for item in items],
        total=total,
    )


@router.post(
    "/approvals/{approval_id}/decide",
    response_model=ApprovalView,
    summary="审批决策（批准或驳回，强制禁止自批）",
)
async def decide_approval(
    approval_id: uuid.UUID,
    payload: ApprovalDecisionRequest,
    user: UserContext = Depends(require_roles(RoleEnum.APPROVER, RoleEnum.ADMIN)),
    db: AsyncSession = Depends(get_db),
) -> ApprovalView:
    record = await approval_service.decide_approval(
        db,
        user=user,
        approval_id=approval_id,
        decision=payload.decision,
        comment=payload.comment,
    )
    return approval_view(record)


@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    summary="查询只追加审计日志",
)
async def list_audit_logs(
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: UserContext = Depends(get_project_user_context),
    db: AsyncSession = Depends(get_db),
) -> AuditLogListResponse:
    items, total = await audit_service.list_logs(
        db,
        tenant_id=user.tenant_id,
        action=action,
        resource_type=resource_type,
        limit=limit,
        offset=offset,
    )
    return AuditLogListResponse(
        items=[audit_log_view(item) for item in items],
        total=total,
    )
