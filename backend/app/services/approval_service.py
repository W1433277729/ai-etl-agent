"""轻量审批服务（合并原 PreparationService + ApprovalService）。"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto_canonical import compute_sha256_hex
from app.core.security import UserContext, enforce_separation_of_duties
from app.core.utils import _http_error
from app.harness.pdp import POLICY_DECISION_POINT, PdpBlockedError
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import ApprovalStatusEnum, RoleEnum
from app.models.harness import PipelineApproval
from app.models.pipeline import Pipeline, PipelineVersion
from app.services.audit_service import audit_service

__all__ = ["ApprovalService", "DEFAULT_APPROVAL_TTL_HOURS", "approval_service"]

DEFAULT_APPROVAL_TTL_HOURS = 72


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


class ApprovalService:
    """直接注入 ``AsyncSession`` 的轻量审批编排服务。"""

    async def submit_approval(
        self,
        db: AsyncSession,
        *,
        user: UserContext,
        pipeline_version_id: uuid.UUID,
        comment: str | None = None,
    ) -> PipelineApproval:
        if not user.roles.intersection({RoleEnum.DEVELOPER, RoleEnum.ADMIN}):
            raise _http_error(status.HTTP_403_FORBIDDEN, "RBAC_DEVELOPER_ROLE_REQUIRED")

        version = await db.get(PipelineVersion, pipeline_version_id)
        if version is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        pipeline = await db.get(Pipeline, version.pipeline_id)
        if pipeline is None or pipeline.tenant_id != user.tenant_id:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        if user.project_id is not None and pipeline.project_id not in (None, user.project_id):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")

        source_ds = await db.get(DataSource, pipeline.source_ds_id)
        target_ds = await db.get(DataSource, pipeline.target_ds_id)
        if source_ds is None or target_ds is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "DATASOURCE_NOT_FOUND")

        profiles = list(
            (
                await db.execute(
                    select(MetadataProfile).where(MetadataProfile.datasource_id == source_ds.id)
                )
            )
            .scalars()
            .all()
        )
        decision = POLICY_DECISION_POINT.evaluate(
            version,
            source_ds,
            target_ds,
            profiles,
            expected_tenant_id=user.tenant_id,
        )
        if decision.blocked:
            raise PdpBlockedError(decision.rationale)

        fingerprint = compute_sha256_hex(
            {
                "tenant_id": str(user.tenant_id),
                "pipeline_version_id": str(version.id),
                "version_sha256": version.version_sha256,
                "risk_level": decision.risk_level.value,
                "required_approvals": decision.required_approvals,
            }
        )
        existing = (
            await db.execute(
                select(PipelineApproval).where(
                    PipelineApproval.tenant_id == user.tenant_id,
                    PipelineApproval.version_fingerprint == fingerprint,
                    PipelineApproval.status.in_(
                        [ApprovalStatusEnum.PENDING, ApprovalStatusEnum.PARTIALLY_APPROVED]
                    ),
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_ALREADY_PENDING")

        approval = PipelineApproval(
            id=uuid.uuid4(),
            tenant_id=user.tenant_id,
            project_id=pipeline.project_id,
            pipeline_version_id=version.id,
            requester_id=user.user_id,
            risk_level=decision.risk_level,
            version_fingerprint=fingerprint,
            required_approvals=decision.required_approvals,
            status=ApprovalStatusEnum.PENDING,
            request_comment=comment.strip() if comment else None,
            expires_at=datetime.now(UTC) + timedelta(hours=DEFAULT_APPROVAL_TTL_HOURS),
        )
        db.add(approval)
        await db.flush()

        await audit_service.record(
            db,
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            action="APPROVAL_SUBMITTED",
            resource_type="pipeline_approval",
            resource_id=approval.id,
            artifact_hash=version.version_sha256,
            details_json={
                "pipeline_version_id": str(version.id),
                "risk_level": decision.risk_level.value,
                "required_approvals": decision.required_approvals,
            },
        )
        await db.commit()
        await db.refresh(approval)
        return approval

    async def list_approvals(
        self,
        db: AsyncSession,
        *,
        user: UserContext,
        status_filter: ApprovalStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[PipelineApproval], int]:
        filters = [PipelineApproval.tenant_id == user.tenant_id]
        if user.project_id is not None:
            filters.append(
                (PipelineApproval.project_id == user.project_id)
                | (PipelineApproval.project_id.is_(None))
            )
        if status_filter is not None:
            filters.append(PipelineApproval.status == status_filter)

        total_stmt = select(func.count()).select_from(PipelineApproval).where(*filters)
        total = int((await db.execute(total_stmt)).scalar_one() or 0)

        items_stmt = (
            select(PipelineApproval)
            .where(*filters)
            .order_by(PipelineApproval.created_at.desc(), PipelineApproval.id.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await db.execute(items_stmt)).scalars().all())
        return items, total

    async def decide_approval(
        self,
        db: AsyncSession,
        *,
        user: UserContext,
        approval_id: uuid.UUID,
        decision: Literal["APPROVED", "REJECTED"],
        comment: str | None = None,
    ) -> PipelineApproval:
        approval = (
            await db.execute(
                select(PipelineApproval)
                .where(
                    PipelineApproval.id == approval_id,
                    PipelineApproval.tenant_id == user.tenant_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if approval is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "APPROVAL_NOT_FOUND")
        if user.project_id is not None and approval.project_id not in (None, user.project_id):
            raise _http_error(status.HTTP_404_NOT_FOUND, "APPROVAL_NOT_FOUND")

        if approval.status in {
            ApprovalStatusEnum.APPROVED,
            ApprovalStatusEnum.REJECTED,
            ApprovalStatusEnum.EXPIRED,
        }:
            raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_ALREADY_CLOSED")

        now = datetime.now(UTC)
        if _aware(approval.expires_at) <= now:
            approval.status = ApprovalStatusEnum.EXPIRED
            await db.commit()
            raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_EXPIRED")

        existing_approvers = [
            uid
            for uid in (approval.approver_id, approval.second_approver_id)
            if uid is not None
        ]
        enforce_separation_of_duties(
            requester_id=approval.requester_id,
            existing_approver_ids=existing_approvers,
            current_actor_id=user.user_id,
            actor_roles=user.roles,
        )

        cleaned_comment = comment.strip() if comment else None
        if decision == "REJECTED":
            if approval.approver_id is None:
                approval.approver_id = user.user_id
            else:
                approval.second_approver_id = user.user_id
            approval.status = ApprovalStatusEnum.REJECTED
            approval.decision_comment = cleaned_comment
            approval.decided_at = now
        else:
            if approval.approver_id is None:
                approval.approver_id = user.user_id
                if approval.required_approvals <= 1:
                    approval.status = ApprovalStatusEnum.APPROVED
                    approval.decided_at = now
                else:
                    approval.status = ApprovalStatusEnum.PARTIALLY_APPROVED
            else:
                approval.second_approver_id = user.user_id
                approval.status = ApprovalStatusEnum.APPROVED
                approval.decided_at = now
            if cleaned_comment:
                approval.decision_comment = cleaned_comment

        await audit_service.record(
            db,
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            action=f"APPROVAL_{approval.status.value}",
            resource_type="pipeline_approval",
            resource_id=approval.id,
            artifact_hash=approval.version_fingerprint,
            details_json={
                "decision": decision,
                "required_approvals": approval.required_approvals,
                "status": approval.status.value,
            },
        )
        await db.commit()
        await db.refresh(approval)
        return approval


approval_service = ApprovalService()
