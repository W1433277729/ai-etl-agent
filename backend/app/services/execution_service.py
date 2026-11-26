"""轻量执行触发与运维控制服务（替代原 ToolBroker + Outbox）。"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from fastapi import status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import UserContext
from app.core.utils import _http_error
from app.harness.pdp import POLICY_DECISION_POINT, PdpBlockedError
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import ApprovalStatusEnum, EnvironmentEnum, ExecutionStatusEnum, RoleEnum
from app.models.execution import ExecutionRun
from app.models.harness import PipelineApproval
from app.models.pipeline import Pipeline, PipelineVersion
from app.services.audit_service import audit_service

__all__ = ["ExecutionService", "execution_service"]

logger = logging.getLogger(__name__)

EXECUTE_PIPELINE_TASK_NAME = "app.worker.tasks.execute_pipeline_task"
ABORTABLE_STATUSES = frozenset(
    {
        ExecutionStatusEnum.QUEUED,
        ExecutionStatusEnum.STARTING,
        ExecutionStatusEnum.RUNNING_SHADOW,
        ExecutionStatusEnum.VERIFYING_QUALITY,
    }
)
ROLLBACKABLE_STATUSES = frozenset(
    {
        ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
        ExecutionStatusEnum.FAILED_ENGINE,
    }
)


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _dispatch_execute_task(run_id: uuid.UUID, tenant_id: uuid.UUID) -> bool:
    """commit() 后投递 Celery 执行任务；本地无 Celery/Redis 时仅记录告警不阻断 API。"""
    try:
        from celery import Celery

        settings = get_settings()
        app = Celery("etl_agent_dispatch", broker=settings.redis_url)
        app.send_task(
            EXECUTE_PIPELINE_TASK_NAME,
            args=[str(run_id), str(tenant_id)],
            queue="etl_agent",
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("celery_dispatch_skipped run_id=%s error=%s", run_id, type(exc).__name__)
        return False


class ExecutionService:
    """直接注入 ``AsyncSession`` 的执行触发、中断与回滚服务。"""

    async def trigger_execution(
        self,
        db: AsyncSession,
        *,
        user: UserContext,
        pipeline_version_id: uuid.UUID,
        approval_id: uuid.UUID | None = None,
    ) -> tuple[ExecutionRun, uuid.UUID, bool]:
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

        resolved_approval_id: uuid.UUID | None = None
        if approval_id is not None:
            approval = await db.get(PipelineApproval, approval_id)
            if (
                approval is None
                or approval.tenant_id != user.tenant_id
                or approval.pipeline_version_id != version.id
            ):
                raise _http_error(status.HTTP_404_NOT_FOUND, "APPROVAL_NOT_FOUND")
            if approval.status is not ApprovalStatusEnum.APPROVED:
                raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_NOT_APPROVED")
            if _aware(approval.expires_at) <= datetime.now(UTC):
                raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_EXPIRED")
            resolved_approval_id = approval.id
        elif decision.environment is not EnvironmentEnum.DEV:
            raise _http_error(status.HTTP_403_FORBIDDEN, "APPROVAL_REQUIRED_FOR_NON_DEV")

        run = ExecutionRun(
            id=uuid.uuid4(),
            tenant_id=user.tenant_id,
            project_id=pipeline.project_id,
            pipeline_version_id=version.id,
            approval_id=resolved_approval_id,
            operator_id=user.user_id,
            status=ExecutionStatusEnum.QUEUED,
        )
        db.add(run)
        await db.flush()

        audit_entry = await audit_service.record(
            db,
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            action="EXECUTION_TRIGGERED",
            resource_type="execution_run",
            resource_id=run.id,
            artifact_hash=version.version_sha256,
            details_json={
                "pipeline_version_id": str(version.id),
                "approval_id": str(resolved_approval_id) if resolved_approval_id else None,
                "environment": decision.environment.value,
            },
        )
        await db.commit()
        await db.refresh(run)

        dispatched = _dispatch_execute_task(run.id, user.tenant_id)
        return run, audit_entry.id, dispatched

    async def abort_execution(
        self,
        db: AsyncSession,
        *,
        user: UserContext,
        run_id: uuid.UUID,
        reason: str,
    ) -> tuple[ExecutionRun, uuid.UUID]:
        if not user.roles.intersection({RoleEnum.DEVELOPER, RoleEnum.ADMIN}):
            raise _http_error(status.HTTP_403_FORBIDDEN, "RBAC_OPERATOR_ROLE_REQUIRED")

        run = (
            await db.execute(
                select(ExecutionRun)
                .where(
                    ExecutionRun.id == run_id,
                    ExecutionRun.tenant_id == user.tenant_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if run is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "EXECUTION_RUN_NOT_FOUND")
        if run.status not in ABORTABLE_STATUSES:
            raise _http_error(status.HTTP_409_CONFLICT, "EXECUTION_NOT_ABORTABLE")

        run.status = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
        run.finished_at = datetime.now(UTC)
        audit_entry = await audit_service.record(
            db,
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            action="EXECUTION_ABORTED",
            resource_type="execution_run",
            resource_id=run.id,
            details_json={"reason": reason},
        )
        await db.commit()
        await db.refresh(run)
        return run, audit_entry.id

    async def rollback_execution(
        self,
        db: AsyncSession,
        *,
        user: UserContext,
        run_id: uuid.UUID,
        reason: str | None = None,
    ) -> tuple[ExecutionRun, uuid.UUID]:
        if not user.roles.intersection({RoleEnum.DEVELOPER, RoleEnum.ADMIN}):
            raise _http_error(status.HTTP_403_FORBIDDEN, "RBAC_OPERATOR_ROLE_REQUIRED")

        run = (
            await db.execute(
                select(ExecutionRun)
                .where(
                    ExecutionRun.id == run_id,
                    ExecutionRun.tenant_id == user.tenant_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if run is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "EXECUTION_RUN_NOT_FOUND")
        if run.status not in ROLLBACKABLE_STATUSES:
            raise _http_error(status.HTTP_409_CONFLICT, "EXECUTION_NOT_ROLLBACKABLE")

        run.status = ExecutionStatusEnum.ROLLED_BACK
        run.finished_at = datetime.now(UTC)
        audit_entry = await audit_service.record(
            db,
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            action="EXECUTION_ROLLED_BACK",
            resource_type="execution_run",
            resource_id=run.id,
            details_json={"reason": reason or ""},
        )
        await db.commit()
        await db.refresh(run)
        return run, audit_entry.id


execution_service = ExecutionService()
