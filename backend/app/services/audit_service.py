"""轻量只追加审计日志服务（替代原链式哈希 + Ed25519 EvidenceLedger）。"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.harness import AuditLog

__all__ = ["AuditService", "audit_service"]


class AuditService:
    """只追加审计日志写入与查询服务（直接注入 ``AsyncSession``）。"""

    async def record(
        self,
        db: AsyncSession,
        *,
        tenant_id: uuid.UUID,
        actor_id: uuid.UUID,
        action: str,
        resource_type: str,
        resource_id: str | uuid.UUID | None = None,
        artifact_hash: str | None = None,
        details_json: Mapping[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            artifact_hash=artifact_hash,
            details_json=dict(details_json or {}),
        )
        db.add(entry)
        await db.flush()
        return entry

    async def list_logs(
        self,
        db: AsyncSession,
        *,
        tenant_id: uuid.UUID,
        action: str | None = None,
        resource_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditLog], int]:
        filters = [AuditLog.tenant_id == tenant_id]
        if action:
            filters.append(AuditLog.action == action)
        if resource_type:
            filters.append(AuditLog.resource_type == resource_type)

        total_stmt = select(func.count()).select_from(AuditLog).where(*filters)
        total = int((await db.execute(total_stmt)).scalar_one() or 0)

        items_stmt = (
            select(AuditLog)
            .where(*filters)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await db.execute(items_stmt)).scalars().all())
        return items, total


audit_service = AuditService()
