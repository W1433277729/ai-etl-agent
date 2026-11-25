"""Prepare 阶段：影响范围/预算/回滚计划推导、准备单指纹冻结与账本记账。

实现项目分析文档 **1.3.2** 的准备单指纹公式：

```python
preparation_fingerprint = sha256(canonical_json({
    "data_sensitivity_level", "environment", "maker_id", "pipeline_version_sha256",
    "pdp_risk_level", "resource_scope", "rollback_plan", "secret_refs", "tenant_id",
}))
```

安全约定：

- 校验操作人具备 ``MAKER`` 角色、``PipelineVersion.gate_status == PASSED``、
  版本/数据源与操作人同租户；
- **零外部副作用**：Prepare 只写入 ``preparations`` / ``approval_slots`` /
  ``evidence_ledger``，绝不创建 ``execution_runs``、``capability_tokens`` 或
  ``transactional_outbox`` 记录；
- 准备单一旦冻结即不可变：重复提交同一指纹会被拒绝
  （``PREPARATION_ALREADY_FROZEN``）。

持久化通过 ``HarnessStore`` 端口注入：生产实现 ``SqlAlchemyHarnessStore`` 使用真实
``AsyncSession`` 并对准备单/审批槽位执行 ``SELECT ... FOR UPDATE`` 行锁；测试使用
等价内存实现（与 T3.4 Studio 的仓储端口策略一致）。
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from fastapi import HTTPException, status
from pydantic import ValidationError
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto_canonical import compute_sha256_hex
from app.core.security import UserContext
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.pdp import PdpBlockedError, PolicyDecisionPoint
from app.models.datasource import DataSource, MetadataProfile, SecretReference
from app.models.enums import (
    ApprovalDecisionEnum,
    ApprovalSlotTypeEnum,
    CapabilityTokenStatusEnum,
    EnvironmentEnum,
    OutboxStatusEnum,
    PreparationStatusEnum,
    RiskLevelEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.models.execution import ExecutionRun
from app.models.harness import (
    ApprovalSlot,
    CapabilityToken,
    EvidenceLedger,
    Preparation,
    TransactionalOutbox,
)
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.etl_plan import EtlPlan
from app.schemas.harness import (
    ApprovalSlotView,
    PreparationListResponse,
    PreparationView,
)

__all__ = [
    "DEFAULT_PREPARATION_TTL_MINUTES",
    "PREPARATION_FROZEN",
    "HarnessStore",
    "PreparationService",
    "SLOT_REQUIRED_ROLE",
    "SqlAlchemyHarnessStore",
    "build_preparation_fingerprint_payload",
    "compute_preparation_fingerprint",
    "derive_budget_quota",
    "derive_resource_scope",
    "derive_rollback_plan",
    "preparation_view",
    "public_resource_scope",
]

DEFAULT_PREPARATION_TTL_MINUTES = 60
PREPARATION_FROZEN = "PREPARATION_FROZEN"

# 审批槽位 -> 强制审批角色（严格匹配，不允许越权代批）
SLOT_REQUIRED_ROLE: Mapping[ApprovalSlotTypeEnum, RoleEnum] = {
    ApprovalSlotTypeEnum.DATA_REVIEW: RoleEnum.DATA_APPROVER,
    ApprovalSlotTypeEnum.SECURITY_REVIEW: RoleEnum.SECURITY_APPROVER,
}

_PUBLIC_SCOPE_KEYS = ("source_tables", "target_table", "shadow_table", "error_table")
_ACTIVE_PREPARATION_STATUSES: frozenset[PreparationStatusEnum] = frozenset(
    {
        PreparationStatusEnum.FROZEN_PENDING_APPROVAL,
        PreparationStatusEnum.PARTIALLY_APPROVED,
        PreparationStatusEnum.FULLY_APPROVED,
    }
)


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------
def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> str:
    return str(value.value) if hasattr(value, "value") else str(value)


def _http_error(status_code: int, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=code)


def _as_uuid(value: Any) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


# ---------------------------------------------------------------------------
# 1.3.2 准备单指纹（纯函数，便于独立复算审计）
# ---------------------------------------------------------------------------
def public_resource_scope(stored_scope: Mapping[str, Any]) -> dict[str, Any]:
    """从持久化信封中提取参与指纹计算的公开影响范围字段。"""
    if not isinstance(stored_scope, Mapping):
        return {}
    return {key: stored_scope[key] for key in _PUBLIC_SCOPE_KEYS if key in stored_scope}


def build_preparation_fingerprint_payload(
    *,
    tenant_id: uuid.UUID,
    maker_id: uuid.UUID,
    pipeline_version_sha256: str,
    pdp_risk_level: RiskLevelEnum | str,
    environment: EnvironmentEnum | str,
    data_sensitivity_level: SensitivityLevelEnum | str,
    resource_scope: Mapping[str, Any],
    budget_quota: Mapping[str, Any] | None = None,
    rollback_plan: Mapping[str, Any],
    secret_refs: Sequence[str],
) -> dict[str, Any]:
    """构造 1.3.2 节准备单指纹载荷（字段名与顺序无关，Canonical JSON 排序）。"""
    return {
        "budget_quota": dict(budget_quota or {}),
        "data_sensitivity_level": _enum_value(data_sensitivity_level),
        "environment": _enum_value(environment),
        "maker_id": str(maker_id),
        "pipeline_version_sha256": str(pipeline_version_sha256),
        "pdp_risk_level": _enum_value(pdp_risk_level),
        "resource_scope": dict(resource_scope),
        "rollback_plan": dict(rollback_plan),
        "secret_refs": sorted(str(ref) for ref in secret_refs),
        "tenant_id": str(tenant_id),
    }


def compute_preparation_fingerprint(
    *,
    tenant_id: uuid.UUID,
    maker_id: uuid.UUID,
    pipeline_version_sha256: str,
    pdp_risk_level: RiskLevelEnum | str,
    environment: EnvironmentEnum | str,
    data_sensitivity_level: SensitivityLevelEnum | str,
    resource_scope: Mapping[str, Any],
    budget_quota: Mapping[str, Any] | None = None,
    rollback_plan: Mapping[str, Any],
    secret_refs: Sequence[str],
) -> str:
    """按 1.3.2 公式计算 ``preparation_fingerprint``（64 位 SHA256）。"""
    return compute_sha256_hex(
        build_preparation_fingerprint_payload(
            tenant_id=tenant_id,
            maker_id=maker_id,
            pipeline_version_sha256=pipeline_version_sha256,
            pdp_risk_level=pdp_risk_level,
            environment=environment,
            data_sensitivity_level=data_sensitivity_level,
            resource_scope=resource_scope,
            budget_quota=budget_quota,
            rollback_plan=rollback_plan,
            secret_refs=secret_refs,
        )
    )


# ---------------------------------------------------------------------------
# 影响范围 / 预算 / 回滚计划推导
# ---------------------------------------------------------------------------
def _load_plan(version: Any) -> EtlPlan:
    payload = _attr(version, "etl_plan_json", None)
    if not isinstance(payload, Mapping):
        raise _http_error(status.HTTP_409_CONFLICT, "PIPELINE_VERSION_INVALID")
    try:
        return EtlPlan.model_validate(dict(payload))
    except ValidationError as exc:
        raise _http_error(status.HTTP_409_CONFLICT, "PIPELINE_VERSION_INVALID") from exc


def _qualify(database_name: Any, table_name: str) -> str:
    database = str(database_name or "").strip()
    return f"{database}.{table_name}" if database else table_name


def derive_resource_scope(
    plan: EtlPlan,
    source_ds: Any,
    target_ds: Any,
) -> dict[str, Any]:
    """推导真实影响范围（源表/影子表/正式表/错误分流表，均带库名前缀）。"""
    source_database = _attr(source_ds, "database_name", "")
    target_database = _attr(target_ds, "database_name", "")
    return {
        "source_tables": [
            _qualify(source_database, table_name) for table_name in plan.source_tables
        ],
        "target_table": _qualify(target_database, plan.target_table),
        "shadow_table": _qualify(target_database, plan.shadow_table),
        "error_table": _qualify(target_database, plan.error_table),
    }


def derive_budget_quota(
    version: Any,
    *,
    estimated_impact_rows: int,
) -> dict[str, Any]:
    """从冻结的 ``RuntimeSupervisionContract`` 复制运行预算（不可在审批中被放宽）。"""
    supervision = _attr(version, "supervision_contract_json", {}) or {}
    if not isinstance(supervision, Mapping):
        supervision = {}
    quota: dict[str, Any] = {}
    for key in (
        "max_execution_seconds",
        "max_amplification_ratio",
        "max_read_rows",
        "max_rejection_rate",
        "max_write_bytes",
    ):
        if key in supervision:
            quota[key] = supervision[key]
    quota["estimated_impact_rows"] = int(estimated_impact_rows)
    quota["frozen_from"] = "pipeline_versions.supervision_contract_json"
    return quota


def derive_rollback_plan(
    resource_scope: Mapping[str, Any],
    plan: EtlPlan,
) -> dict[str, Any]:
    """推导受管回滚计划：正式表在原子 Swap 前零写入，回滚只清理影子/错误表。"""
    shadow_table = str(resource_scope["shadow_table"])
    error_table = str(resource_scope["error_table"])
    return {
        "strategy": "DROP_SHADOW_AND_KEEP_TARGET",
        "cleanup_sql": [
            f"DROP TABLE IF EXISTS {shadow_table};",
            f"TRUNCATE TABLE {error_table};",
        ],
        "target_table": str(resource_scope["target_table"]),
        "shadow_table": shadow_table,
        "error_table": error_table,
        "target_untouched_until_atomic_swap": True,
        "restore_hint": (
            "正式表在原子 Swap 前不写入任何数据；回滚仅清理影子表与错误分流表，"
            "如需恢复请重新走 prepare -> approve -> commit 流程。"
        ),
        "write_mode": str(getattr(plan, "write_mode", "SHADOW_ATOMIC_SWAP")),
    }


# ---------------------------------------------------------------------------
# 持久化端口
# ---------------------------------------------------------------------------
class HarnessStore(Protocol):
    """Harness 三阶段协议的持久化端口（仅 I/O）。"""

    async def get_pipeline_version(
        self,
        version_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None: ...

    async def get_pipeline(self, pipeline_id: uuid.UUID) -> Any | None: ...

    async def get_datasource(self, datasource_id: uuid.UUID) -> Any | None: ...

    async def get_secret_reference(self, secret_reference_id: uuid.UUID) -> Any | None: ...

    async def list_metadata_profiles(
        self,
        datasource_ids: Sequence[uuid.UUID],
    ) -> Sequence[Any]: ...

    async def find_preparation_by_fingerprint(self, fingerprint: str) -> Any | None: ...

    async def add_preparation(self, preparation: Any) -> Any: ...

    async def add_approval_slots(self, slots: Sequence[Any]) -> None: ...

    async def get_preparation(self, preparation_id: uuid.UUID) -> Any | None: ...

    async def lock_preparation(self, preparation_id: uuid.UUID) -> Any | None: ...

    async def list_approval_slots(
        self,
        preparation_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Sequence[Any]: ...

    async def list_preparations(
        self,
        tenant_id: uuid.UUID,
        *,
        status: PreparationStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[Any]: ...

    async def count_preparations(
        self,
        tenant_id: uuid.UUID,
        *,
        status: PreparationStatusEnum | None = None,
    ) -> int: ...

    async def add_capability_token(self, token: Any) -> Any: ...

    async def get_capability_token(
        self,
        jti: str,
        *,
        for_update: bool = False,
    ) -> Any | None: ...

    async def consume_capability_token(
        self,
        jti: str,
        *,
        run_id: uuid.UUID | None,
        now: datetime,
    ) -> int: ...

    async def add_execution_run(self, run: Any) -> Any: ...

    async def add_outbox_event(self, event: Any) -> Any: ...

    async def list_pending_outbox_events(
        self,
        *,
        now: datetime,
        limit: int = 50,
    ) -> Sequence[Any]: ...

    async def lock_outbox_event(self, event_id: uuid.UUID) -> Any | None: ...

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None: ...

    async def add_ledger_entry(self, entry: Mapping[str, Any]) -> Any: ...

    async def list_ledger_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> Sequence[Any]: ...

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int: ...

    async def flush(self) -> None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SqlAlchemyHarnessStore:
    """``HarnessStore`` 的 SQLAlchemy 2.0 异步实现（请求级单一事务）。

    所有 ``lock_*`` 方法均使用 ``SELECT ... FOR UPDATE`` 行级锁（PostgreSQL），
    ``consume_capability_token`` 使用 ``UPDATE ... WHERE status='ISSUED' AND
    expires_at > now()`` 的条件更新并以 ``rowcount`` 作为唯一消费判据。
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @property
    def session(self) -> AsyncSession:
        return self._session

    # --------------------------------------------------------------- pipeline
    async def get_pipeline_version(
        self,
        version_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        stmt = select(PipelineVersion).where(PipelineVersion.id == version_id)
        if for_update:
            stmt = stmt.with_for_update()
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_pipeline(self, pipeline_id: uuid.UUID) -> Any | None:
        stmt = select(Pipeline).where(Pipeline.id == pipeline_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_datasource(self, datasource_id: uuid.UUID) -> Any | None:
        stmt = select(DataSource).where(DataSource.id == datasource_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_secret_reference(self, secret_reference_id: uuid.UUID) -> Any | None:
        stmt = select(SecretReference).where(SecretReference.id == secret_reference_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_metadata_profiles(
        self,
        datasource_ids: Sequence[uuid.UUID],
    ) -> Sequence[Any]:
        ids = list(dict.fromkeys(datasource_ids))
        if not ids:
            return []
        stmt = select(MetadataProfile).where(MetadataProfile.datasource_id.in_(ids))
        return list((await self._session.execute(stmt)).scalars().all())

    # ------------------------------------------------------------ preparation
    async def find_preparation_by_fingerprint(self, fingerprint: str) -> Any | None:
        stmt = (
            select(Preparation)
            .where(
                Preparation.preparation_fingerprint == fingerprint,
                Preparation.status.in_(_ACTIVE_PREPARATION_STATUSES),
            )
            .limit(1)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def add_preparation(self, preparation: Any) -> Any:
        self._session.add(preparation)
        await self._session.flush()
        return preparation

    async def add_approval_slots(self, slots: Sequence[Any]) -> None:
        self._session.add_all(list(slots))
        await self._session.flush()

    async def get_preparation(self, preparation_id: uuid.UUID) -> Any | None:
        stmt = select(Preparation).where(Preparation.id == preparation_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def lock_preparation(self, preparation_id: uuid.UUID) -> Any | None:
        stmt = select(Preparation).where(Preparation.id == preparation_id).with_for_update()
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_approval_slots(
        self,
        preparation_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Sequence[Any]:
        stmt = (
            select(ApprovalSlot)
            .where(ApprovalSlot.preparation_id == preparation_id)
            .order_by(ApprovalSlot.slot_type.asc())
        )
        if for_update:
            stmt = stmt.with_for_update()
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_preparations(
        self,
        tenant_id: uuid.UUID,
        *,
        status: PreparationStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[Any]:
        stmt = select(Preparation).where(Preparation.tenant_id == tenant_id)
        if status is not None:
            stmt = stmt.where(Preparation.status == status)
        stmt = (
            stmt.order_by(Preparation.created_at.desc())
            .limit(max(1, min(int(limit), 200)))
            .offset(max(0, int(offset)))
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def count_preparations(
        self,
        tenant_id: uuid.UUID,
        *,
        status: PreparationStatusEnum | None = None,
    ) -> int:
        stmt = (
            select(func.count()).select_from(Preparation).where(Preparation.tenant_id == tenant_id)
        )
        if status is not None:
            stmt = stmt.where(Preparation.status == status)
        return int((await self._session.execute(stmt)).scalar_one())

    # --------------------------------------------------------------- tokens
    async def add_capability_token(self, token: Any) -> Any:
        self._session.add(token)
        await self._session.flush()
        return token

    async def get_capability_token(
        self,
        jti: str,
        *,
        for_update: bool = False,
    ) -> Any | None:
        stmt = select(CapabilityToken).where(CapabilityToken.jti == jti)
        if for_update:
            stmt = stmt.with_for_update()
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def consume_capability_token(
        self,
        jti: str,
        *,
        run_id: uuid.UUID | None,
        now: datetime,
    ) -> int:
        stmt = (
            update(CapabilityToken)
            .where(
                CapabilityToken.jti == jti,
                CapabilityToken.status == CapabilityTokenStatusEnum.ISSUED,
                CapabilityToken.expires_at > now,
            )
            .values(
                status=CapabilityTokenStatusEnum.CONSUMED,
                consumed_at=now,
                consumed_by_run_id=run_id,
            )
        )
        result = await self._session.execute(stmt)
        return int(result.rowcount or 0)

    # -------------------------------------------------------------- execution
    async def get_execution_run(
        self,
        run_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        stmt = select(ExecutionRun).where(ExecutionRun.id == run_id)
        if for_update:
            stmt = stmt.with_for_update()
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def add_execution_run(self, run: Any) -> Any:
        self._session.add(run)
        await self._session.flush()
        return run

    async def add_outbox_event(self, event: Any) -> Any:
        self._session.add(event)
        await self._session.flush()
        return event

    async def list_pending_outbox_events(
        self,
        *,
        now: datetime,
        limit: int = 50,
    ) -> Sequence[Any]:
        stmt = (
            select(TransactionalOutbox)
            .where(
                TransactionalOutbox.status == OutboxStatusEnum.PENDING,
                or_(
                    TransactionalOutbox.next_retry_at.is_(None),
                    TransactionalOutbox.next_retry_at <= now,
                ),
            )
            .order_by(TransactionalOutbox.created_at.asc())
            .limit(max(1, int(limit)))
            .with_for_update(skip_locked=True)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def lock_outbox_event(self, event_id: uuid.UUID) -> Any | None:
        stmt = (
            select(TransactionalOutbox).where(TransactionalOutbox.id == event_id).with_for_update()
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    # ---------------------------------------------------------------- ledger
    async def acquire_tenant_ledger_lock(self, tenant_id: uuid.UUID) -> None:
        """在 PostgreSQL 事务内获取租户级咨询锁，串行化账本追加（SQLite 安全跳过）。"""
        bind = self._session.get_bind()
        dialect_name = bind.dialect.name if bind is not None else ""
        if dialect_name == "postgresql":
            await self._session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:tenant_id))"),
                {"tenant_id": str(tenant_id)},
            )

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        stmt = (
            select(EvidenceLedger)
            .where(EvidenceLedger.tenant_id == tenant_id)
            .order_by(EvidenceLedger.seq_no.desc())
            .limit(1)
        )
        if for_update:
            stmt = stmt.with_for_update()
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def add_ledger_entry(self, entry: Mapping[str, Any]) -> Any:
        record = EvidenceLedger(**dict(entry))
        self._session.add(record)
        await self._session.flush()
        return record

    async def list_ledger_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> Sequence[Any]:
        stmt = (
            select(EvidenceLedger)
            .where(EvidenceLedger.tenant_id == tenant_id)
            .order_by(EvidenceLedger.seq_no.asc())
            .offset(max(0, int(offset)))
        )
        if limit is not None:
            stmt = stmt.limit(max(1, int(limit)))
        return list((await self._session.execute(stmt)).scalars().all())

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int:
        stmt = (
            select(func.count())
            .select_from(EvidenceLedger)
            .where(EvidenceLedger.tenant_id == tenant_id)
        )
        return int((await self._session.execute(stmt)).scalar_one())

    # ------------------------------------------------------------- transaction
    async def flush(self) -> None:
        await self._session.flush()

    async def commit(self) -> None:
        await self._session.commit()

    async def rollback(self) -> None:
        await self._session.rollback()


# ---------------------------------------------------------------------------
# 准备单视图投影
# ---------------------------------------------------------------------------
def _slot_sort_key(slot: Any) -> tuple[int, str]:
    order = {
        ApprovalSlotTypeEnum.DATA_REVIEW.value: 0,
        ApprovalSlotTypeEnum.SECURITY_REVIEW.value: 1,
    }
    slot_type = _enum_value(_attr(slot, "slot_type", ""))
    return (order.get(slot_type, 9), slot_type)


def _slot_view(slot: Any) -> ApprovalSlotView:
    return ApprovalSlotView(
        id=_as_uuid(_attr(slot, "id")),
        slot_type=ApprovalSlotTypeEnum(_enum_value(_attr(slot, "slot_type"))),
        required_role=RoleEnum(_enum_value(_attr(slot, "required_role"))),
        approver_id=(
            _as_uuid(_attr(slot, "approver_id")) if _attr(slot, "approver_id") is not None else None
        ),
        decision=ApprovalDecisionEnum(_enum_value(_attr(slot, "decision", "PENDING"))),
        comment=_attr(slot, "comment"),
        decided_at=_attr(slot, "decided_at"),
        signature_hash=_attr(slot, "signature_hash"),
    )


def preparation_view(preparation: Any, slots: Sequence[Any]) -> PreparationView:
    """把准备单 + 审批槽位投影为 API 视图（含冻结信封中的元信息）。"""
    stored_scope = _attr(preparation, "resource_scope_json", {}) or {}
    if not isinstance(stored_scope, Mapping):
        stored_scope = {}
    environment_value = stored_scope.get("_environment") or EnvironmentEnum.PROD.value
    secret_refs = list(stored_scope.get("_secret_refs") or [])
    rationale = list(stored_scope.get("_pdp_rationale") or [])
    estimated_rows = int(stored_scope.get("_estimated_impact_rows") or 0)
    pipeline_id_value = stored_scope.get("_pipeline_id")

    now = datetime.now(UTC)
    expires_at = _attr(preparation, "expires_at")
    if isinstance(expires_at, datetime) and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    status_value = PreparationStatusEnum(_enum_value(_attr(preparation, "status")))
    can_commit = (
        status_value is PreparationStatusEnum.FULLY_APPROVED
        and isinstance(expires_at, datetime)
        and now < expires_at
    )

    return PreparationView(
        id=_as_uuid(_attr(preparation, "id")),
        tenant_id=_as_uuid(_attr(preparation, "tenant_id")),
        pipeline_id=(_as_uuid(pipeline_id_value) if pipeline_id_value is not None else None),
        pipeline_version_id=_as_uuid(_attr(preparation, "pipeline_version_id")),
        maker_id=_as_uuid(_attr(preparation, "maker_id")),
        status=status_value,
        pdp_risk_level=RiskLevelEnum(_enum_value(_attr(preparation, "pdp_risk_level"))),
        preparation_fingerprint=str(_attr(preparation, "preparation_fingerprint")),
        environment=EnvironmentEnum(str(environment_value)),
        data_sensitivity_level=SensitivityLevelEnum(
            _enum_value(_attr(preparation, "data_sensitivity_level"))
        ),
        resource_scope=public_resource_scope(stored_scope),
        budget_quota=dict(_attr(preparation, "budget_quota_json", {}) or {}),
        rollback_plan=dict(_attr(preparation, "rollback_plan_json", {}) or {}),
        secret_refs=[str(ref) for ref in secret_refs],
        estimated_impact_rows=estimated_rows,
        pdp_rationale=[str(item) for item in rationale],
        approval_slots=[_slot_view(slot) for slot in sorted(slots, key=_slot_sort_key)],
        expires_at=expires_at or now,
        created_at=_attr(preparation, "created_at") or now,
        can_commit=bool(can_commit),
    )


# ---------------------------------------------------------------------------
# 服务
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class PreparationService:
    """Prepare 阶段编排：评级 -> 推导 -> 指纹冻结 -> 账本记账。"""

    ledger: EvidenceLedgerService
    pdp: PolicyDecisionPoint = field(default_factory=PolicyDecisionPoint)

    # ----------------------------------------------------------------- prepare
    async def prepare(
        self,
        db: HarnessStore,
        *,
        user: UserContext,
        pipeline_version_id: uuid.UUID,
        expires_in_minutes: int = DEFAULT_PREPARATION_TTL_MINUTES,
        justification: str | None = None,
    ) -> PreparationView:
        """冻结准备单；本方法**不产生任何外部作业副作用**。"""
        if RoleEnum.MAKER not in user.roles:
            raise _http_error(status.HTTP_403_FORBIDDEN, "RBAC_MAKER_ROLE_REQUIRED")
        if not isinstance(expires_in_minutes, int) or not 5 <= expires_in_minutes <= 1440:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "PREPARATION_TTL_INVALID",
            )

        version = await db.get_pipeline_version(pipeline_version_id, for_update=True)
        if version is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")

        pipeline = await db.get_pipeline(_as_uuid(_attr(version, "pipeline_id")))
        if pipeline is None or _as_uuid(_attr(pipeline, "tenant_id")) != user.tenant_id:
            # 跨租户一律 404，避免存在性探测。
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        if user.project_id is not None and _attr(pipeline, "project_id", None) not in (
            None,
            user.project_id,
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")

        source_ds = await db.get_datasource(_as_uuid(_attr(pipeline, "source_ds_id")))
        target_ds = await db.get_datasource(_as_uuid(_attr(pipeline, "target_ds_id")))
        if source_ds is None or target_ds is None:
            raise _http_error(status.HTTP_409_CONFLICT, "DATASOURCE_NOT_FOUND")

        profiles = await db.list_metadata_profiles(
            [
                _as_uuid(_attr(source_ds, "id")),
                _as_uuid(_attr(target_ds, "id")),
            ]
        )
        secret_refs = await self._collect_secret_refs(
            db,
            tenant_id=user.tenant_id,
            datasources=(source_ds, target_ds),
        )

        decision = self.pdp.evaluate(
            version,
            source_ds,
            target_ds,
            profiles,
            expected_tenant_id=user.tenant_id,
        )
        if decision.blocked:
            raise PdpBlockedError(decision.rationale)

        plan = _load_plan(version)
        resource_scope = derive_resource_scope(plan, source_ds, target_ds)
        rollback_plan = derive_rollback_plan(resource_scope, plan)
        budget_quota = derive_budget_quota(
            version,
            estimated_impact_rows=decision.estimated_impact_rows,
        )
        fingerprint = compute_preparation_fingerprint(
            tenant_id=user.tenant_id,
            maker_id=user.user_id,
            pipeline_version_sha256=str(_attr(version, "version_sha256")),
            pdp_risk_level=decision.risk_level,
            environment=decision.environment,
            data_sensitivity_level=decision.data_sensitivity_level,
            resource_scope=resource_scope,
            budget_quota=budget_quota,
            rollback_plan=rollback_plan,
            secret_refs=secret_refs,
        )

        existing = await db.find_preparation_by_fingerprint(fingerprint)
        if existing is not None:
            existing_status = PreparationStatusEnum(_enum_value(_attr(existing, "status")))
            if existing_status in _ACTIVE_PREPARATION_STATUSES:
                raise _http_error(status.HTTP_409_CONFLICT, "PREPARATION_ALREADY_FROZEN")

        now = datetime.now(UTC)
        preparation_id = uuid.uuid4()
        expires_at = now + timedelta(minutes=expires_in_minutes)
        stored_scope: dict[str, Any] = {
            **resource_scope,
            "_environment": decision.environment.value,
            "_secret_refs": secret_refs,
            "_pdp_rationale": list(decision.rationale),
            "_estimated_impact_rows": decision.estimated_impact_rows,
            "_pii_detected": decision.pii_detected,
            "_required_slot_types": [slot.value for slot in decision.required_slot_types],
            "_pipeline_id": str(_as_uuid(_attr(pipeline, "id"))),
            "_source_datasource_id": str(_as_uuid(_attr(source_ds, "id"))),
            "_target_datasource_id": str(_as_uuid(_attr(target_ds, "id"))),
            "_justification": justification,
        }

        preparation = Preparation(
            id=preparation_id,
            tenant_id=user.tenant_id,
            project_id=_attr(pipeline, "project_id", None),
            pipeline_version_id=pipeline_version_id,
            maker_id=user.user_id,
            pdp_risk_level=decision.risk_level,
            preparation_fingerprint=fingerprint,
            resource_scope_json=stored_scope,
            data_sensitivity_level=decision.data_sensitivity_level,
            budget_quota_json=budget_quota,
            rollback_plan_json=rollback_plan,
            status=PreparationStatusEnum.FROZEN_PENDING_APPROVAL,
            expires_at=expires_at,
            created_at=now,
            updated_at=now,
        )
        slots = [
            ApprovalSlot(
                id=uuid.uuid4(),
                preparation_id=preparation_id,
                slot_type=slot_type,
                required_role=SLOT_REQUIRED_ROLE[slot_type],
                approver_id=None,
                decision=ApprovalDecisionEnum.PENDING,
                comment=None,
                decided_at=None,
                signature_hash=None,
                created_at=now,
                updated_at=now,
            )
            for slot_type in decision.required_slot_types
        ]

        await db.add_preparation(preparation)
        await db.add_approval_slots(slots)

        await self.ledger.append_event(
            db,
            user.tenant_id,
            user.user_id,
            PREPARATION_FROZEN,
            fingerprint,
            {
                "preparation_id": str(preparation_id),
                "pipeline_id": str(_as_uuid(_attr(pipeline, "id"))),
                "pipeline_version_id": str(pipeline_version_id),
                "version_sha256": str(_attr(version, "version_sha256")),
                "preparation_fingerprint": fingerprint,
                "pdp_risk_level": decision.risk_level.value,
                "environment": decision.environment.value,
                "data_sensitivity_level": decision.data_sensitivity_level.value,
                "required_slot_types": [slot.value for slot in decision.required_slot_types],
                "resource_scope": resource_scope,
                "rollback_strategy": rollback_plan["strategy"],
                "secret_refs": secret_refs,
                "estimated_impact_rows": decision.estimated_impact_rows,
                "maker_id": str(user.user_id),
                "expires_in_minutes": expires_in_minutes,
            },
        )
        await db.commit()
        return preparation_view(preparation, slots)

    # ------------------------------------------------------------------- query
    async def get_preparation(
        self,
        db: HarnessStore,
        preparation_id: uuid.UUID,
        *,
        user: UserContext,
    ) -> PreparationView:
        preparation = await db.get_preparation(preparation_id)
        if preparation is None or _as_uuid(_attr(preparation, "tenant_id")) != user.tenant_id:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")
        if user.project_id is not None and _attr(preparation, "project_id", None) not in (
            None,
            user.project_id,
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")
        slots = await db.list_approval_slots(preparation_id)
        return preparation_view(preparation, slots)

    async def list_preparations(
        self,
        db: HarnessStore,
        *,
        user: UserContext,
        status: PreparationStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> PreparationListResponse:
        records = await db.list_preparations(
            user.tenant_id,
            status=status,
            limit=limit,
            offset=offset,
        )
        items: list[PreparationView] = []
        for record in records:
            if user.project_id is not None and _attr(record, "project_id", None) not in (
                None,
                user.project_id,
            ):
                continue
            slots = await db.list_approval_slots(_as_uuid(_attr(record, "id")))
            items.append(preparation_view(record, slots))
        total = (
            len(items)
            if user.project_id is not None
            else await db.count_preparations(user.tenant_id, status=status)
        )
        return PreparationListResponse(items=items, total=int(total))

    # ---------------------------------------------------------------- internal
    @staticmethod
    async def _collect_secret_refs(
        db: HarnessStore,
        *,
        tenant_id: uuid.UUID,
        datasources: Sequence[Any],
    ) -> list[str]:
        """只收集 ``secret_uri``（绝不读取/记录明文），并阻断跨租户 Secret 访问。"""
        uris: set[str] = set()
        for datasource in datasources:
            secret_ref_id = _attr(datasource, "secret_ref_id", None)
            if secret_ref_id is None:
                continue
            secret = await db.get_secret_reference(_as_uuid(secret_ref_id))
            if secret is None:
                raise _http_error(status.HTTP_409_CONFLICT, "SECRET_REFERENCE_MISSING")
            secret_tenant = _attr(secret, "tenant_id", None)
            if secret_tenant is not None and _as_uuid(secret_tenant) != tenant_id:
                raise PdpBlockedError(
                    [
                        "检测到跨租户 Secret 访问：数据源凭据不属于当前租户，禁止生成准备单。",
                    ]
                )
            secret_uri = _attr(secret, "secret_uri", None)
            if secret_uri:
                uris.add(str(secret_uri))
        return sorted(uris)
