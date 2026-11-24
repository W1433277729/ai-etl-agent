"""Approve 阶段：Maker-Checker 四眼独立审批强约束。

核心安全规则（在 ``SELECT ... FOR UPDATE`` 行锁内逐条校验）：

1. **禁止自批**：``approver_id != preparation.maker_id``，否则 403
   ``SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN``；
2. **禁止同一人兼任多个审批槽**：遍历准备单下所有 ``approver_id is not None`` 的槽位，
   若当前审批人已批过任一槽位，立即 403
   ``SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN``；
3. **角色严格匹配**：``DATA_REVIEW`` 仅允许 ``DATA_APPROVER``，``SECURITY_REVIEW``
   仅允许 ``SECURITY_APPROVER``，否则 403 ``RBAC_INSUFFICIENT_APPROVAL_ROLE``。

校验顺序与 T1.4 的 ``enforce_separation_of_duties`` 完全一致（复用同一个纯函数），
审批结论按 1.3.1 状态机矩阵迁移为 ``PARTIALLY_APPROVED`` / ``FULLY_APPROVED`` /
``REJECTED``，并向证据账本追加 ``APPROVAL_SLOT_DECIDED`` 事件。
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status

from app.core.crypto_canonical import compute_sha256_hex
from app.core.security import UserContext, enforce_separation_of_duties
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.preparation_service import HarnessStore, preparation_view
from app.models.enums import (
    ApprovalDecisionEnum,
    ApprovalSlotTypeEnum,
    PreparationStatusEnum,
    RoleEnum,
)
from app.schemas.harness import PreparationView

__all__ = [
    "APPROVAL_SLOT_DECIDED",
    "PENDING_PREPARATION_STATUSES",
    "PREPARATION_EXPIRED",
    "ApprovalService",
    "compute_approval_signature_hash",
    "expire_preparation_if_needed",
]

APPROVAL_SLOT_DECIDED = "APPROVAL_SLOT_DECIDED"
PREPARATION_EXPIRED = "PREPARATION_EXPIRED"

# 1.3.1 状态机：只有这两个状态允许提交审批决策
PENDING_PREPARATION_STATUSES = frozenset(
    {
        PreparationStatusEnum.FROZEN_PENDING_APPROVAL,
        PreparationStatusEnum.PARTIALLY_APPROVED,
    }
)


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------
def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> str:
    return str(value.value) if hasattr(value, "value") else str(value)


def _as_uuid(value: Any) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _http_error(status_code: int, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=code)


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def compute_approval_signature_hash(
    *,
    preparation_fingerprint: str,
    slot_type: ApprovalSlotTypeEnum | str,
    decision: ApprovalDecisionEnum | str,
    required_role: RoleEnum | str,
    approver_id: uuid.UUID | str,
    comment: str,
    decided_at: datetime,
) -> str:
    """审批动作签名哈希（Commit 阶段会独立重算以检测审批记录被篡改）。"""
    return compute_sha256_hex(
        {
            "preparation_fingerprint": str(preparation_fingerprint),
            "slot_type": _enum_value(slot_type),
            "decision": _enum_value(decision),
            "required_role": _enum_value(required_role),
            "approver_id": str(approver_id),
            "comment": comment,
            "decided_at": _aware(decided_at).astimezone(UTC).isoformat(timespec="microseconds"),
        }
    )


# ---------------------------------------------------------------------------
# 过期迁移（1.3.1 的 check_expiration 动作）
# ---------------------------------------------------------------------------
async def expire_preparation_if_needed(
    db: HarnessStore,
    preparation: Any,
    *,
    ledger: EvidenceLedgerService,
    actor_id: uuid.UUID,
    now: datetime | None = None,
) -> bool:
    """若准备单已到期且尚未终态化，则迁移为 ``EXPIRED`` 并记账。

    返回 ``True`` 表示本次调用完成了过期迁移（调用方必须 commit 后再抛 409）。
    """
    current_status = PreparationStatusEnum(_enum_value(_attr(preparation, "status")))
    if current_status not in PENDING_PREPARATION_STATUSES | {PreparationStatusEnum.FULLY_APPROVED}:
        return False

    expires_at = _attr(preparation, "expires_at")
    if not isinstance(expires_at, datetime):
        return False

    moment = now or datetime.now(UTC)
    if moment < _aware(expires_at):
        return False

    preparation.status = PreparationStatusEnum.EXPIRED
    preparation.updated_at = moment
    await ledger.append_event(
        db,
        _as_uuid(_attr(preparation, "tenant_id")),
        actor_id,
        PREPARATION_EXPIRED,
        str(_attr(preparation, "preparation_fingerprint")),
        {
            "preparation_id": str(_as_uuid(_attr(preparation, "id"))),
            "preparation_fingerprint": str(_attr(preparation, "preparation_fingerprint")),
            "expired_at": moment.isoformat(),
            "previous_status": current_status.value,
            "reason": "check_expiration: now() >= preparation.expires_at",
        },
        timestamp=moment,
    )
    return True


# ---------------------------------------------------------------------------
# 服务
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ApprovalService:
    """四眼独立审批编排。"""

    ledger: EvidenceLedgerService

    async def submit_decision(
        self,
        db: HarnessStore,
        preparation_id: uuid.UUID,
        slot_type: ApprovalSlotTypeEnum | str,
        actor_context: UserContext,
        decision: ApprovalDecisionEnum | str,
        comment: str,
    ) -> PreparationView:
        """提交单个审批槽位的决策（APPROVED / REJECTED）。"""
        try:
            resolved_slot_type = ApprovalSlotTypeEnum(_enum_value(slot_type))
        except ValueError as exc:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "APPROVAL_SLOT_TYPE_INVALID",
            ) from exc

        try:
            resolved_decision = ApprovalDecisionEnum(_enum_value(decision).upper())
        except ValueError as exc:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "APPROVAL_DECISION_INVALID",
            ) from exc
        if resolved_decision is ApprovalDecisionEnum.PENDING:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "APPROVAL_DECISION_INVALID",
            )

        normalized_comment = (comment or "").strip()
        if len(normalized_comment) < 4:
            raise _http_error(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "APPROVAL_COMMENT_TOO_SHORT",
            )

        # ---------------------------------------------------------- 行锁校验
        preparation = await db.lock_preparation(preparation_id)
        if preparation is None or _as_uuid(_attr(preparation, "tenant_id")) != (
            actor_context.tenant_id
        ):
            # 跨租户一律 404，避免存在性探测。
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")
        if actor_context.project_id is not None and _attr(
            preparation, "project_id", None
        ) not in (None, actor_context.project_id):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")

        current_status = PreparationStatusEnum(_enum_value(_attr(preparation, "status")))
        if current_status not in PENDING_PREPARATION_STATUSES:
            raise _http_error(
                status.HTTP_409_CONFLICT,
                self._closed_status_error(current_status),
            )

        now = datetime.now(UTC)
        if await expire_preparation_if_needed(
            db,
            preparation,
            ledger=self.ledger,
            actor_id=actor_context.user_id,
            now=now,
        ):
            await db.commit()
            raise _http_error(status.HTTP_409_CONFLICT, "PREPARATION_EXPIRED")

        slots = list(await db.list_approval_slots(preparation_id, for_update=True))
        target_slot = next(
            (
                slot
                for slot in slots
                if ApprovalSlotTypeEnum(_enum_value(_attr(slot, "slot_type"))) is resolved_slot_type
            ),
            None,
        )
        if target_slot is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "APPROVAL_SLOT_NOT_FOUND")

        if ApprovalDecisionEnum(_enum_value(_attr(target_slot, "decision"))) not in {
            ApprovalDecisionEnum.PENDING
        }:
            raise _http_error(
                status.HTTP_409_CONFLICT,
                "APPROVAL_SLOT_ALREADY_DECIDED",
            )

        # ------------------------------------------------ 三条职责分离铁律
        maker_id = _as_uuid(_attr(preparation, "maker_id"))
        required_role = RoleEnum(_enum_value(_attr(target_slot, "required_role")))
        enforce_separation_of_duties(
            maker_id=maker_id,
            existing_approvals=list(slots),
            current_actor_id=actor_context.user_id,
            required_slot_role=required_role,
            actor_roles=set(actor_context.roles),
        )

        # ------------------------------------------------------ 写入审批结果
        decided_at = now
        signature_hash = compute_approval_signature_hash(
            preparation_fingerprint=str(_attr(preparation, "preparation_fingerprint")),
            slot_type=resolved_slot_type,
            decision=resolved_decision,
            required_role=required_role,
            approver_id=actor_context.user_id,
            comment=normalized_comment,
            decided_at=decided_at,
        )

        target_slot.approver_id = actor_context.user_id
        target_slot.decision = resolved_decision
        target_slot.comment = normalized_comment
        target_slot.decided_at = decided_at
        target_slot.signature_hash = signature_hash
        target_slot.updated_at = decided_at

        if resolved_decision is ApprovalDecisionEnum.REJECTED:
            # 一票否决：准备单立即进入终态
            new_status = PreparationStatusEnum.REJECTED
        else:
            all_approved = all(
                ApprovalDecisionEnum(_enum_value(_attr(slot, "decision")))
                is ApprovalDecisionEnum.APPROVED
                for slot in slots
            )
            new_status = (
                PreparationStatusEnum.FULLY_APPROVED
                if all_approved
                else PreparationStatusEnum.PARTIALLY_APPROVED
            )

        preparation.status = new_status
        preparation.updated_at = decided_at

        await self.ledger.append_event(
            db,
            _as_uuid(_attr(preparation, "tenant_id")),
            actor_context.user_id,
            APPROVAL_SLOT_DECIDED,
            str(_attr(preparation, "preparation_fingerprint")),
            {
                "preparation_id": str(_as_uuid(_attr(preparation, "id"))),
                "preparation_fingerprint": str(_attr(preparation, "preparation_fingerprint")),
                "pipeline_version_id": str(_as_uuid(_attr(preparation, "pipeline_version_id"))),
                "slot_type": resolved_slot_type.value,
                "required_role": required_role.value,
                "decision": resolved_decision.value,
                "approver_id": str(actor_context.user_id),
                "preparation_status": new_status.value,
                "signature_hash": signature_hash,
                "comment_sha256": compute_sha256_hex({"comment": normalized_comment}),
                "comment_length": len(normalized_comment),
            },
            timestamp=decided_at,
        )
        await db.commit()
        return preparation_view(preparation, slots)

    # ---------------------------------------------------------------- internal
    @staticmethod
    def _closed_status_error(current_status: PreparationStatusEnum) -> str:
        if current_status is PreparationStatusEnum.FULLY_APPROVED:
            return "PREPARATION_ALREADY_FULLY_APPROVED"
        if current_status is PreparationStatusEnum.REJECTED:
            return "PREPARATION_REJECTED"
        if current_status is PreparationStatusEnum.COMMITTED:
            return "PREPARATION_ALREADY_COMMITTED"
        if current_status is PreparationStatusEnum.EXPIRED:
            return "PREPARATION_EXPIRED"
        return "PREPARATION_NOT_APPROVABLE"
