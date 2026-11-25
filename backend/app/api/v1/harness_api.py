"""Harness 控制面 API：Prepare / Approve / Commit / Evidence Ledger 审计。

端点（前缀 ``/api/v1/harness``）：

- ``POST /prepare``：Maker 提交不可变 ``PipelineVersion`` 生成冻结准备单；
- ``GET /preparations`` 与 ``GET /preparations/{prep_id}``：查询准备单、风险等级、
  回滚方案与审批槽位；
- ``POST /preparations/{prep_id}/approve``：Checker 1 / Checker 2 提交独立审批决策；
- ``POST /preparations/{prep_id}/commit``：Operator 签发单次 Capability 并原子投递；
- ``GET /ledger``：查询本租户证据账本链条；
- ``POST /ledger/verify``：Auditor 触发全链 SHA256 + Ed25519 完整性验真。

错误契约：任何违反四眼原则、P0 阻断或重放攻击都返回标准 HTTP 403 及结构化错误
``{"error_code": "SOD_VIOLATION_...", "message": "..."}``（可能附带 ``details``）。
角色校验放在服务层/端点体内（而非 ``Depends(require_roles(...))``），确保 403 也
遵循同一结构化错误契约。
"""

from __future__ import annotations

import functools
import logging
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.security import UserContext
from app.harness.approval_service import ApprovalService
from app.harness.evidence_ledger import (
    EvidenceLedgerService,
    get_evidence_ledger_service,
    ledger_entry_view,
)
from app.harness.preparation_service import (
    HarnessStore,
    PreparationService,
    SqlAlchemyHarnessStore,
)
from app.harness.tool_broker import ToolBroker, get_redis_client, get_tool_broker
from app.models.enums import PreparationStatusEnum, RoleEnum
from app.schemas.harness import (
    ApprovalDecisionRequest,
    CommitExecutionResponse,
    CommitRequest,
    LedgerListResponse,
    LedgerVerificationReport,
    LedgerVerifyRequest,
    PreparationListResponse,
    PreparationView,
    PrepareRequest,
)

__all__ = [
    "get_approval_service",
    "get_harness_store",
    "get_preparation_service",
    "router",
]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/harness", tags=["harness"])

# 结构化错误码 -> 人类可读消息（不含任何敏感信息）
_ERROR_MESSAGES: Mapping[str, str] = {
    "RBAC_MAKER_ROLE_REQUIRED": "仅 Maker 可以提交准备单。",
    "RBAC_OPERATOR_ROLE_REQUIRED": "仅 Operator 可以触发 Commit。",
    "RBAC_INSUFFICIENT_ROLE": "当前角色无权执行该操作。",
    "RBAC_INSUFFICIENT_APPROVAL_ROLE": "当前角色与审批槽位要求的角色不匹配。",
    "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN": "禁止申请人自批（Maker 不得审批自己的准备单）。",
    "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN": (
        "同一审批人不得兼任多个审批槽位（四眼独立原则）。"
    ),
    "PDP_BLOCKED_P0": "PDP 风险评级为 P0，操作已被硬阻断。",
    "PREPARATION_ALREADY_FROZEN": "相同冻结事实的准备单已存在，禁止重复冻结。",
    "PREPARATION_NOT_APPROVABLE": "当前准备单状态不允许审批。",
    "PREPARATION_ALREADY_FULLY_APPROVED": "准备单已全部审批通过。",
    "PREPARATION_ALREADY_COMMITTED": "准备单已 Commit，禁止重复执行。",
    "PREPARATION_REJECTED": "准备单已被驳回（终态）。",
    "PREPARATION_EXPIRED": "准备单已过期（终态），请重新生成。",
    "PREPARATION_NOT_COMMITTABLE": "准备单尚未完成全部必需审批，禁止 Commit。",
    "PREPARATION_FINGERPRINT_MISMATCH": "准备单指纹重算不一致，疑似冻结事实被篡改。",
    "VERSION_SHA256_MISMATCH": "不可变制品 SHA256 重算不一致，疑似制品被篡改。",
    "APPROVAL_SLOTS_INCOMPLETE": "审批槽位未全部通过，禁止 Commit。",
    "APPROVAL_SLOT_NOT_FOUND": "准备单不存在该审批槽位。",
    "APPROVAL_SLOT_ALREADY_DECIDED": "该审批槽位已有决策，禁止重复提交。",
    "APPROVAL_SIGNATURE_MISMATCH": "审批签名哈希重算不一致，疑似审批记录被篡改。",
    "APPROVAL_SLOT_TYPE_INVALID": "非法的审批槽位类型。",
    "APPROVAL_DECISION_INVALID": "非法的审批决策。",
    "APPROVAL_COMMENT_TOO_SHORT": "审批意见至少需要 4 个字符。",
    "SECURITY_REPLAY_ATTACK_BLOCKED": "检测到 Capability Token 重放攻击，已被拦截。",
    "REPLAY_GUARD_UNAVAILABLE": "Replay Guard 依赖不可用，服务端已失败关闭。",
    "REDIS_CLIENT_UNAVAILABLE": "Redis 客户端不可用，服务端已失败关闭。",
    "PIPELINE_VERSION_NOT_FOUND": "不可变制品版本不存在。",
    "PREPARATION_NOT_FOUND": "准备单不存在。",
    "LEDGER_TENANT_NOT_FOUND": "指定租户的账本不存在或无权访问。",
    "PREPARATION_TTL_INVALID": "准备单有效期必须在 5~1440 分钟之间。",
}


# ---------------------------------------------------------------------------
# 依赖注入
# ---------------------------------------------------------------------------
def get_harness_store(db: AsyncSession = Depends(get_db)) -> HarnessStore:
    """生产实现：请求级 AsyncSession + ``SELECT ... FOR UPDATE`` 行锁。"""
    return SqlAlchemyHarnessStore(db)


def get_preparation_service(
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
) -> PreparationService:
    return PreparationService(ledger=ledger)


def get_approval_service(
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
) -> ApprovalService:
    return ApprovalService(ledger=ledger)


# ---------------------------------------------------------------------------
# 结构化错误响应
# ---------------------------------------------------------------------------
def _error_response(exc: HTTPException) -> JSONResponse:
    error_code = exc.detail if isinstance(exc.detail, str) else "HARNESS_REQUEST_REJECTED"
    message = _ERROR_MESSAGES.get(error_code, error_code)
    body: dict[str, Any] = {"error_code": error_code, "message": message}

    rationale = getattr(exc, "pdp_rationale", None)
    if rationale:
        body["details"] = [str(item) for item in rationale]
    else:
        detail_message = getattr(exc, "message", None)
        if detail_message:
            body["details"] = [str(detail_message)]
    return JSONResponse(
        status_code=exc.status_code,
        content=body,
        headers=getattr(exc, "headers", None),
    )


def _structured_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    """把服务层抛出的 ``HTTPException`` 转换为结构化错误码契约。"""

    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await func(*args, **kwargs)
        except HTTPException as exc:
            return _error_response(exc)

    return wrapper


# ---------------------------------------------------------------------------
# Prepare
# ---------------------------------------------------------------------------
@router.post(
    "/prepare",
    response_model=PreparationView,
    status_code=status.HTTP_201_CREATED,
    summary="Maker 冻结准备单（零外部副作用）",
)
@_structured_errors
async def prepare_preparation(
    payload: PrepareRequest,
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    service: PreparationService = Depends(get_preparation_service),
) -> Any:
    return await service.prepare(
        store,
        user=user,
        pipeline_version_id=payload.pipeline_version_id,
        expires_in_minutes=payload.expires_in_minutes,
        justification=payload.justification,
    )


# ---------------------------------------------------------------------------
# 准备单查询
# ---------------------------------------------------------------------------
@router.get(
    "/preparations",
    response_model=PreparationListResponse,
    summary="查询本租户准备单列表",
)
@_structured_errors
async def list_preparations(
    status_filter: PreparationStatusEnum | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    service: PreparationService = Depends(get_preparation_service),
) -> Any:
    return await service.list_preparations(
        store,
        user=user,
        status=status_filter,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/preparations/{preparation_id}",
    response_model=PreparationView,
    summary="查询准备单详情（风险等级、回滚方案与审批槽位）",
)
@_structured_errors
async def get_preparation(
    preparation_id: uuid.UUID,
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    service: PreparationService = Depends(get_preparation_service),
) -> Any:
    return await service.get_preparation(store, preparation_id, user=user)


# ---------------------------------------------------------------------------
# Approve
# ---------------------------------------------------------------------------
@router.post(
    "/preparations/{preparation_id}/approve",
    response_model=PreparationView,
    summary="Checker 提交独立审批决策（四眼强约束）",
)
@_structured_errors
async def approve_preparation(
    preparation_id: uuid.UUID,
    payload: ApprovalDecisionRequest,
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    service: ApprovalService = Depends(get_approval_service),
) -> Any:
    return await service.submit_decision(
        store,
        preparation_id,
        payload.slot_type,
        user,
        payload.decision,
        payload.comment,
    )


# ---------------------------------------------------------------------------
# Commit
# ---------------------------------------------------------------------------
@router.post(
    "/preparations/{preparation_id}/commit",
    response_model=CommitExecutionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Operator 触发 Commit：签发单次 Capability 并写入 Outbox",
)
@_structured_errors
async def commit_preparation(
    preparation_id: uuid.UUID,
    payload: CommitRequest | None = None,
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    broker: ToolBroker = Depends(get_tool_broker),
    redis: Any = Depends(get_redis_client),
) -> Any:
    return await broker.commit_and_enqueue_execution(
        store,
        redis,
        preparation_id,
        user,
    )


# ---------------------------------------------------------------------------
# Evidence Ledger
# ---------------------------------------------------------------------------
@router.get(
    "/ledger",
    response_model=LedgerListResponse,
    summary="查询本租户证据账本链条",
)
@_structured_errors
async def list_ledger(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
) -> Any:
    entries = await ledger.list_entries(store, user.tenant_id, limit=limit, offset=offset)
    total = await ledger.count_entries(store, user.tenant_id)
    return LedgerListResponse(
        tenant_id=user.tenant_id,
        items=[ledger_entry_view(entry) for entry in entries],
        total=total,
    )


@router.post(
    "/ledger/verify",
    response_model=LedgerVerificationReport,
    summary="Auditor 触发全链 SHA256 + Ed25519 完整性验真",
)
@_structured_errors
async def verify_ledger(
    payload: LedgerVerifyRequest | None = None,
    user: UserContext = Depends(get_project_user_context),
    store: HarnessStore = Depends(get_harness_store),
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
) -> Any:
    if RoleEnum.AUDITOR not in user.roles and RoleEnum.SECURITY_APPROVER not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC_INSUFFICIENT_ROLE",
        )
    target_tenant = payload.tenant_id if payload is not None else None
    if target_tenant is not None and target_tenant != user.tenant_id:
        # 账本按租户隔离：跨租户一律 404，避免存在性探测。
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="LEDGER_TENANT_NOT_FOUND",
        )
    return await ledger.verify_tenant_chain(store, user.tenant_id)
