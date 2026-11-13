"""Tool Broker：全系统唯一的受管副作用出口 + Replay Guard 双重防重放。

严格实现项目分析文档 **1.3.3** 的 Replay Guard 闭环与 T4.4 的 Commit 协议：

1. **Step 1 密码学验签**：Ed25519 公钥验签 + 有效期/工具名/制品 SHA256 声明核对；
2. **Step 2 Redis 原子拦截**：``SET harness:cap:replay:{jti} "CONSUMED" NX EX 600``；
3. **Step 3 PostgreSQL 事务级落盘**：``UPDATE capability_tokens SET status='CONSUMED',
   consumed_at=now(), consumed_by_run_id=:run_id WHERE jti=:jti AND
   status='ISSUED' AND expires_at > now()``，``rowcount != 1`` 即拒绝。

``commit_and_enqueue_execution`` 在**同一个数据库事务**内完成：

- 服务端二次重算 ``version_sha256`` 与 ``preparation_fingerprint``（与冻结值不一致即
  403 并写入 ``SECURITY_FINGERPRINT_MISMATCH`` / ``VERSION_SHA256_MISMATCH``）；
- 重新校验四眼审批槽位与审批签名哈希；
- 签发 300 秒 Ed25519 单次 Capability Token 并核销（``ISSUED -> CONSUMED``）；
- 创建 ``ExecutionRun(status='QUEUED')``；
- 写入 ``TransactionalOutbox(DISPATCH_SEATUNNEL_JOB)``；
- 追加 ``EvidenceLedger(COMMIT_AND_CAPABILITY_ISSUED)``；
- 更新 ``Preparation.status='COMMITTED'``；
- 最后仅一次 ``await db.commit()``。
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from fastapi import Depends, HTTPException, status
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.crypto_canonical import compute_sha256_hex
from app.core.security import UserContext
from app.harness.approval_service import (
    compute_approval_signature_hash,
    expire_preparation_if_needed,
)
from app.harness.capability_issuer import (
    HARNESS_TOOL_SEATUNNEL,
    CapabilityIssuer,
    CapabilityTokenClaims,
    CapabilityVerifier,
    get_capability_issuer,
    get_capability_verifier,
)
from app.harness.evidence_ledger import (
    EvidenceLedgerService,
    get_evidence_ledger_service,
)
from app.harness.outbox_service import (
    DISPATCH_SEATUNNEL_JOB,
    OUTBOX_AGGREGATE_EXECUTION_RUN,
    OutboxService,
)
from app.harness.preparation_service import (
    HarnessStore,
    compute_preparation_fingerprint,
    public_resource_scope,
)
from app.models.enums import (
    ApprovalDecisionEnum,
    ExecutionStatusEnum,
    PreparationStatusEnum,
    RoleEnum,
)
from app.models.execution import ExecutionRun
from app.schemas.etl_plan import EtlPlan, QualityContract, RuntimeSupervisionContract
from app.schemas.harness import CommitExecutionResponse
from app.schemas.studio import compute_pipeline_version_sha256

__all__ = [
    "CAPABILITY_CONSUMED",
    "COMMIT_AND_CAPABILITY_ISSUED",
    "REPLAY_KEY_PREFIX",
    "SECURITY_FINGERPRINT_MISMATCH",
    "SECURITY_REPLAY_BLOCKED",
    "SECURITY_VERSION_TAMPERED",
    "CapabilityReplayAttackError",
    "FingerprintMismatchError",
    "ReplayGuard",
    "ReplayGuardUnavailableError",
    "ToolBroker",
    "VersionArtifactMismatchError",
    "get_redis_client",
    "get_tool_broker",
]

logger = logging.getLogger(__name__)

REPLAY_KEY_PREFIX = "harness:cap:replay:"
SECURITY_REPLAY_BLOCKED = "SECURITY_REPLAY_BLOCKED"
SECURITY_FINGERPRINT_MISMATCH = "SECURITY_FINGERPRINT_MISMATCH"
SECURITY_VERSION_TAMPERED = "SECURITY_VERSION_TAMPERED"
SECURITY_APPROVAL_TAMPERED = "SECURITY_APPROVAL_TAMPERED"
COMMIT_AND_CAPABILITY_ISSUED = "COMMIT_AND_CAPABILITY_ISSUED"
CAPABILITY_CONSUMED = "CAPABILITY_CONSUMED"


# ---------------------------------------------------------------------------
# 错误
# ---------------------------------------------------------------------------
class CapabilityReplayAttackError(HTTPException):
    """令牌重放攻击（Redis 或 PostgreSQL 任一层拦截）。"""

    def __init__(self, jti: str, message: str | None = None) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SECURITY_REPLAY_ATTACK_BLOCKED",
        )
        self.jti = jti
        self.message = message or "Capability Token 已被消费，禁止重放"


class ReplayGuardUnavailableError(HTTPException):
    """Replay Guard 依赖不可用；**失败关闭**，绝不降级放行。"""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="REPLAY_GUARD_UNAVAILABLE",
        )
        self.message = message or "Replay Guard 依赖不可用，服务端拒绝执行任何副作用"


class FingerprintMismatchError(HTTPException):
    """服务端二次重算的准备单指纹与冻结值不一致。"""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="PREPARATION_FINGERPRINT_MISMATCH",
        )
        self.message = message or "准备单指纹重算不一致，Commit 已被阻断"


class VersionArtifactMismatchError(HTTPException):
    """不可变制品 SHA256 重算不一致。"""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="VERSION_SHA256_MISMATCH",
        )
        self.message = message or "不可变制品 SHA256 重算不一致，Commit 已被阻断"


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


def _token_digest(token_str: str) -> str:
    return hashlib.sha256(token_str.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Replay Guard
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ReplayGuard:
    """Redis SETNX + PostgreSQL 条件更新组成的双重防重放。"""

    redis_ttl_seconds: int = 600
    key_prefix: str = REPLAY_KEY_PREFIX

    def __post_init__(self) -> None:
        if not isinstance(self.redis_ttl_seconds, int) or self.redis_ttl_seconds < 300:
            raise ValueError("Replay Guard Redis TTL 必须 >= 300 秒")
        if not self.key_prefix:
            raise ValueError("Replay Guard key_prefix 不得为空")

    def key_for(self, jti: str) -> str:
        if not isinstance(jti, str) or not jti.strip():
            raise ValueError("jti 不得为空")
        return f"{self.key_prefix}{jti}"

    async def reserve_in_redis(self, redis: Any, jti: str) -> bool:
        """Step 2：``SET key "CONSUMED" NX EX ttl``；返回 ``True`` 表示抢到首次消费权。"""
        if redis is None:
            raise ReplayGuardUnavailableError("Redis 客户端未注入")
        try:
            result = await redis.set(
                self.key_for(jti),
                "CONSUMED",
                nx=True,
                ex=self.redis_ttl_seconds,
            )
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 —— 任何 Redis 故障都必须失败关闭
            raise ReplayGuardUnavailableError(
                f"Redis SETNX 调用失败：{type(exc).__name__}"
            ) from exc
        return bool(result)

    async def consume_once(
        self,
        db: HarnessStore,
        redis: Any,
        *,
        jti: str,
        run_id: uuid.UUID | None = None,
        now: datetime | None = None,
    ) -> int:
        """同时完成 Redis 拦截与 PostgreSQL 状态核销；任一失败即抛 403。"""
        moment = now or datetime.now(UTC)
        if not await self.reserve_in_redis(redis, jti):
            raise CapabilityReplayAttackError(
                jti,
                "Redis SETNX 命中：该 jti 已被消费（并发或重放）",
            )
        rowcount = await db.consume_capability_token(jti, run_id=run_id, now=moment)
        if rowcount != 1:
            raise CapabilityReplayAttackError(
                jti,
                "PostgreSQL 条件更新 rowcount != 1：令牌不存在、已消费或已过期",
            )
        return rowcount


# ---------------------------------------------------------------------------
# Tool Broker
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ToolBroker:
    """唯一受管副作用出口。"""

    issuer: CapabilityIssuer
    verifier: CapabilityVerifier
    ledger: EvidenceLedgerService
    replay_guard: ReplayGuard = field(default_factory=ReplayGuard)
    outbox: OutboxService = field(default_factory=OutboxService)

    # -------------------------------------------------------------- commit
    async def commit_and_enqueue_execution(
        self,
        db: HarnessStore,
        redis: Any,
        preparation_id: uuid.UUID,
        operator_context: UserContext,
    ) -> CommitExecutionResponse:
        """Operator 触发 Commit：签发单次令牌、核销、创建运行实例并原子投递。"""
        now = datetime.now(UTC)

        # ------------------------------------------------------- 1) 角色校验
        if RoleEnum.OPERATOR not in operator_context.roles:
            raise _http_error(status.HTTP_403_FORBIDDEN, "RBAC_OPERATOR_ROLE_REQUIRED")

        # --------------------------------------------------- 2) 行锁 + 状态
        preparation = await db.lock_preparation(preparation_id)
        if preparation is None or _as_uuid(_attr(preparation, "tenant_id")) != (
            operator_context.tenant_id
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")

        current_status = PreparationStatusEnum(_enum_value(_attr(preparation, "status")))
        if current_status is not PreparationStatusEnum.FULLY_APPROVED:
            if await expire_preparation_if_needed(
                db,
                preparation,
                ledger=self.ledger,
                actor_id=operator_context.user_id,
                now=now,
            ):
                await db.commit()
                raise _http_error(status.HTTP_409_CONFLICT, "PREPARATION_EXPIRED")
            raise _http_error(
                status.HTTP_409_CONFLICT,
                self._not_committable_error(current_status),
            )

        if await expire_preparation_if_needed(
            db,
            preparation,
            ledger=self.ledger,
            actor_id=operator_context.user_id,
            now=now,
        ):
            await db.commit()
            raise _http_error(status.HTTP_409_CONFLICT, "PREPARATION_EXPIRED")

        # ------------------------------------------------ 3) 四眼审批复核
        slots = list(await db.list_approval_slots(preparation_id, for_update=True))
        await self._verify_approval_integrity(db, preparation, slots, operator_context)

        # --------------------------------------- 4) 服务端二次重算指纹
        version = await db.get_pipeline_version(
            _as_uuid(_attr(preparation, "pipeline_version_id")),
            for_update=True,
        )
        if version is None:
            raise _http_error(status.HTTP_409_CONFLICT, "PIPELINE_VERSION_NOT_FOUND")
        pipeline = await db.get_pipeline(_as_uuid(_attr(version, "pipeline_id")))
        if pipeline is None:
            raise _http_error(status.HTTP_409_CONFLICT, "PIPELINE_NOT_FOUND")
        source_ds = await db.get_datasource(_as_uuid(_attr(pipeline, "source_ds_id")))
        target_ds = await db.get_datasource(_as_uuid(_attr(pipeline, "target_ds_id")))
        if source_ds is None or target_ds is None:
            raise _http_error(status.HTTP_409_CONFLICT, "DATASOURCE_NOT_FOUND")

        recomputed_sha256, plan = self._recompute_version_sha256(version, source_ds, target_ds)
        stored_sha256 = str(_attr(version, "version_sha256"))
        if recomputed_sha256 != stored_sha256:
            await self._record_security_event(
                db,
                preparation,
                operator_context,
                SECURITY_VERSION_TAMPERED,
                {
                    "reason": "version_sha256 服务端重算与冻结值不一致",
                    "stored_version_sha256": stored_sha256,
                    "recomputed_version_sha256": recomputed_sha256,
                    "pipeline_version_id": str(_as_uuid(_attr(version, "id"))),
                },
            )
            raise VersionArtifactMismatchError("不可变制品 version_sha256 与库内冻结值不一致")

        stored_scope = _attr(preparation, "resource_scope_json", {}) or {}
        if not isinstance(stored_scope, Mapping):
            stored_scope = {}
        environment_value = stored_scope.get("_environment") or _enum_value(
            _attr(target_ds, "environment", None)
        )
        secret_refs = stored_scope.get("_secret_refs") or []
        recomputed_fingerprint = compute_preparation_fingerprint(
            tenant_id=_as_uuid(_attr(preparation, "tenant_id")),
            maker_id=_as_uuid(_attr(preparation, "maker_id")),
            pipeline_version_sha256=stored_sha256,
            pdp_risk_level=_enum_value(_attr(preparation, "pdp_risk_level")),
            environment=str(environment_value),
            data_sensitivity_level=_enum_value(_attr(preparation, "data_sensitivity_level")),
            resource_scope=public_resource_scope(stored_scope),
            rollback_plan=dict(_attr(preparation, "rollback_plan_json", {}) or {}),
            secret_refs=[str(ref) for ref in secret_refs],
        )
        stored_fingerprint = str(_attr(preparation, "preparation_fingerprint"))
        if recomputed_fingerprint != stored_fingerprint:
            await self._record_security_event(
                db,
                preparation,
                operator_context,
                SECURITY_FINGERPRINT_MISMATCH,
                {
                    "reason": "preparation_fingerprint 服务端重算与冻结值不一致",
                    "stored_fingerprint": stored_fingerprint,
                    "recomputed_fingerprint": recomputed_fingerprint,
                },
            )
            raise FingerprintMismatchError(
                "准备单 preparation_fingerprint 重算不一致，疑似冻结事实被篡改"
            )

        # ------------------------------------------------ 5) 签发单次令牌
        scope = {
            "source_ds_id": str(_as_uuid(_attr(source_ds, "id"))),
            "target_ds_id": str(_as_uuid(_attr(target_ds, "id"))),
            "target_table": plan.target_table,
            "shadow_table": plan.shadow_table,
            "error_table": plan.error_table,
        }
        issued = await self.issuer.issue(
            db,
            tenant_id=_as_uuid(_attr(preparation, "tenant_id")),
            operator_id=operator_context.user_id,
            tool=HARNESS_TOOL_SEATUNNEL,
            environment=str(environment_value),
            preparation_id=_as_uuid(_attr(preparation, "id")),
            preparation_fingerprint=stored_fingerprint,
            artifact_sha256=stored_sha256,
            scope=scope,
            issued_at=now,
        )

        # -------------------------------------------- 6) 创建运行实例
        run_id = uuid.uuid4()
        run = ExecutionRun(
            id=run_id,
            tenant_id=_as_uuid(_attr(preparation, "tenant_id")),
            pipeline_version_id=_as_uuid(_attr(version, "id")),
            preparation_id=_as_uuid(_attr(preparation, "id")),
            capability_jti=issued.jti,
            operator_id=operator_context.user_id,
            engine_job_id=None,
            status=ExecutionStatusEnum.QUEUED,
            read_rows=0,
            valid_write_rows=0,
            error_redirect_rows=0,
            write_bytes=0,
            root_cause_diagnosis_json=None,
            started_at=None,
            finished_at=None,
            created_at=now,
            updated_at=now,
        )
        await db.add_execution_run(run)

        # --------------------------------- 7) 令牌核销（双重防重放）
        try:
            await self.replay_guard.consume_once(
                db,
                redis,
                jti=issued.jti,
                run_id=run_id,
                now=now,
            )
        except CapabilityReplayAttackError:
            await self._record_replay_blocked(db, issued.payload, issued.token)
            raise

        # ------------------------------------ 8) 状态迁移 + 原子投递
        preparation.status = PreparationStatusEnum.COMMITTED
        preparation.updated_at = now

        outbox_event = await self.outbox.enqueue(
            db,
            tenant_id=_as_uuid(_attr(preparation, "tenant_id")),
            aggregate_type=OUTBOX_AGGREGATE_EXECUTION_RUN,
            aggregate_id=str(run_id),
            event_type=DISPATCH_SEATUNNEL_JOB,
            payload={
                "run_id": str(run_id),
                "preparation_id": str(_as_uuid(_attr(preparation, "id"))),
                "pipeline_version_id": str(_as_uuid(_attr(version, "id"))),
                "artifact_sha256": stored_sha256,
                "preparation_fingerprint": stored_fingerprint,
                "capability_jti": issued.jti,
                "capability_token_str": issued.token,
                "tool": HARNESS_TOOL_SEATUNNEL,
                "environment": str(environment_value),
                "scope": scope,
            },
            created_at=now,
        )

        ledger_entry = await self.ledger.append_event(
            db,
            _as_uuid(_attr(preparation, "tenant_id")),
            operator_context.user_id,
            COMMIT_AND_CAPABILITY_ISSUED,
            stored_sha256,
            {
                "preparation_id": str(_as_uuid(_attr(preparation, "id"))),
                "preparation_fingerprint": stored_fingerprint,
                "pipeline_version_id": str(_as_uuid(_attr(version, "id"))),
                "artifact_sha256": stored_sha256,
                "execution_run_id": str(run_id),
                "outbox_event_id": str(_as_uuid(_attr(outbox_event, "id"))),
                "capability_jti": issued.jti,
                "capability_expires_at": issued.expires_at.isoformat(),
                "operator_id": str(operator_context.user_id),
                "approvers": [str(_as_uuid(_attr(slot, "approver_id"))) for slot in slots],
                "tool": HARNESS_TOOL_SEATUNNEL,
                "environment": str(environment_value),
            },
            timestamp=now,
        )

        # ------------------------- 9) 单事务提交（红线第 6 条）
        await db.commit()

        return CommitExecutionResponse(
            execution_run_id=run_id,
            preparation_id=_as_uuid(_attr(preparation, "id")),
            capability_jti=issued.jti,
            outbox_event_id=_as_uuid(_attr(outbox_event, "id")),
            ledger_hash=str(_attr(ledger_entry, "current_hash")),
            preparation_fingerprint=stored_fingerprint,
            artifact_sha256=stored_sha256,
            preparation_status=PreparationStatusEnum.COMMITTED,
            execution_status=ExecutionStatusEnum.QUEUED,
            capability_expires_at=issued.expires_at,
        )

    # ------------------------------------------------------- token consumption
    async def invoke_with_capability(
        self,
        db: HarnessStore,
        redis: Any,
        token_str: str,
        expected_tool: str | None = None,
        expected_artifact_sha256: str | None = None,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """所有外部副作用调用的统一入口；同一令牌只允许消费一次。"""
        claims = self.verifier.verify(
            token_str,
            expected_tool=expected_tool,
            expected_artifact_sha256=expected_artifact_sha256,
            now=now,
        )
        try:
            await self.replay_guard.consume_once(
                db,
                redis,
                jti=claims.jti,
                run_id=None,
                now=now,
            )
        except CapabilityReplayAttackError:
            await self._record_replay_blocked(db, claims.model_dump(), token_str)
            raise

        await self.ledger.append_event(
            db,
            _as_uuid(claims.tenant_id),
            _as_uuid(claims.sub),
            CAPABILITY_CONSUMED,
            _token_digest(token_str),
            {
                "jti": claims.jti,
                "tool": claims.tool,
                "prep_id": claims.prep_id,
                "artifact_sha256": claims.artifact_sha256,
                "consumed_by": claims.sub,
            },
        )
        await db.commit()
        return claims.model_dump()

    async def authorize_execution_creation(
        self,
        db: HarnessStore,
        redis: Any,
        token_str: str,
        *,
        execution_run_id: uuid.UUID,
        expected_tool: str | None = None,
        expected_artifact_sha256: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """把令牌核销与唯一 ``execution_run_id`` 绑定（由 Commit 事务内调用）。"""
        claims = self.verifier.verify(
            token_str,
            expected_tool=expected_tool,
            expected_artifact_sha256=expected_artifact_sha256,
            now=now,
        )
        try:
            await self.replay_guard.consume_once(
                db,
                redis,
                jti=claims.jti,
                run_id=execution_run_id,
                now=now,
            )
        except CapabilityReplayAttackError:
            await self._record_replay_blocked(db, claims.model_dump(), token_str)
            raise
        return claims.model_dump()

    # ---------------------------------------------------------------- internal
    async def _verify_approval_integrity(
        self,
        db: HarnessStore,
        preparation: Any,
        slots: list[Any],
        operator_context: UserContext,
    ) -> None:
        """Commit 前复核审批槽位数量、结论、审批人与审批签名哈希。"""
        if not slots:
            raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_SLOTS_INCOMPLETE")

        maker_id = _as_uuid(_attr(preparation, "maker_id"))
        approvers: list[uuid.UUID] = []
        for slot in slots:
            decision = ApprovalDecisionEnum(_enum_value(_attr(slot, "decision")))
            approver_id = _attr(slot, "approver_id")
            if decision is not ApprovalDecisionEnum.APPROVED or approver_id is None:
                raise _http_error(status.HTTP_409_CONFLICT, "APPROVAL_SLOTS_INCOMPLETE")
            approvers.append(_as_uuid(approver_id))

        # 防自批 / 防同人兼任双槽（纵深防御，即使审批表被绕过写入）
        if maker_id in approvers:
            raise _http_error(
                status.HTTP_403_FORBIDDEN,
                "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN",
            )
        if len(set(approvers)) != len(approvers):
            raise _http_error(
                status.HTTP_403_FORBIDDEN,
                "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN",
            )

        # 审批动作签名哈希重算（检测 comment/decision/approver 被数据库层篡改）
        for slot in slots:
            decided_at = _attr(slot, "decided_at")
            stored_signature = _attr(slot, "signature_hash")
            if not isinstance(decided_at, datetime) or not stored_signature:
                await self._record_security_event(
                    db,
                    preparation,
                    operator_context,
                    SECURITY_APPROVAL_TAMPERED,
                    {
                        "reason": "审批槽位缺少 decided_at 或 signature_hash",
                        "slot_type": _enum_value(_attr(slot, "slot_type")),
                    },
                )
                raise _http_error(
                    status.HTTP_403_FORBIDDEN,
                    "APPROVAL_SIGNATURE_MISMATCH",
                )
            expected = compute_approval_signature_hash(
                preparation_fingerprint=str(_attr(preparation, "preparation_fingerprint")),
                slot_type=_enum_value(_attr(slot, "slot_type")),
                decision=_enum_value(_attr(slot, "decision")),
                required_role=_enum_value(_attr(slot, "required_role")),
                approver_id=_as_uuid(_attr(slot, "approver_id")),
                comment=str(_attr(slot, "comment") or ""),
                decided_at=decided_at,
            )
            if expected != stored_signature:
                await self._record_security_event(
                    db,
                    preparation,
                    operator_context,
                    SECURITY_APPROVAL_TAMPERED,
                    {
                        "reason": "审批槽位 signature_hash 重算不一致",
                        "slot_type": _enum_value(_attr(slot, "slot_type")),
                        "approver_id": str(_as_uuid(_attr(slot, "approver_id"))),
                        "stored_signature_hash": stored_signature,
                        "recomputed_signature_hash": expected,
                    },
                )
                raise _http_error(
                    status.HTTP_403_FORBIDDEN,
                    "APPROVAL_SIGNATURE_MISMATCH",
                )

    @staticmethod
    def _recompute_version_sha256(
        version: Any,
        source_ds: Any,
        target_ds: Any,
    ) -> tuple[str, EtlPlan]:
        """按 1.3.2 重新计算不可变制品 SHA256，并返回解析后的 EtlPlan。"""
        try:
            plan = EtlPlan.model_validate(dict(_attr(version, "etl_plan_json") or {}))
            quality = QualityContract.model_validate(
                dict(_attr(version, "quality_contract_json") or {})
            )
            supervision = RuntimeSupervisionContract.model_validate(
                dict(_attr(version, "supervision_contract_json") or {})
            )
        except (ValidationError, TypeError, ValueError) as exc:
            raise VersionArtifactMismatchError("冻结制品 JSON 无法重放验证") from exc

        schema_mapping = _attr(version, "schema_mapping_json", {}) or {}
        if not isinstance(schema_mapping, Mapping):
            raise VersionArtifactMismatchError("冻结制品的 schema_mapping 非法")
        recomputed = compute_pipeline_version_sha256(
            plan=plan,
            quality=quality,
            supervision=supervision,
            hocon_text=str(_attr(version, "hocon_content") or ""),
            schema_mapping=schema_mapping,
            source_datasource_id=_as_uuid(_attr(source_ds, "id")),
            target_datasource_id=_as_uuid(_attr(target_ds, "id")),
        )
        return recomputed, plan

    async def _record_security_event(
        self,
        db: HarnessStore,
        preparation: Any,
        actor: UserContext,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        """在独立事务中写入安全事件（业务事务随后失败，安全证据必须留存）。"""
        fingerprint = str(_attr(preparation, "preparation_fingerprint", ""))
        artifact_hash = (
            fingerprint
            if len(fingerprint) == 64
            else compute_sha256_hex({"preparation_id": str(_attr(preparation, "id"))})
        )
        try:
            await self.ledger.append_event(
                db,
                _as_uuid(_attr(preparation, "tenant_id")),
                actor.user_id,
                event_type,
                artifact_hash,
                {
                    **payload,
                    "preparation_id": str(_as_uuid(_attr(preparation, "id"))),
                    "operator_id": str(actor.user_id),
                },
            )
            await db.commit()
        except Exception:  # noqa: BLE001 —— 记账失败不得掩盖主安全异常
            logger.exception("security_event_append_failed event_type=%s", event_type)
            await db.rollback()

    async def _record_replay_blocked(
        self,
        db: HarnessStore,
        claims: Mapping[str, Any] | CapabilityTokenClaims,
        token_str: str,
    ) -> None:
        """重放尝试必须写入 ``SECURITY_REPLAY_BLOCKED`` 审计证据。"""
        payload = claims.model_dump() if isinstance(claims, CapabilityTokenClaims) else dict(claims)
        try:
            await db.rollback()
            await self.ledger.append_event(
                db,
                _as_uuid(payload["tenant_id"]),
                _as_uuid(payload["sub"]),
                SECURITY_REPLAY_BLOCKED,
                _token_digest(token_str),
                {
                    "jti": payload["jti"],
                    "tool": payload["tool"],
                    "prep_id": payload["prep_id"],
                    "artifact_sha256": payload["artifact_sha256"],
                    "subject": payload["sub"],
                    "reason": "Replay Guard 拦截重复消费（Redis SETNX / PostgreSQL 条件更新）",
                },
            )
            await db.commit()
        except Exception:  # noqa: BLE001 —— 审计失败不得掩盖 403 拒绝
            logger.exception("replay_blocked_ledger_failed jti=%s", payload.get("jti"))
            await db.rollback()

    @staticmethod
    def _not_committable_error(current_status: PreparationStatusEnum) -> str:
        if current_status is PreparationStatusEnum.COMMITTED:
            return "PREPARATION_ALREADY_COMMITTED"
        if current_status is PreparationStatusEnum.REJECTED:
            return "PREPARATION_REJECTED"
        if current_status is PreparationStatusEnum.EXPIRED:
            return "PREPARATION_EXPIRED"
        return "PREPARATION_NOT_COMMITTABLE"

    # ---------------------------------------------------------------- helpers


# ---------------------------------------------------------------------------
# FastAPI 依赖：Redis 客户端与 ToolBroker
# ---------------------------------------------------------------------------
@lru_cache(maxsize=4)
def _redis_client_from_url(redis_url: str) -> Any:
    try:
        from redis.asyncio import Redis  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - 生产环境必然安装 redis
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="REDIS_CLIENT_UNAVAILABLE",
        ) from exc
    return Redis.from_url(redis_url, decode_responses=True)


def get_redis_client(settings: Settings = Depends(get_settings)) -> Any | None:
    """Async Redis 客户端；测试可覆盖为内存 SETNX 实现。

    客户端不可用时返回 ``None``（并记录错误日志），由 ``ReplayGuard`` 在端点体内
    失败关闭并抛出结构化的 503 ``REPLAY_GUARD_UNAVAILABLE``——确保依赖层故障也
    遵循 ``{"error_code", "message"}`` 错误契约。
    """
    try:
        return _redis_client_from_url(settings.redis_url)
    except HTTPException as exc:
        logger.error("redis_client_unavailable error_code=%s", exc.detail)
        return None


def get_tool_broker(
    issuer: CapabilityIssuer = Depends(get_capability_issuer),
    verifier: CapabilityVerifier = Depends(get_capability_verifier),
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
    settings: Settings = Depends(get_settings),
) -> ToolBroker:
    return ToolBroker(
        issuer=issuer,
        verifier=verifier,
        ledger=ledger,
        replay_guard=ReplayGuard(
            redis_ttl_seconds=settings.capability_replay_ttl_seconds,
        ),
        outbox=OutboxService(),
    )
