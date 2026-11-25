"""Tool Broker：全系统唯一的受管副作用出口 + Replay Guard 双重防重放。

严格实现项目分析文档 **1.3.3** 与 Wave 0 Contract C 的 Replay Guard 闭环：

1. **Step 1 密码学验签**：Ed25519 公钥验签 + 有效期/工具名/制品 SHA256 声明核对；
2. **Step 2 PostgreSQL 优先条件更新（PG-First）**：``UPDATE capability_tokens SET
   status='CONSUMED', consumed_at=:now, consumed_by_run_id=:run_id WHERE jti=:jti AND
   status='ISSUED' AND expires_at > :now``，``rowcount != 1`` 即拒绝且不污染 Redis；
3. **Step 3 Redis 原子拦截**：``SET harness:cap:replay:{jti} "CONSUMED" NX EX 600``，
   若 Redis 返回 False 或不可用则立即回滚数据库事务（令牌保持 ``ISSUED``）。

``commit_and_enqueue_execution`` 在**同一个数据库事务**内完成：

- 服务端二次重算 ``version_sha256`` 与 ``preparation_fingerprint``（与冻结值不一致即
  403 并写入 ``SECURITY_FINGERPRINT_MISMATCH`` / ``VERSION_SHA256_MISMATCH``）；
- 重新校验四眼审批槽位与审批签名哈希；
- 签发 300 秒 Ed25519 单次 Capability Token 并以 ``ISSUED`` 状态落库（**禁止在入队前
  提前核销**，交由数据面 Worker 认领执行时通过 ``ReplayGuard.consume_once`` 核销）；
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
from typing import Any

from fastapi import Depends, HTTPException, status
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.crypto_canonical import compute_sha256_hex
from app.core.redis_client import get_redis_client
from app.core.security import UserContext
from app.harness.approval_service import (
    compute_approval_signature_hash,
    expire_preparation_if_needed,
)
from app.harness.capability_issuer import (
    HARNESS_TOOL_ROLLBACK,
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
from app.harness.pdp import POLICY_DECISION_POINT, PdpBlockedError
from app.harness.preparation_service import (
    HarnessStore,
    PreparationService,
    compute_preparation_fingerprint,
    derive_budget_quota,
    derive_resource_scope,
    derive_rollback_plan,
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
    "ROLLBACK_CAPABILITY_ISSUED",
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
ROLLBACK_CAPABILITY_ISSUED = "ROLLBACK_CAPABILITY_ISSUED"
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
        if (
            isinstance(self.redis_ttl_seconds, bool)
            or not isinstance(self.redis_ttl_seconds, int)
            or self.redis_ttl_seconds < 300
        ):
            raise ValueError("Replay Guard Redis TTL 必须 >= 300 秒")
        if not self.key_prefix:
            raise ValueError("Replay Guard key_prefix 不得为空")

    def key_for(self, jti: str) -> str:
        if not isinstance(jti, str) or not jti.strip():
            raise ValueError("jti 不得为空")
        return f"{self.key_prefix}{jti}"

    async def exists_in_redis(self, redis: Any, jti: str) -> bool:
        """Fail-closed 前置探查：仅校验 Redis 可用性并可选检查 ``EXISTS``，绝不写入 Redis。"""
        if redis is None:
            raise ReplayGuardUnavailableError("Redis 客户端未注入")
        exists_fn = getattr(redis, "exists", None)
        if not callable(exists_fn):
            return False
        try:
            return bool(await exists_fn(self.key_for(jti)))
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 —— 任何 Redis 故障都必须失败关闭
            raise ReplayGuardUnavailableError(
                f"Redis EXISTS 调用失败：{type(exc).__name__}"
            ) from exc

    async def reserve_in_redis(self, redis: Any, jti: str) -> bool:
        """Step 3：``SET key "CONSUMED" NX EX ttl``；返回 ``True`` 表示抢到首次消费权。"""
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
        """PG-first 双重防重放消费：先条件更新 DB，再写 Redis；Redis 失败即回滚 DB。"""
        moment = now or datetime.now(UTC)

        # 1) Fail-closed check: verify Redis available & optional EXISTS (never writes Redis)
        if await self.exists_in_redis(redis, jti):
            raise CapabilityReplayAttackError(
                jti,
                "Redis EXISTS 命中：该 jti 已被消费（并发或重放）",
            )

        # 2) Execute PostgreSQL/DB conditional update FIRST (do NOT poison Redis on rowcount != 1)
        rowcount = await db.consume_capability_token(jti, run_id=run_id, now=moment)
        if rowcount != 1:
            raise CapabilityReplayAttackError(
                jti,
                "PostgreSQL 条件更新 rowcount != 1：令牌不存在、已消费或已过期",
            )

        # 3) Acquire Redis replay guard AFTER DB update; rollback DB on failure
        try:
            reserved = await self.reserve_in_redis(redis, jti)
        except Exception:
            await db.rollback()
            raise
        if not reserved:
            await db.rollback()
            raise CapabilityReplayAttackError(
                jti,
                "Redis SETNX 命中：该 jti 已被消费（并发或重放）",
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
        """Operator 触发 Commit：签发 ISSUED 令牌、创建运行实例并原子投递（Worker 核销）。"""
        _ = redis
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
        if operator_context.project_id is not None and _attr(
            preparation, "project_id", None
        ) not in (None, operator_context.project_id):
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

        tenant_uuid = _as_uuid(_attr(preparation, "tenant_id"))
        stored_scope = _attr(preparation, "resource_scope_json", {}) or {}
        if not isinstance(stored_scope, Mapping):
            stored_scope = {}
        stored_env = stored_scope.get("_environment") or _enum_value(
            _attr(target_ds, "environment", None)
        )
        stored_secret_refs = stored_scope.get("_secret_refs") or []
        stored_fields_fingerprint = compute_preparation_fingerprint(
            tenant_id=tenant_uuid,
            maker_id=_as_uuid(_attr(preparation, "maker_id")),
            pipeline_version_sha256=stored_sha256,
            pdp_risk_level=_enum_value(_attr(preparation, "pdp_risk_level")),
            environment=str(stored_env),
            data_sensitivity_level=_enum_value(_attr(preparation, "data_sensitivity_level")),
            resource_scope=public_resource_scope(stored_scope),
            budget_quota=dict(_attr(preparation, "budget_quota_json", {}) or {}),
            rollback_plan=dict(_attr(preparation, "rollback_plan_json", {}) or {}),
            secret_refs=[str(ref) for ref in stored_secret_refs],
        )

        # T3-02：基于实时查询的 source_ds / target_ds / SecretReference / MetadataProfile 重新推导，防 TOCTOU
        profiles = await db.list_metadata_profiles(
            [
                _as_uuid(_attr(source_ds, "id")),
                _as_uuid(_attr(target_ds, "id")),
            ]
        )
        secret_refs = await PreparationService._collect_secret_refs(
            db,
            tenant_id=tenant_uuid,
            datasources=(source_ds, target_ds),
        )
        decision = POLICY_DECISION_POINT.evaluate(
            version,
            source_ds,
            target_ds,
            profiles,
            expected_tenant_id=tenant_uuid,
        )
        if decision.blocked:
            raise PdpBlockedError(decision.rationale)

        live_resource_scope = derive_resource_scope(plan, source_ds, target_ds)
        live_rollback_plan = derive_rollback_plan(live_resource_scope, plan)
        live_budget_quota = derive_budget_quota(
            version,
            estimated_impact_rows=decision.estimated_impact_rows,
        )
        environment_value = decision.environment.value
        recomputed_fingerprint = compute_preparation_fingerprint(
            tenant_id=tenant_uuid,
            maker_id=_as_uuid(_attr(preparation, "maker_id")),
            pipeline_version_sha256=stored_sha256,
            pdp_risk_level=decision.risk_level,
            environment=decision.environment,
            data_sensitivity_level=decision.data_sensitivity_level,
            resource_scope=live_resource_scope,
            budget_quota=live_budget_quota,
            rollback_plan=live_rollback_plan,
            secret_refs=secret_refs,
        )
        stored_fingerprint = str(_attr(preparation, "preparation_fingerprint"))
        if (
            stored_fields_fingerprint != stored_fingerprint
            or recomputed_fingerprint != stored_fingerprint
        ):
            await self._record_security_event(
                db,
                preparation,
                operator_context,
                SECURITY_FINGERPRINT_MISMATCH,
                {
                    "reason": "preparation_fingerprint 服务端重算与冻结值不一致",
                    "stored_fingerprint": stored_fingerprint,
                    "stored_fields_fingerprint": stored_fields_fingerprint,
                    "recomputed_fingerprint": recomputed_fingerprint,
                },
            )
            raise FingerprintMismatchError(
                "准备单 preparation_fingerprint 重算不一致，疑似冻结事实被篡改或存在 TOCTOU 漂移"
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
            project_id=_attr(preparation, "project_id", None),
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

        # ------------------------- 7) 状态迁移 + 原子投递（令牌保持 ISSUED，由 Worker 核销）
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
                "capability_expires_at": issued.expires_at.isoformat(),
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

        # ------------------------- 8) 单事务提交（红线第 6 条）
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

    # -------------------------------------------------------------- rollback
    async def issue_rollback_capability(
        self,
        db: HarnessStore,
        *,
        preparation_id: uuid.UUID,
        execution_run_id: uuid.UUID,
        operator_context: UserContext,
        artifact_sha256: str,
        scope: Mapping[str, Any],
    ) -> tuple[str, str]:
        """签发受管回滚单次能力令牌（仅落库 ``ISSUED`` + 账本，不写 Redis/不提前核销）。"""
        now = datetime.now(UTC)

        if RoleEnum.OPERATOR not in operator_context.roles:
            raise _http_error(status.HTTP_403_FORBIDDEN, "RBAC_OPERATOR_ROLE_REQUIRED")

        preparation = await db.get_preparation(preparation_id)
        if preparation is None or _as_uuid(_attr(preparation, "tenant_id")) != (
            operator_context.tenant_id
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")
        if operator_context.project_id is not None and _attr(
            preparation, "project_id", None
        ) not in (None, operator_context.project_id):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PREPARATION_NOT_FOUND")

        if not isinstance(scope, Mapping):
            raise _http_error(
                status.HTTP_403_FORBIDDEN,
                "CAPABILITY_TOKEN_CLAIM_MISMATCH",
            )
        run_id_str = str(execution_run_id)
        if "execution_run_id" in scope and str(scope["execution_run_id"]) != run_id_str:
            raise _http_error(
                status.HTTP_403_FORBIDDEN,
                "CAPABILITY_TOKEN_CLAIM_MISMATCH",
            )
        issued_scope = dict(scope)
        issued_scope["execution_run_id"] = run_id_str

        version_id = _attr(preparation, "pipeline_version_id", None)
        if version_id is not None:
            version = await db.get_pipeline_version(_as_uuid(version_id))
            if version is not None and (
                str(_attr(version, "version_sha256")) != str(artifact_sha256)
            ):
                raise VersionArtifactMismatchError(
                    "回滚请求的 artifact_sha256 与准备单关联制品不一致"
                )

        stored_scope = _attr(preparation, "resource_scope_json", {}) or {}
        if not isinstance(stored_scope, Mapping):
            stored_scope = {}
        environment_value = str(stored_scope.get("_environment") or "PROD")
        preparation_fingerprint = str(_attr(preparation, "preparation_fingerprint"))

        issued = await self.issuer.issue(
            db,
            tenant_id=_as_uuid(_attr(preparation, "tenant_id")),
            operator_id=operator_context.user_id,
            tool=HARNESS_TOOL_ROLLBACK,
            environment=environment_value,
            preparation_id=_as_uuid(_attr(preparation, "id")),
            preparation_fingerprint=preparation_fingerprint,
            artifact_sha256=str(artifact_sha256),
            scope=issued_scope,
            issued_at=now,
        )

        await self.ledger.append_event(
            db,
            _as_uuid(_attr(preparation, "tenant_id")),
            operator_context.user_id,
            ROLLBACK_CAPABILITY_ISSUED,
            str(artifact_sha256),
            {
                "preparation_id": str(_as_uuid(_attr(preparation, "id"))),
                "execution_run_id": run_id_str,
                "capability_jti": issued.jti,
                "tool": HARNESS_TOOL_ROLLBACK,
                "operator_id": str(operator_context.user_id),
                "artifact_sha256": str(artifact_sha256),
                "issued_at": now.isoformat(),
                "capability_expires_at": issued.expires_at.isoformat(),
                "reason": "OPERATOR 触发受管回滚",
            },
            timestamp=now,
        )
        await db.commit()
        return issued.token, issued.jti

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
# FastAPI 依赖：ToolBroker
#
# ``get_redis_client`` 的唯一实现在 ``app.core.redis_client``（连接池与键名统一），
# 此处保留 re-export 以维持既有 ``from app.harness.tool_broker import get_redis_client``
# 调用方（API 路由 / 测试依赖覆盖）的导入契约不变。
# ---------------------------------------------------------------------------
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
