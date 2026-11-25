"""Phase 4 验收测试：Agent Harness 安全内核与三阶段执行协议。

覆盖任务卡：

- ``T4.1`` ``test_evidence_ledger_chain_and_tamper_detection``：租户级链式哈希账本、
  1.3.4 公式独立复算、Ed25519 验签、任意区块篡改/删除检测、租户链隔离；
- ``T4.2`` ``test_pdp_and_prepare_freeze``（含 ``test_pdp_risk_matrix``）：P0~P3 风险
  评级、审批槽位推导、影响范围/预算/回滚计划推导、1.3.2 准备单指纹复算、零外部副作用；
- ``T4.3`` ``test_four_eyes_approval_sod_constraints``：禁止自批、禁止同人兼任多槽、
  角色严格匹配、审批签名哈希、状态机迁移与驳回/过期路径；
- ``T4.4`` ``test_commit_capability_replay_guard_and_outbox``：服务端二次重算指纹与
  制品 SHA256、Ed25519 300 秒单次令牌、Redis + PostgreSQL 双重防重放、Commit 原子
  写入 ExecutionRun/Outbox/EvidenceLedger、生产 SQL 行锁契约；
- ``T4.5`` ``test_harness_api_routes_and_structured_errors``：``/prepare``、
  ``/preparations``、``/approve``、``/commit``、``/ledger``、``/ledger/verify`` 全链路
  路由与 ``403 + error_code`` 结构化错误契约。

测试仅在**持久化 I/O** 层使用等价内存实现；链式哈希、指纹公式、SoD 校验、签名与
状态机全部走生产实现（与 T3.4 的 Studio 测试策略一致，本机无 PostgreSQL/Redis）。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql

from app.api.v1.harness_api import (
    get_approval_service as get_harness_approval_service,
)
from app.api.v1.harness_api import (
    get_harness_store,
)
from app.api.v1.harness_api import (
    get_preparation_service as get_harness_preparation_service,
)
from app.api.v1.harness_api import (
    router as harness_router,
)
from app.api.v1.router import api_router
from app.core.crypto_canonical import Ed25519KeyManager, compute_sha256_hex
from app.core.security import UserContext, get_current_user
from app.harness.approval_service import (
    APPROVAL_SLOT_DECIDED,
    PREPARATION_EXPIRED,
    ApprovalService,
)
from app.harness.capability_issuer import (
    HARNESS_TOOL_SEATUNNEL,
    CapabilityIssuer,
    CapabilityVerifier,
)
from app.harness.evidence_ledger import (
    GENESIS_PREV_HASH,
    EvidenceLedgerService,
    build_ledger_block,
    format_ledger_timestamp,
    get_evidence_ledger_service,
)
from app.harness.outbox_service import (
    DISPATCH_SEATUNNEL_JOB,
    OUTBOX_AGGREGATE_EXECUTION_RUN,
    OutboxService,
    compute_retry_backoff_seconds,
)
from app.harness.pdp import PdpBlockedError, PolicyDecisionPoint
from app.harness.preparation_service import (
    PREPARATION_FROZEN,
    PreparationService,
    SqlAlchemyHarnessStore,
    compute_preparation_fingerprint,
)
from app.harness.tool_broker import (
    COMMIT_AND_CAPABILITY_ISSUED,
    SECURITY_APPROVAL_TAMPERED,
    SECURITY_FINGERPRINT_MISMATCH,
    SECURITY_REPLAY_BLOCKED,
    SECURITY_VERSION_TAMPERED,
    CapabilityReplayAttackError,
    FingerprintMismatchError,
    ReplayGuard,
    ReplayGuardUnavailableError,
    ToolBroker,
    VersionArtifactMismatchError,
    get_redis_client,
    get_tool_broker,
)
from app.models.enums import (
    ApprovalDecisionEnum,
    ApprovalSlotTypeEnum,
    CapabilityTokenStatusEnum,
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    GateStatusEnum,
    OutboxStatusEnum,
    PreparationStatusEnum,
    RiskLevelEnum,
    RoleEnum,
    SecretProviderTypeEnum,
    SensitivityLevelEnum,
)
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    JoinClause,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
)
from app.schemas.harness import LedgerVerificationReport
from app.schemas.studio import build_schema_mapping_snapshot, compute_pipeline_version_sha256


# ===========================================================================
# 测试用持久化替身（仅替代 I/O；所有安全内核逻辑仍由生产实现执行）
# ===========================================================================
@dataclass
class _LedgerRecord:
    """与 ``evidence_ledger`` 表列一一对应的内存记录。"""

    id: uuid.UUID
    tenant_id: uuid.UUID
    seq_no: int
    prev_hash: str
    current_hash: str
    timestamp_iso: datetime
    actor_id: uuid.UUID
    event_type: str
    artifact_hash: str
    payload_canonical_json: str
    ed25519_signature: str


class _MemoryLedgerStore:
    """``LedgerStore`` 端口的内存实现（仅 I/O）。"""

    def __init__(self) -> None:
        self.ledger: list[_LedgerRecord] = []

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> _LedgerRecord | None:
        candidates = [entry for entry in self.ledger if entry.tenant_id == tenant_id]
        return max(candidates, key=lambda entry: entry.seq_no) if candidates else None

    async def add_ledger_entry(self, entry: Mapping[str, Any]) -> _LedgerRecord:
        record = _LedgerRecord(id=uuid.uuid4(), **dict(entry))
        if any(
            existing.tenant_id == record.tenant_id and existing.seq_no == record.seq_no
            for existing in self.ledger
        ):
            raise ValueError("duplicate (tenant_id, seq_no) ledger block")
        self.ledger.append(record)
        return record

    async def list_ledger_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[_LedgerRecord]:
        ordered = sorted(
            (entry for entry in self.ledger if entry.tenant_id == tenant_id),
            key=lambda entry: entry.seq_no,
        )
        window = ordered[offset:]
        return window if limit is None else window[:limit]

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int:
        return sum(1 for entry in self.ledger if entry.tenant_id == tenant_id)


@dataclass
class _PipelineRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    source_ds_id: uuid.UUID
    target_ds_id: uuid.UUID
    name: str = "用户订单宽表同步"


@dataclass
class _VersionRecord:
    id: uuid.UUID
    pipeline_id: uuid.UUID
    version_no: int
    version_sha256: str
    etl_plan_json: dict[str, Any]
    hocon_content: str
    quality_contract_json: dict[str, Any]
    supervision_contract_json: dict[str, Any]
    schema_mapping_json: dict[str, Any]
    gate_status: Any
    gate_report_json: dict[str, Any] = field(default_factory=dict)
    created_by: uuid.UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class _DataSourceRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    ds_type: DataSourceTypeEnum
    environment: EnvironmentEnum
    host: str
    port: int
    database_name: str
    username: str
    secret_ref_id: uuid.UUID
    sensitivity_level: SensitivityLevelEnum
    extra_params: dict[str, Any] = field(default_factory=dict)
    status: DataSourceStatusEnum = DataSourceStatusEnum.ACTIVE


@dataclass
class _SecretReferenceRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    secret_uri: str
    provider_type: SecretProviderTypeEnum = SecretProviderTypeEnum.HASHICORP_VAULT


@dataclass
class _ProfileRecord:
    id: uuid.UUID
    datasource_id: uuid.UUID
    table_name: str
    approx_row_count: int | None = None
    pii_columns: list[dict[str, Any]] = field(default_factory=list)
    schema_snapshot: dict[str, Any] = field(default_factory=dict)


@dataclass
class _PreparationRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    pipeline_version_id: uuid.UUID
    maker_id: uuid.UUID
    pdp_risk_level: RiskLevelEnum
    preparation_fingerprint: str
    resource_scope_json: dict[str, Any]
    data_sensitivity_level: SensitivityLevelEnum
    budget_quota_json: dict[str, Any]
    rollback_plan_json: dict[str, Any]
    status: PreparationStatusEnum
    expires_at: datetime
    created_at: datetime
    updated_at: datetime


@dataclass
class _ApprovalSlotRecord:
    id: uuid.UUID
    preparation_id: uuid.UUID
    slot_type: ApprovalSlotTypeEnum
    required_role: RoleEnum
    approver_id: uuid.UUID | None = None
    decision: ApprovalDecisionEnum = ApprovalDecisionEnum.PENDING
    comment: str | None = None
    decided_at: datetime | None = None
    signature_hash: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class _CapabilityTokenRecord:
    jti: str
    tenant_id: uuid.UUID
    preparation_id: uuid.UUID
    issued_to_operator_id: uuid.UUID
    tool_name: str
    artifact_sha256: str
    payload_json: dict[str, Any]
    ed25519_signature: str
    status: CapabilityTokenStatusEnum = CapabilityTokenStatusEnum.ISSUED
    issued_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    consumed_at: datetime | None = None
    consumed_by_run_id: uuid.UUID | None = None


@dataclass
class _ExecutionRunRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    pipeline_version_id: uuid.UUID
    preparation_id: uuid.UUID
    capability_jti: str
    operator_id: uuid.UUID
    engine_job_id: str | None = None
    status: ExecutionStatusEnum = ExecutionStatusEnum.QUEUED
    read_rows: int = 0
    valid_write_rows: int = 0
    error_redirect_rows: int = 0
    write_bytes: int = 0
    amplification_ratio: float | None = None
    rejection_rate: float | None = None
    root_cause_diagnosis_json: dict[str, Any] | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class _OutboxRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    aggregate_type: str
    aggregate_id: str
    event_type: str
    payload_json: dict[str, Any]
    status: OutboxStatusEnum = OutboxStatusEnum.PENDING
    retry_count: int = 0
    next_retry_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    processed_at: datetime | None = None


class _HarnessMemoryStore(_MemoryLedgerStore):
    """``HarnessStore`` 端口的内存实现（仅 I/O）。

    行锁语义由 ``lock_*`` 方法显式表达：单进程内直接返回同一记录（测试不做并发
    交织），但 ``consume_capability_token`` 严格复刻数据库的条件更新语义——
    仅当 ``status == ISSUED`` 且未过期时返回 1，否则返回 0。
    """

    def __init__(self) -> None:
        super().__init__()
        self.pipelines: dict[uuid.UUID, _PipelineRecord] = {}
        self.versions: dict[uuid.UUID, _VersionRecord] = {}
        self.datasources: dict[uuid.UUID, _DataSourceRecord] = {}
        self.secret_references: dict[uuid.UUID, _SecretReferenceRecord] = {}
        self.profiles: list[_ProfileRecord] = []
        self.preparations: dict[uuid.UUID, _PreparationRecord] = {}
        self.slots: dict[uuid.UUID, _ApprovalSlotRecord] = {}
        self.tokens: dict[str, _CapabilityTokenRecord] = {}
        self.execution_runs: dict[uuid.UUID, _ExecutionRunRecord] = {}
        self.outbox: dict[uuid.UUID, _OutboxRecord] = {}
        self._pending_token_rollbacks: dict[
            str, tuple[CapabilityTokenStatusEnum, datetime | None, uuid.UUID | None]
        ] = {}

    # --------------------------------------------------------------- pipeline
    async def get_pipeline_version(
        self,
        version_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> _VersionRecord | None:
        return self.versions.get(version_id)

    async def get_pipeline(self, pipeline_id: uuid.UUID) -> _PipelineRecord | None:
        return self.pipelines.get(pipeline_id)

    async def get_datasource(self, datasource_id: uuid.UUID) -> _DataSourceRecord | None:
        return self.datasources.get(datasource_id)

    async def get_secret_reference(self, secret_reference_id: uuid.UUID) -> Any:
        return self.secret_references.get(secret_reference_id)

    async def list_metadata_profiles(self, datasource_ids: Any) -> list[_ProfileRecord]:
        wanted = set(datasource_ids)
        return [profile for profile in self.profiles if profile.datasource_id in wanted]

    # ------------------------------------------------------------ preparation
    async def find_preparation_by_fingerprint(self, fingerprint: str) -> Any:
        for record in self.preparations.values():
            if record.preparation_fingerprint == fingerprint:
                return record
        return None

    async def add_preparation(self, preparation: Any) -> Any:
        self.preparations[preparation.id] = preparation
        return preparation

    async def add_approval_slots(self, slots: Any) -> None:
        for slot in slots:
            self.slots[slot.id] = slot

    async def get_preparation(self, preparation_id: uuid.UUID) -> Any:
        return self.preparations.get(preparation_id)

    async def lock_preparation(self, preparation_id: uuid.UUID) -> Any:
        return self.preparations.get(preparation_id)

    async def list_approval_slots(
        self,
        preparation_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> list[_ApprovalSlotRecord]:
        return sorted(
            (slot for slot in self.slots.values() if slot.preparation_id == preparation_id),
            key=lambda slot: slot.slot_type.value,
        )

    async def list_preparations(
        self,
        tenant_id: uuid.UUID,
        *,
        status: PreparationStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[_PreparationRecord]:
        records = [
            record
            for record in self.preparations.values()
            if record.tenant_id == tenant_id and (status is None or record.status == status)
        ]
        records.sort(key=lambda record: record.created_at, reverse=True)
        return records[offset : offset + limit]

    async def count_preparations(
        self,
        tenant_id: uuid.UUID,
        *,
        status: PreparationStatusEnum | None = None,
    ) -> int:
        return sum(
            1
            for record in self.preparations.values()
            if record.tenant_id == tenant_id and (status is None or record.status == status)
        )

    # ---------------------------------------------------------------- tokens
    async def add_capability_token(self, token: Any) -> Any:
        self.tokens[token.jti] = token
        return token

    async def get_capability_token(self, jti: str, *, for_update: bool = False) -> Any:
        return self.tokens.get(jti)

    async def consume_capability_token(
        self,
        jti: str,
        *,
        run_id: uuid.UUID | None,
        now: datetime,
    ) -> int:
        record = self.tokens.get(jti)
        if record is None:
            return 0
        if record.status != CapabilityTokenStatusEnum.ISSUED:
            return 0
        expires_at = record.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= now:
            return 0
        self._pending_token_rollbacks.setdefault(
            jti,
            (record.status, record.consumed_at, record.consumed_by_run_id),
        )
        record.status = CapabilityTokenStatusEnum.CONSUMED
        record.consumed_at = now
        record.consumed_by_run_id = run_id
        return 1

    # -------------------------------------------------------------- execution
    async def add_execution_run(self, run: Any) -> Any:
        self.execution_runs[run.id] = run
        return run

    async def add_outbox_event(self, event: Any) -> Any:
        self.outbox[event.id] = event
        return event

    async def list_pending_outbox_events(
        self,
        *,
        now: datetime,
        limit: int = 50,
    ) -> list[_OutboxRecord]:
        pending = [
            record
            for record in self.outbox.values()
            if record.status == OutboxStatusEnum.PENDING
            and (record.next_retry_at is None or record.next_retry_at <= now)
        ]
        pending.sort(key=lambda record: record.created_at)
        return pending[:limit]

    async def lock_outbox_event(self, event_id: uuid.UUID) -> Any:
        return self.outbox.get(event_id)

    # ------------------------------------------------------------- transaction
    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        self._pending_token_rollbacks.clear()
        return None

    async def rollback(self) -> None:
        for jti, (status, consumed_at, consumed_by_run_id) in (
            self._pending_token_rollbacks.items()
        ):
            record = self.tokens.get(jti)
            if record is not None:
                record.status = status
                record.consumed_at = consumed_at
                record.consumed_by_run_id = consumed_by_run_id
        self._pending_token_rollbacks.clear()
        return None


# ===========================================================================
# 独立实现的 1.3.4 公式复算工具（故意不复用生产代码，避免同源 bug）
# ===========================================================================
def _iso_utc(timestamp: datetime) -> str:
    aware = timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp
    return aware.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _recompute_block_hash(record: _LedgerRecord) -> str:
    preimage = (
        f"{record.prev_hash}|{record.seq_no}|{record.tenant_id}|{_iso_utc(record.timestamp_iso)}|"
        f"{record.actor_id}|{record.event_type}|{record.artifact_hash}|"
        f"{record.payload_canonical_json}"
    ).encode()
    return hashlib.sha256(preimage).hexdigest()


def _artifact(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ===========================================================================
# T4.1 Evidence Ledger：链式哈希 + Ed25519 + 篡改检测
# ===========================================================================
async def test_evidence_ledger_chain_and_tamper_detection() -> None:
    key_manager = _ledger_key_manager()
    service = EvidenceLedgerService(key_manager)
    store = _MemoryLedgerStore()
    tenant_id = uuid.uuid4()
    actor_id = uuid.uuid4()

    # ------------------------------------------------------------------
    # 1) 创世区块与链式链接
    # ------------------------------------------------------------------
    entries = await _seed_chain(
        service=service,
        store=store,
        tenant_id=tenant_id,
        actor_id=actor_id,
    )
    assert [entry.seq_no for entry in entries] == [1, 2, 3, 4]
    assert entries[0].prev_hash == GENESIS_PREV_HASH == "0" * 64
    for previous, current in zip(entries, entries[1:], strict=False):
        assert current.prev_hash == previous.current_hash
        assert previous.tenant_id == current.tenant_id == tenant_id

    # 每条区块都严格满足 1.3.4 公式，且 Ed25519 签名可被公开验签通过
    for entry in entries:
        assert entry.current_hash == _recompute_block_hash(entry)
        assert len(entry.current_hash) == 64
        assert key_manager.verify_detached(
            entry.current_hash.encode("utf-8"),
            entry.ed25519_signature,
        )

    # payload 采用 Canonical JSON（键升序、无空白分隔符）
    assert entries[0].payload_canonical_json == '{"index":0,"note":"第 0 条账本事件"}'
    assert format_ledger_timestamp(entries[0].timestamp_iso) == "2026-11-12T09:15:02.123456Z"

    # ------------------------------------------------------------------
    # 2) 全链验真通过
    # ------------------------------------------------------------------
    report = await service.verify_tenant_chain(store, tenant_id)
    assert isinstance(report, LedgerVerificationReport)
    assert report.tenant_id == tenant_id
    assert report.total_blocks == 4
    assert report.is_valid is True
    assert report.broken_at_seq_no is None
    assert report.error_detail is None
    assert report.head_hash == entries[-1].current_hash

    # 空链也必须是合法链（head = 创世哈希）
    empty_report = await service.verify_tenant_chain(store, uuid.uuid4())
    assert empty_report.is_valid is True
    assert empty_report.total_blocks == 0
    assert empty_report.head_hash == GENESIS_PREV_HASH

    # ------------------------------------------------------------------
    # 3) 租户链完全隔离：另一租户从 seq_no = 1 / 创世 prev_hash 重新起链
    # ------------------------------------------------------------------
    other_tenant = uuid.uuid4()
    other_entries = await _seed_chain(
        service=service,
        store=store,
        tenant_id=other_tenant,
        actor_id=uuid.uuid4(),
        count=2,
    )
    assert other_entries[0].seq_no == 1
    assert other_entries[0].prev_hash == GENESIS_PREV_HASH
    assert other_entries[0].current_hash != entries[0].current_hash
    other_report = await service.verify_tenant_chain(store, other_tenant)
    assert other_report.is_valid is True
    assert other_report.total_blocks == 2
    assert (await service.verify_tenant_chain(store, tenant_id)).total_blocks == 4

    # ------------------------------------------------------------------
    # 4) 篡改 payload：在首个被篡改区块处断裂
    # ------------------------------------------------------------------
    tampered_store, tampered_entries = await _fresh_chain(service)
    tampered_entries[1].payload_canonical_json = '{"index":1,"note":"被篡改的载荷"}'
    tamper_report = await service.verify_tenant_chain(
        tampered_store,
        tampered_entries[0].tenant_id,
    )
    assert tamper_report.is_valid is False
    assert tamper_report.broken_at_seq_no == 2
    assert "区块哈希不匹配" in str(tamper_report.error_detail)
    assert tampered_store.ledger[2].current_hash  # 后续区块仍然存在，只是链已断裂

    # ------------------------------------------------------------------
    # 5) 篡改 current_hash（例如把金额/审批结论换掉）
    # ------------------------------------------------------------------
    hash_store, hash_entries = await _fresh_chain(service)
    hash_entries[2].current_hash = "f" * 64
    hash_report = await service.verify_tenant_chain(hash_store, hash_entries[0].tenant_id)
    assert hash_report.is_valid is False
    assert hash_report.broken_at_seq_no == 3

    # ------------------------------------------------------------------
    # 6) 篡改 Ed25519 签名
    # ------------------------------------------------------------------
    signature_store, signature_entries = await _fresh_chain(service)
    signature = signature_entries[1].ed25519_signature
    tampered_signature = ("A" if signature[0] != "A" else "B") + signature[1:]
    signature_entries[1].ed25519_signature = tampered_signature
    signature_report = await service.verify_tenant_chain(
        signature_store,
        signature_entries[0].tenant_id,
    )
    assert signature_report.is_valid is False
    assert signature_report.broken_at_seq_no == 2
    assert "Ed25519 签名验签失败" in str(signature_report.error_detail)

    # ------------------------------------------------------------------
    # 7) 篡改 prev_hash（伪造链接）
    # ------------------------------------------------------------------
    prev_store, prev_entries = await _fresh_chain(service)
    prev_entries[3].prev_hash = "1" * 64
    prev_report = await service.verify_tenant_chain(prev_store, prev_entries[0].tenant_id)
    assert prev_report.is_valid is False
    assert prev_report.broken_at_seq_no == 4
    assert "prev_hash 断裂" in str(prev_report.error_detail)

    # ------------------------------------------------------------------
    # 8) 删除中间区块：seq_no 不连续被立即发现
    # ------------------------------------------------------------------
    delete_store, delete_entries = await _fresh_chain(service)
    tenant = delete_entries[0].tenant_id
    delete_store.ledger.remove(delete_entries[1])
    delete_report = await service.verify_tenant_chain(delete_store, tenant)
    assert delete_report.is_valid is False
    assert delete_report.broken_at_seq_no == 3
    assert "区块序号不连续" in str(delete_report.error_detail)

    # ------------------------------------------------------------------
    # 9) 纯函数硬约束：非法 artifact_hash / 非 Mapping payload 必须拒绝
    # ------------------------------------------------------------------
    with pytest.raises(ValueError):
        build_ledger_block(
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type="BAD",
            artifact_hash="not-a-sha256",
            payload={},
            seq_no=1,
            prev_hash=GENESIS_PREV_HASH,
            signing_key=key_manager,
        )
    with pytest.raises(TypeError):
        await service.append_event(
            store,
            tenant_id,
            actor_id,
            "BAD",
            _artifact("x"),
            ["not", "a", "mapping"],  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        await service.append_event(
            store,
            tenant_id,
            actor_id,
            "BAD_NAN",
            _artifact("nan"),
            {"bad": float("nan")},
        )

    # ------------------------------------------------------------------
    # 10) 与 T3.4 版本冻结账本区块的公式兼容性（同一 1.3.4 公式）
    # ------------------------------------------------------------------
    from app.api.v1.studio import ARTIFACT_VERSION_FROZEN

    compat_store = _MemoryLedgerStore()
    compat_tenant = uuid.uuid4()
    compat_actor = uuid.uuid4()
    compat_artifact = _artifact("version-freeze")
    frozen_block = build_ledger_block(
        tenant_id=compat_tenant,
        actor_id=compat_actor,
        event_type=ARTIFACT_VERSION_FROZEN,
        artifact_hash=compat_artifact,
        payload={"pipeline_id": str(uuid.uuid4()), "version_sha256": compat_artifact},
        seq_no=1,
        prev_hash=GENESIS_PREV_HASH,
        signing_key=key_manager,
        timestamp=datetime(2026, 11, 12, 9, 15, 2, 123456, tzinfo=UTC),
    )
    await compat_store.add_ledger_entry(frozen_block)
    compat_report = await service.verify_tenant_chain(compat_store, compat_tenant)
    assert compat_report.is_valid is True
    assert compat_store.ledger[0].event_type == ARTIFACT_VERSION_FROZEN
    assert frozen_block["current_hash"] == _recompute_block_hash(compat_store.ledger[0])


async def _seed_chain(
    *,
    service: EvidenceLedgerService,
    store: _MemoryLedgerStore,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    count: int = 4,
) -> list[_LedgerRecord]:
    base = datetime(2026, 11, 12, 9, 15, 2, 123456, tzinfo=UTC)
    for index in range(count):
        await service.append_event(
            store,
            tenant_id,
            actor_id,
            "TEST_EVENT",
            _artifact(f"payload-{index}"),
            {"index": index, "note": f"第 {index} 条账本事件"},
            timestamp=base + timedelta(seconds=index, microseconds=index),
        )
    return list(await store.list_ledger_entries(tenant_id))


async def _fresh_chain(
    service: EvidenceLedgerService,
) -> tuple[_MemoryLedgerStore, list[_LedgerRecord]]:
    """构造一条全新的 4 区块链，供各篡改场景独立使用。"""
    store = _MemoryLedgerStore()
    entries = await _seed_chain(
        service=service,
        store=store,
        tenant_id=uuid.uuid4(),
        actor_id=uuid.uuid4(),
    )
    return store, entries


def _ledger_key_manager() -> Ed25519KeyManager:
    return Ed25519KeyManager(key_id="phase4-ledger-test-key")


# ===========================================================================
# Phase 4 环境构造：真实生产服务 + 内存 I/O
# ===========================================================================
_HOCON = """env {
  job.mode = "BATCH"
}
source {
  Jdbc {
    url = "jdbc:mysql://localhost:3306/shop"
    user = "etl_reader"
    password = "${SECRET_SOURCE_PASSWORD}"
    query = "SELECT order_id, user_id, order_amount, updated_at FROM shop.orders"
  }
}
transform {
  Sql {
    query = "SELECT order_id, user_name, order_amount FROM joined WHERE order_amount >= 0"
  }
}
sink {
  Jdbc {
    url = "jdbc:postgresql://localhost:5433/dw_olap"
    user = "dw_writer"
    password = "${SECRET_TARGET_PASSWORD}"
    query = "INSERT INTO user_orders_wide__shadow (order_id, user_name) VALUES (?, ?)"
    data_save_mode = "DROP_DATA"
  }
}
"""

_SOURCE_SCHEMA = {
    "table_name": "shop.orders",
    "columns": [
        {"name": "order_id", "data_type": "BIGINT"},
        {"name": "user_id", "data_type": "BIGINT"},
        {"name": "order_amount", "data_type": "DECIMAL(18,2)"},
        {"name": "updated_at", "data_type": "TIMESTAMP"},
    ],
    "primary_keys": ["order_id"],
}

_TARGET_SCHEMA = {
    "table_name": "user_orders_wide",
    "columns": [
        {"name": "order_id", "data_type": "BIGINT"},
        {"name": "user_name", "data_type": "VARCHAR(128)"},
        {"name": "order_amount", "data_type": "DECIMAL(18,2)"},
    ],
    "primary_keys": ["order_id"],
}


def _etl_plan(*, pii: bool = True) -> EtlPlan:
    return EtlPlan(
        source_tables=["shop.orders", "shop.users"],
        join_conditions=[
            JoinClause(
                left_table="shop.orders",
                left_column="user_id",
                right_table="shop.users",
                right_column="id",
                join_type="INNER",
            )
        ],
        field_mappings=[
            FieldMapping(
                source_table="shop.orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="shop.users",
                source_column="full_name",
                target_column="user_name",
                pii_transform="MASK_NAME" if pii else "NONE",
            ),
            FieldMapping(
                source_table="shop.orders",
                source_column="order_amount",
                target_column="order_amount",
                cast_to="DECIMAL(18,2)",
                json_value_kind="NUMBER",
            ),
        ],
        target_table="user_orders_wide",
        shadow_table="user_orders_wide__shadow",
        error_table="user_orders_wide_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _quality_contract() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="NEGATIVE_AMOUNT",
                column="order_amount",
                sql_predicate="order_amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="订单金额不得为负数",
            )
        ],
        max_rejection_rate=0.20,
    )


def _supervision_contract() -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_read_rows=1_000_000,
        max_write_bytes=536_870_912,
        max_execution_seconds=600,
        max_amplification_ratio=1.2,
        max_rejection_rate=0.20,
    )


def _make_users(tenant_id: uuid.UUID) -> dict[str, UserContext]:
    def user(username: str, role: RoleEnum) -> UserContext:
        return UserContext(
            user_id=uuid.uuid4(),
            tenant_id=tenant_id,
            username=username,
            roles={role},
        )

    return {
        "maker": user("maker_alice", RoleEnum.MAKER),
        "data_approver": user("checker_data_bob", RoleEnum.DATA_APPROVER),
        "security_approver": user("checker_sec_charlie", RoleEnum.SECURITY_APPROVER),
        "second_security_approver": user(
            "checker_sec_erin",
            RoleEnum.SECURITY_APPROVER,
        ),
        "operator": user("operator_dave", RoleEnum.OPERATOR),
        "auditor": user("auditor_eve", RoleEnum.AUDITOR),
    }


def _build_environment(
    *,
    environment: EnvironmentEnum = EnvironmentEnum.PROD,
    source_sensitivity: SensitivityLevelEnum = SensitivityLevelEnum.L3_CONFIDENTIAL,
    target_sensitivity: SensitivityLevelEnum | None = None,
    gate_status: GateStatusEnum = GateStatusEnum.PASSED,
    approx_rows: int = 250_000,
    pii: bool = True,
    hocon: str | None = None,
    pipeline_tenant: uuid.UUID | None = None,
    secret_tenant: uuid.UUID | None = None,
) -> SimpleNamespace:
    """构造一套隔离的 Harness 环境（真实服务 + 内存 I/O）。"""
    tenant_id = uuid.uuid4()
    key_manager = Ed25519KeyManager(key_id=f"phase4-test-{uuid.uuid4().hex[:8]}")
    store = _HarnessMemoryStore()
    users = _make_users(tenant_id)
    target_sensitivity = target_sensitivity or source_sensitivity

    source_secret_id = uuid.uuid4()
    target_secret_id = uuid.uuid4()
    source_ds = _DataSourceRecord(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="mysql_prod",
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=environment,
        host="localhost",
        port=3306,
        database_name="mysql_prod",
        username="etl_reader",
        secret_ref_id=source_secret_id,
        sensitivity_level=source_sensitivity,
    )
    target_ds = _DataSourceRecord(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="doris_prod",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=environment,
        host="localhost",
        port=5433,
        database_name="doris_prod",
        username="dw_writer",
        secret_ref_id=target_secret_id,
        sensitivity_level=target_sensitivity,
    )
    store.datasources = {source_ds.id: source_ds, target_ds.id: target_ds}
    store.secret_references = {
        source_secret_id: _SecretReferenceRecord(
            id=source_secret_id,
            tenant_id=secret_tenant or tenant_id,
            secret_uri="vault://kv/data/tenant_1/mysql_prod",
        ),
        target_secret_id: _SecretReferenceRecord(
            id=target_secret_id,
            tenant_id=tenant_id,
            secret_uri="vault://kv/data/tenant_1/doris_prod",
        ),
    }

    source_profile = _ProfileRecord(
        id=uuid.uuid4(),
        datasource_id=source_ds.id,
        table_name="shop.orders",
        approx_row_count=approx_rows,
        pii_columns=(
            [{"column": "phone", "pii_type": "PHONE"}, {"column": "full_name", "pii_type": "NAME"}]
            if pii
            else []
        ),
        schema_snapshot=dict(_SOURCE_SCHEMA),
    )
    target_profile = _ProfileRecord(
        id=uuid.uuid4(),
        datasource_id=target_ds.id,
        table_name="user_orders_wide",
        approx_row_count=None,
        pii_columns=[],
        schema_snapshot=dict(_TARGET_SCHEMA),
    )
    store.profiles = [source_profile, target_profile]

    plan = _etl_plan(pii=pii)
    quality = _quality_contract()
    supervision = _supervision_contract()
    schema_mapping = build_schema_mapping_snapshot(
        plan,
        [_SOURCE_SCHEMA],
        _TARGET_SCHEMA,
    )
    hocon_text = hocon if hocon is not None else _HOCON
    version_sha256 = compute_pipeline_version_sha256(
        plan=plan,
        quality=quality,
        supervision=supervision,
        hocon_text=hocon_text,
        schema_mapping=schema_mapping,
        source_datasource_id=source_ds.id,
        target_datasource_id=target_ds.id,
    )

    pipeline = _PipelineRecord(
        id=uuid.uuid4(),
        tenant_id=pipeline_tenant or tenant_id,
        source_ds_id=source_ds.id,
        target_ds_id=target_ds.id,
    )
    version = _VersionRecord(
        id=uuid.uuid4(),
        pipeline_id=pipeline.id,
        version_no=1,
        version_sha256=version_sha256,
        etl_plan_json=plan.model_dump(mode="json"),
        hocon_content=hocon_text,
        quality_contract_json=quality.model_dump(mode="json"),
        supervision_contract_json=supervision.model_dump(mode="json"),
        schema_mapping_json=schema_mapping,
        gate_status=gate_status,
        gate_report_json={"passed": gate_status is GateStatusEnum.PASSED, "errors": []},
        created_by=users["maker"].user_id,
    )
    store.pipelines[pipeline.id] = pipeline
    store.versions[version.id] = version

    ledger = EvidenceLedgerService(key_manager)
    pdp = PolicyDecisionPoint()
    preparation_service = PreparationService(ledger=ledger, pdp=pdp)
    approval_service = ApprovalService(ledger=ledger)
    issuer = CapabilityIssuer(key_manager)
    verifier = CapabilityVerifier(key_manager)
    replay_guard = ReplayGuard(redis_ttl_seconds=600)
    outbox_service = OutboxService()
    tool_broker = ToolBroker(
        issuer=issuer,
        verifier=verifier,
        ledger=ledger,
        replay_guard=replay_guard,
        outbox=outbox_service,
    )

    return SimpleNamespace(
        tenant_id=tenant_id,
        store=store,
        users=users,
        source_ds=source_ds,
        target_ds=target_ds,
        source_profile=source_profile,
        target_profile=target_profile,
        pipeline=pipeline,
        version=version,
        plan=plan,
        quality=quality,
        supervision=supervision,
        schema_mapping=schema_mapping,
        key_manager=key_manager,
        ledger=ledger,
        pdp=pdp,
        preparation_service=preparation_service,
        approval_service=approval_service,
        issuer=issuer,
        verifier=verifier,
        replay_guard=replay_guard,
        outbox_service=outbox_service,
        tool_broker=tool_broker,
    )


@pytest.fixture()
def harness_env() -> Iterator[SimpleNamespace]:
    """默认场景：PROD + L3 机密 + 25 万行 + PII → P3 双槽位审批。"""
    yield _build_environment()


# ===========================================================================
# T4.2 PDP 风险评级与 Prepare 准备单冻结
# ===========================================================================
def _pdp_inputs(
    *,
    environment: EnvironmentEnum = EnvironmentEnum.PROD,
    sensitivity: SensitivityLevelEnum = SensitivityLevelEnum.L3_CONFIDENTIAL,
    gate_status: GateStatusEnum | str = GateStatusEnum.PASSED,
    rows: int = 250_000,
    pii: bool = True,
    hocon: str | None = None,
    field_expression: str | None = None,
    source_tenant: uuid.UUID | None = None,
    target_tenant: uuid.UUID | None = None,
) -> tuple[SimpleNamespace, SimpleNamespace, SimpleNamespace, list[SimpleNamespace]]:
    tenant_id = uuid.uuid4()
    source_tenant = source_tenant or tenant_id
    target_tenant = target_tenant or tenant_id

    source = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=source_tenant,
        environment=environment,
        sensitivity_level=sensitivity,
        database_name="mysql_prod",
    )
    target = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=target_tenant,
        environment=environment,
        sensitivity_level=sensitivity,
        database_name="doris_prod",
    )
    mappings: list[dict[str, Any]] = [
        {
            "source_table": "shop.users",
            "source_column": "phone",
            "target_column": "phone",
            "pii_transform": "MASK_PHONE" if pii else "NONE",
        }
    ]
    if field_expression is not None:
        mappings[0]["expression"] = field_expression
    version = SimpleNamespace(
        gate_status=gate_status,
        hocon_content=hocon if hocon is not None else _HOCON,
        etl_plan_json={"source_tables": ["shop.orders"], "field_mappings": mappings},
        supervision_contract_json={"max_read_rows": 1_000_000},
    )
    profiles = [
        SimpleNamespace(
            table_name="shop.orders",
            approx_row_count=rows,
            pii_columns=[{"column": "phone", "pii_type": "PHONE"}] if pii else [],
        )
    ]
    return version, source, target, profiles


def test_pdp_risk_matrix() -> None:
    pdp = PolicyDecisionPoint()

    # P3：PROD + L3 机密
    version, source, target, profiles = _pdp_inputs()
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.blocked is False
    assert decision.risk_level is RiskLevelEnum.P3_HIGH
    assert decision.required_slot_types == (
        ApprovalSlotTypeEnum.DATA_REVIEW,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
    )
    assert decision.environment is EnvironmentEnum.PROD
    assert decision.data_sensitivity_level is SensitivityLevelEnum.L3_CONFIDENTIAL
    assert decision.estimated_impact_rows == 250_000
    assert decision.pii_detected is True
    assert any("PROD" in item for item in decision.rationale)

    # P3：PROD + 普通敏感度但预估行数 > 100,000
    version, source, target, profiles = _pdp_inputs(
        sensitivity=SensitivityLevelEnum.L2_INTERNAL,
        rows=200_000,
        pii=False,
    )
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.risk_level is RiskLevelEnum.P3_HIGH
    assert any("100000" in item for item in decision.rationale)

    # P2：PROD + 普通敏感度 + 小规模
    version, source, target, profiles = _pdp_inputs(
        sensitivity=SensitivityLevelEnum.L2_INTERNAL,
        rows=1_000,
        pii=False,
    )
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.risk_level is RiskLevelEnum.P2_MEDIUM
    assert decision.required_slot_types == (
        ApprovalSlotTypeEnum.DATA_REVIEW,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
    )

    # P2：STAGING + PII
    version, source, target, profiles = _pdp_inputs(
        environment=EnvironmentEnum.STAGING,
        sensitivity=SensitivityLevelEnum.L2_INTERNAL,
        rows=1_000,
        pii=True,
    )
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.risk_level is RiskLevelEnum.P2_MEDIUM

    # P1：DEV + 无 PII + 行数 < 10,000 → 单槽位
    version, source, target, profiles = _pdp_inputs(
        environment=EnvironmentEnum.DEV,
        sensitivity=SensitivityLevelEnum.L1_PUBLIC,
        rows=500,
        pii=False,
    )
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.risk_level is RiskLevelEnum.P1_LOW
    assert decision.required_slot_types == (ApprovalSlotTypeEnum.DATA_REVIEW,)

    # DEV 但含 PII：保守升级到 P2
    version, source, target, profiles = _pdp_inputs(
        environment=EnvironmentEnum.DEV,
        sensitivity=SensitivityLevelEnum.L1_PUBLIC,
        rows=500,
        pii=True,
    )
    assert pdp.evaluate(version, source, target, profiles).risk_level is RiskLevelEnum.P2_MEDIUM

    # ---------------------------------------------------------------- P0 阻断
    # 门禁未通过
    version, source, target, profiles = _pdp_inputs(gate_status=GateStatusEnum.FAILED)
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.blocked is True
    assert decision.risk_level is RiskLevelEnum.P0_BLOCKED
    assert decision.required_slot_types == ()
    assert any("门禁" in item for item in decision.rationale)

    # 破坏性 DDL
    version, source, target, profiles = _pdp_inputs(
        hocon=_HOCON + "\n-- DROP TABLE shop.users;\n",
    )
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.blocked is True
    assert any("DROP TABLE" in item for item in decision.rationale)

    # EtlPlan 表达式里的多语句 SQL 注入
    version, source, target, profiles = _pdp_inputs(
        field_expression="1 = 1; DELETE FROM shop.users; --",
    )
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.blocked is True

    # 跨租户访问数据源
    other_tenant = uuid.uuid4()
    version, source, target, profiles = _pdp_inputs(target_tenant=other_tenant)
    decision = pdp.evaluate(version, source, target, profiles)
    assert decision.blocked is True
    assert any("跨租户" in item for item in decision.rationale)


async def test_pdp_and_prepare_freeze(harness_env: SimpleNamespace) -> None:
    env = harness_env
    store = env.store
    service = env.preparation_service
    maker = env.users["maker"]

    view = await service.prepare(
        store,
        user=maker,
        pipeline_version_id=env.version.id,
        justification="场景 1：订单宽表去重投产",
    )

    # ------------------------------------------------------------------
    # 1) 冻结事实
    # ------------------------------------------------------------------
    assert view.status is PreparationStatusEnum.FROZEN_PENDING_APPROVAL
    assert view.pdp_risk_level is RiskLevelEnum.P3_HIGH
    assert view.environment is EnvironmentEnum.PROD
    assert view.data_sensitivity_level is SensitivityLevelEnum.L3_CONFIDENTIAL
    assert view.maker_id == maker.user_id
    assert view.pipeline_id == env.pipeline.id
    assert view.estimated_impact_rows == 250_000
    assert view.can_commit is False
    assert view.pdp_rationale
    assert view.secret_refs == [
        "vault://kv/data/tenant_1/doris_prod",
        "vault://kv/data/tenant_1/mysql_prod",
    ]

    # 影响范围必须带真实库名前缀
    assert view.resource_scope == {
        "source_tables": ["mysql_prod.shop.orders", "mysql_prod.shop.users"],
        "target_table": "doris_prod.user_orders_wide",
        "shadow_table": "doris_prod.user_orders_wide__shadow",
        "error_table": "doris_prod.user_orders_wide_err",
    }

    # 运行预算严格来自冻结的监督契约
    assert view.budget_quota["max_read_rows"] == env.supervision.max_read_rows
    assert view.budget_quota["max_write_bytes"] == env.supervision.max_write_bytes
    assert view.budget_quota["max_execution_seconds"] == env.supervision.max_execution_seconds
    assert view.budget_quota["max_amplification_ratio"] == env.supervision.max_amplification_ratio
    assert view.budget_quota["max_rejection_rate"] == env.supervision.max_rejection_rate

    # 回滚计划
    assert view.rollback_plan["strategy"] == "DROP_SHADOW_AND_KEEP_TARGET"
    assert (
        "DROP TABLE IF EXISTS doris_prod.user_orders_wide__shadow;"
        in (view.rollback_plan["cleanup_sql"])
    )
    assert view.rollback_plan["target_untouched_until_atomic_swap"] is True

    # 双槽位审批，角色严格匹配
    assert [slot.slot_type for slot in view.approval_slots] == [
        ApprovalSlotTypeEnum.DATA_REVIEW,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
    ]
    assert [slot.required_role for slot in view.approval_slots] == [
        RoleEnum.DATA_APPROVER,
        RoleEnum.SECURITY_APPROVER,
    ]
    assert all(slot.decision is ApprovalDecisionEnum.PENDING for slot in view.approval_slots)
    assert all(slot.approver_id is None for slot in view.approval_slots)

    # ------------------------------------------------------------------
    # 2) 按 1.3.2 公式独立复算 preparation_fingerprint
    # ------------------------------------------------------------------
    payload = {
        "budget_quota": view.budget_quota,
        "data_sensitivity_level": "L3_CONFIDENTIAL",
        "environment": "PROD",
        "maker_id": str(maker.user_id),
        "pipeline_version_sha256": env.version.version_sha256,
        "pdp_risk_level": "P3_HIGH",
        "resource_scope": view.resource_scope,
        "rollback_plan": view.rollback_plan,
        "secret_refs": sorted(view.secret_refs),
        "tenant_id": str(env.tenant_id),
    }
    assert compute_sha256_hex(payload) == view.preparation_fingerprint
    assert view.preparation_fingerprint == compute_preparation_fingerprint(
        tenant_id=env.tenant_id,
        maker_id=maker.user_id,
        pipeline_version_sha256=env.version.version_sha256,
        pdp_risk_level=RiskLevelEnum.P3_HIGH,
        environment=EnvironmentEnum.PROD,
        data_sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
        resource_scope=view.resource_scope,
        budget_quota=view.budget_quota,
        rollback_plan=view.rollback_plan,
        secret_refs=view.secret_refs,
    )

    # ------------------------------------------------------------------
    # 3) 持久化事实 + 有效期
    # ------------------------------------------------------------------
    record = store.preparations[view.id]
    assert record.status is PreparationStatusEnum.FROZEN_PENDING_APPROVAL
    assert record.preparation_fingerprint == view.preparation_fingerprint
    assert record.expires_at - record.created_at == timedelta(minutes=60)
    assert len(store.slots) == 2

    # ------------------------------------------------------------------
    # 4) 账本：PREPARATION_FROZEN 创世区块
    # ------------------------------------------------------------------
    assert len(store.ledger) == 1
    entry = store.ledger[0]
    assert entry.seq_no == 1
    assert entry.prev_hash == GENESIS_PREV_HASH
    assert entry.event_type == PREPARATION_FROZEN
    assert entry.artifact_hash == view.preparation_fingerprint
    assert entry.current_hash == _recompute_block_hash(entry)
    assert env.key_manager.verify_detached(
        entry.current_hash.encode("utf-8"),
        entry.ed25519_signature,
    )
    ledger_payload = json.loads(entry.payload_canonical_json)
    assert ledger_payload["preparation_id"] == str(view.id)
    assert ledger_payload["pipeline_version_id"] == str(env.version.id)
    assert ledger_payload["pdp_risk_level"] == "P3_HIGH"

    # ------------------------------------------------------------------
    # 5) 零外部副作用：绝不创建令牌 / 运行实例 / Outbox 事件
    # ------------------------------------------------------------------
    assert store.tokens == {}
    assert store.execution_runs == {}
    assert store.outbox == {}

    # ------------------------------------------------------------------
    # 6) 幂等/重复冻结防护
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as duplicated:
        await service.prepare(store, user=maker, pipeline_version_id=env.version.id)
    assert duplicated.value.status_code == 409
    assert duplicated.value.detail == "PREPARATION_ALREADY_FROZEN"
    assert len(store.preparations) == 1

    # ------------------------------------------------------------------
    # 7) 角色与租户隔离
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as forbidden:
        await service.prepare(
            store,
            user=env.users["operator"],
            pipeline_version_id=env.version.id,
        )
    assert forbidden.value.status_code == 403
    assert forbidden.value.detail == "RBAC_MAKER_ROLE_REQUIRED"

    other_tenant_maker = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        username="other_maker",
        roles={RoleEnum.MAKER},
    )
    with pytest.raises(HTTPException) as hidden:
        await service.prepare(
            store,
            user=other_tenant_maker,
            pipeline_version_id=env.version.id,
        )
    assert hidden.value.status_code == 404
    assert hidden.value.detail == "PIPELINE_VERSION_NOT_FOUND"

    # 查询接口：同租户可见、跨租户 404
    fetched = await service.get_preparation(store, view.id, user=maker)
    assert fetched.id == view.id
    assert fetched.preparation_fingerprint == view.preparation_fingerprint
    listed = await service.list_preparations(store, user=maker)
    assert listed.total == 1
    assert listed.items[0].id == view.id
    with pytest.raises(HTTPException) as not_found:
        await service.get_preparation(store, view.id, user=other_tenant_maker)
    assert not_found.value.status_code == 404

    # ------------------------------------------------------------------
    # 8) P1 单槽位（DEV + 无 PII + 小规模）
    # ------------------------------------------------------------------
    dev_env = _build_environment(
        environment=EnvironmentEnum.DEV,
        source_sensitivity=SensitivityLevelEnum.L1_PUBLIC,
        approx_rows=500,
        pii=False,
    )
    dev_view = await dev_env.preparation_service.prepare(
        dev_env.store,
        user=dev_env.users["maker"],
        pipeline_version_id=dev_env.version.id,
    )
    assert dev_view.pdp_risk_level is RiskLevelEnum.P1_LOW
    assert [slot.slot_type for slot in dev_view.approval_slots] == [
        ApprovalSlotTypeEnum.DATA_REVIEW
    ]

    # ------------------------------------------------------------------
    # 9) 门禁未通过 / 跨租户 Secret：P0 阻断（403 PDP_BLOCKED_P0）
    # ------------------------------------------------------------------
    failed_env = _build_environment(gate_status=GateStatusEnum.FAILED)
    with pytest.raises(PdpBlockedError) as blocked:
        await failed_env.preparation_service.prepare(
            failed_env.store,
            user=failed_env.users["maker"],
            pipeline_version_id=failed_env.version.id,
        )
    assert blocked.value.status_code == 403
    assert blocked.value.detail == "PDP_BLOCKED_P0"
    assert blocked.value.pdp_rationale
    assert failed_env.store.preparations == {}

    secret_env = _build_environment(secret_tenant=uuid.uuid4())
    with pytest.raises(PdpBlockedError) as secret_blocked:
        await secret_env.preparation_service.prepare(
            secret_env.store,
            user=secret_env.users["maker"],
            pipeline_version_id=secret_env.version.id,
        )
    assert secret_blocked.value.detail == "PDP_BLOCKED_P0"
    assert any("跨租户 Secret" in item for item in secret_blocked.value.pdp_rationale)

    # 准备单跨租户 PipelineVersion（pipeline 属于其他租户）→ 404
    foreign_env = _build_environment(pipeline_tenant=uuid.uuid4())
    with pytest.raises(HTTPException) as foreign:
        await foreign_env.preparation_service.prepare(
            foreign_env.store,
            user=foreign_env.users["maker"],
            pipeline_version_id=foreign_env.version.id,
        )
    assert foreign.value.status_code == 404
    assert foreign.value.detail == "PIPELINE_VERSION_NOT_FOUND"


# ===========================================================================
# T4.3 Approve 阶段：四眼独立审批与职责分离硬约束
# ===========================================================================
def _slot(view: Any, slot_type: ApprovalSlotTypeEnum) -> Any:
    return next(slot for slot in view.approval_slots if slot.slot_type is slot_type)


async def test_four_eyes_approval_sod_constraints(
    harness_env: SimpleNamespace,
) -> None:
    env = harness_env
    store = env.store
    preparation_service = env.preparation_service
    approval = env.approval_service
    maker = env.users["maker"]
    data_approver = env.users["data_approver"]
    security_approver = env.users["security_approver"]
    audit = env.users["auditor"]

    view = await preparation_service.prepare(
        store,
        user=maker,
        pipeline_version_id=env.version.id,
    )
    preparation_id = view.id

    # ------------------------------------------------------------------
    # 1) 禁止自批：Maker 本人审批自己的准备单
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as self_approval:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            maker,
            "APPROVED",
            "自己批自己的准备单",
        )
    assert self_approval.value.status_code == 403
    assert self_approval.value.detail == "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN"
    assert store.preparations[preparation_id].status is (
        PreparationStatusEnum.FROZEN_PENDING_APPROVAL
    )
    assert all(slot.decision is ApprovalDecisionEnum.PENDING for slot in store.slots.values())
    assert len(store.ledger) == 1  # 只保留 PREPARATION_FROZEN

    # ------------------------------------------------------------------
    # 2) 角色严格匹配：OPERATOR 不能批 DATA_REVIEW / SECURITY_REVIEW
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as wrong_role:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            env.users["operator"],
            "APPROVED",
            "运维试图越权审批数据槽位",
        )
    assert wrong_role.value.status_code == 403
    assert wrong_role.value.detail == "RBAC_INSUFFICIENT_APPROVAL_ROLE"

    # ------------------------------------------------------------------
    # 3) 数据审批人通过 DATA_REVIEW → PARTIALLY_APPROVED
    # ------------------------------------------------------------------
    data_comment = "数据口径与 order_id 主键去重逻辑已复核"
    partial = await approval.submit_decision(
        store,
        preparation_id,
        ApprovalSlotTypeEnum.DATA_REVIEW,
        data_approver,
        ApprovalDecisionEnum.APPROVED,
        data_comment,
    )
    assert partial.status is PreparationStatusEnum.PARTIALLY_APPROVED
    assert partial.can_commit is False
    data_slot = _slot(partial, ApprovalSlotTypeEnum.DATA_REVIEW)
    security_slot = _slot(partial, ApprovalSlotTypeEnum.SECURITY_REVIEW)
    assert data_slot.approver_id == data_approver.user_id
    assert data_slot.decision is ApprovalDecisionEnum.APPROVED
    assert data_slot.comment == data_comment
    assert security_slot.decision is ApprovalDecisionEnum.PENDING
    assert re.fullmatch(r"[0-9a-f]{64}", str(data_slot.signature_hash))

    # 审批动作签名哈希按同一公式独立复算
    assert data_slot.signature_hash == compute_sha256_hex(
        {
            "preparation_fingerprint": view.preparation_fingerprint,
            "slot_type": "DATA_REVIEW",
            "decision": "APPROVED",
            "required_role": "DATA_APPROVER",
            "approver_id": str(data_approver.user_id),
            "comment": data_comment,
            "decided_at": data_slot.decided_at.isoformat(timespec="microseconds"),
        }
    )

    # 账本：APPROVAL_SLOT_DECIDED 追加为链上第 2 块
    assert len(store.ledger) == 2
    approval_entry = store.ledger[1]
    assert approval_entry.seq_no == 2
    assert approval_entry.prev_hash == store.ledger[0].current_hash
    assert approval_entry.event_type == APPROVAL_SLOT_DECIDED
    assert approval_entry.artifact_hash == view.preparation_fingerprint
    assert approval_entry.current_hash == _recompute_block_hash(approval_entry)
    assert env.key_manager.verify_detached(
        approval_entry.current_hash.encode("utf-8"),
        approval_entry.ed25519_signature,
    )
    approval_payload = json.loads(approval_entry.payload_canonical_json)
    assert approval_payload["slot_type"] == "DATA_REVIEW"
    assert approval_payload["decision"] == "APPROVED"
    assert approval_payload["approver_id"] == str(data_approver.user_id)
    assert approval_payload["preparation_status"] == "PARTIALLY_APPROVED"
    assert approval_payload["signature_hash"] == data_slot.signature_hash
    assert approval_payload["comment_length"] == len(data_comment)

    # ------------------------------------------------------------------
    # 4) 禁止同一人兼任多个审批槽
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as dual_slot:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.SECURITY_REVIEW,
            data_approver,
            "APPROVED",
            "同一个人试图兼任两个审批槽位",
        )
    assert dual_slot.value.status_code == 403
    assert dual_slot.value.detail == "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN"
    assert store.preparations[preparation_id].status is (PreparationStatusEnum.PARTIALLY_APPROVED)
    assert len(store.ledger) == 2

    # ------------------------------------------------------------------
    # 5) 安全审批人独立通过 SECURITY_REVIEW → FULLY_APPROVED
    # ------------------------------------------------------------------
    full = await approval.submit_decision(
        store,
        preparation_id,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
        security_approver,
        ApprovalDecisionEnum.APPROVED,
        "凭据隔离、影子表与 PII 脱敏策略已复核",
    )
    assert full.status is PreparationStatusEnum.FULLY_APPROVED
    assert full.can_commit is True
    assert [slot.decision for slot in full.approval_slots] == [
        ApprovalDecisionEnum.APPROVED,
        ApprovalDecisionEnum.APPROVED,
    ]
    assert _slot(full, ApprovalSlotTypeEnum.SECURITY_REVIEW).approver_id == (
        security_approver.user_id
    )
    assert len(store.ledger) == 3
    assert store.ledger[2].event_type == APPROVAL_SLOT_DECIDED
    assert store.ledger[2].prev_hash == store.ledger[1].current_hash
    chain_report = await env.ledger.verify_tenant_chain(store, env.tenant_id)
    assert chain_report.is_valid is True
    assert chain_report.total_blocks == 3

    # 已 FULLY_APPROVED 后任何再次审批都必须被拒绝
    with pytest.raises(HTTPException) as closed:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.SECURITY_REVIEW,
            env.users["second_security_approver"],
            "APPROVED",
            "重复审批已全部通过的准备单",
        )
    assert closed.value.status_code == 409
    assert closed.value.detail == "PREPARATION_ALREADY_FULLY_APPROVED"

    # ------------------------------------------------------------------
    # 6) 跨租户审批：404（避免存在性探测）
    # ------------------------------------------------------------------
    other_tenant_approver = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        username="other_data_approver",
        roles={RoleEnum.DATA_APPROVER},
    )
    with pytest.raises(HTTPException) as hidden:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            other_tenant_approver,
            "APPROVED",
            "跨租户非法审批",
        )
    assert hidden.value.status_code == 404
    assert hidden.value.detail == "PREPARATION_NOT_FOUND"

    # 审计人员不具备审批角色，且不会被误判为自批/兼任
    with pytest.raises(HTTPException) as auditor_denied:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            audit,
            "APPROVED",
            "审计人员不具备审批角色",
        )
    assert auditor_denied.value.status_code == 409  # 已 FULLY_APPROVED，状态机先拒绝

    # ------------------------------------------------------------------
    # 7) 拒绝路径：一票否决进入终态 REJECTED
    # ------------------------------------------------------------------
    reject_env = _build_environment()
    reject_view = await reject_env.preparation_service.prepare(
        reject_env.store,
        user=reject_env.users["maker"],
        pipeline_version_id=reject_env.version.id,
    )
    rejected = await reject_env.approval_service.submit_decision(
        reject_env.store,
        reject_view.id,
        ApprovalSlotTypeEnum.DATA_REVIEW,
        reject_env.users["data_approver"],
        "REJECTED",
        "源表质量规则会放过空状态订单，必须补充规则后重提",
    )
    assert rejected.status is PreparationStatusEnum.REJECTED
    assert rejected.can_commit is False
    assert _slot(rejected, ApprovalSlotTypeEnum.DATA_REVIEW).decision is (
        ApprovalDecisionEnum.REJECTED
    )
    assert _slot(rejected, ApprovalSlotTypeEnum.SECURITY_REVIEW).decision is (
        ApprovalDecisionEnum.PENDING
    )
    reject_payload = json.loads(reject_env.store.ledger[-1].payload_canonical_json)
    assert reject_payload["decision"] == "REJECTED"
    assert reject_payload["preparation_status"] == "REJECTED"

    with pytest.raises(HTTPException) as after_reject:
        await reject_env.approval_service.submit_decision(
            reject_env.store,
            reject_view.id,
            ApprovalSlotTypeEnum.SECURITY_REVIEW,
            reject_env.users["security_approver"],
            "APPROVED",
            "驳回后仍试图继续审批",
        )
    assert after_reject.value.status_code == 409
    assert after_reject.value.detail == "PREPARATION_REJECTED"

    # ------------------------------------------------------------------
    # 8) 过期路径：check_expiration → EXPIRED 并记账
    # ------------------------------------------------------------------
    expired_env = _build_environment()
    expired_view = await expired_env.preparation_service.prepare(
        expired_env.store,
        user=expired_env.users["maker"],
        pipeline_version_id=expired_env.version.id,
    )
    expired_env.store.preparations[expired_view.id].expires_at = datetime.now(UTC) - timedelta(
        seconds=1
    )
    with pytest.raises(HTTPException) as expired:
        await expired_env.approval_service.submit_decision(
            expired_env.store,
            expired_view.id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            expired_env.users["data_approver"],
            "APPROVED",
            "过期后仍试图审批",
        )
    assert expired.value.status_code == 409
    assert expired.value.detail == "PREPARATION_EXPIRED"
    assert expired_env.store.preparations[expired_view.id].status is (PreparationStatusEnum.EXPIRED)
    assert expired_env.store.ledger[-1].event_type == PREPARATION_EXPIRED
    expired_report = await expired_env.ledger.verify_tenant_chain(
        expired_env.store,
        expired_env.tenant_id,
    )
    assert expired_report.is_valid is True
    assert expired_report.total_blocks == 2

    with pytest.raises(HTTPException) as expired_again:
        await expired_env.approval_service.submit_decision(
            expired_env.store,
            expired_view.id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            expired_env.users["data_approver"],
            "APPROVED",
            "终态后仍试图审批",
        )
    assert expired_again.value.detail == "PREPARATION_EXPIRED"

    # ------------------------------------------------------------------
    # 9) 输入契约：非法槽位类型 / 非法决策 / 过短意见 → 422
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as bad_slot:
        await approval.submit_decision(
            store,
            preparation_id,
            "NOT_A_SLOT",
            data_approver,
            "APPROVED",
            "非法槽位类型",
        )
    assert bad_slot.value.status_code == 422
    assert bad_slot.value.detail == "APPROVAL_SLOT_TYPE_INVALID"

    with pytest.raises(HTTPException) as bad_decision:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            data_approver,
            "MAYBE",
            "非法决策枚举",
        )
    assert bad_decision.value.status_code == 422
    assert bad_decision.value.detail == "APPROVAL_DECISION_INVALID"

    with pytest.raises(HTTPException) as short_comment:
        await approval.submit_decision(
            store,
            preparation_id,
            ApprovalSlotTypeEnum.DATA_REVIEW,
            data_approver,
            "APPROVED",
            "ok",
        )
    assert short_comment.value.status_code == 422
    assert short_comment.value.detail == "APPROVAL_COMMENT_TOO_SHORT"

    # ------------------------------------------------------------------
    # 10) P1 单槽位：一个数据审批人即可 FULLY_APPROVED（仍禁止自批）
    # ------------------------------------------------------------------
    dev_env = _build_environment(
        environment=EnvironmentEnum.DEV,
        source_sensitivity=SensitivityLevelEnum.L1_PUBLIC,
        approx_rows=500,
        pii=False,
    )
    dev_view = await dev_env.preparation_service.prepare(
        dev_env.store,
        user=dev_env.users["maker"],
        pipeline_version_id=dev_env.version.id,
    )
    dev_approved = await dev_env.approval_service.submit_decision(
        dev_env.store,
        dev_view.id,
        ApprovalSlotTypeEnum.DATA_REVIEW,
        dev_env.users["data_approver"],
        "APPROVED",
        "DEV 低风险变更，数据口径复核通过",
    )
    assert dev_approved.status is PreparationStatusEnum.FULLY_APPROVED
    assert len(dev_approved.approval_slots) == 1


# ===========================================================================
# T4.4 Commit：Ed25519 单次令牌 + Replay Guard 双重防重放 + Outbox
# ===========================================================================
class _FakeRedis:
    """真实 SETNX 语义的内存 Redis（仅测试替身，生产使用 redis.asyncio）。"""

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.set_calls: list[tuple[str, Any, bool, int | None]] = []

    async def set(
        self,
        key: str,
        value: Any,
        nx: bool = False,
        ex: int | None = None,
    ) -> Any:
        self.set_calls.append((key, value, nx, ex))
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def exists(self, key: str) -> int:
        return int(key in self.store)

    async def delete(self, key: str) -> int:
        return int(self.store.pop(key, None) is not None)


class _BrokenRedis:
    """模拟 Redis 不可用：任何调用都抛连接异常（用于验证失败关闭）。"""

    async def set(self, *args: Any, **kwargs: Any) -> Any:
        raise ConnectionError("redis connection refused")


class _EmptyResult:
    """SQLAlchemy ``Result`` 的最小替身（只用于静态编译 SQL 契约）。"""

    rowcount = 0

    def scalar_one_or_none(self) -> None:
        return None

    def scalars(self) -> _EmptyResult:
        return self

    def all(self) -> list[Any]:
        return []

    def scalar_one(self) -> int:
        return 0


class _RecordingSession:
    """记录 ``execute`` 收到的 SQL 语句，但不连接任何数据库。"""

    def __init__(self) -> None:
        self.statements: list[Any] = []

    async def execute(self, statement: Any) -> _EmptyResult:
        self.statements.append(statement)
        return _EmptyResult()

    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


async def _frozen_and_approved(env: SimpleNamespace) -> Any:
    """Prepare + 双槽位审批通过，返回 FULLY_APPROVED 的准备单视图。"""
    view = await env.preparation_service.prepare(
        env.store,
        user=env.users["maker"],
        pipeline_version_id=env.version.id,
    )
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        ApprovalSlotTypeEnum.DATA_REVIEW,
        env.users["data_approver"],
        "APPROVED",
        "数据口径与主键去重逻辑复核通过",
    )
    return await env.approval_service.submit_decision(
        env.store,
        view.id,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
        env.users["security_approver"],
        "APPROVED",
        "凭据隔离与 PII 脱敏策略复核通过",
    )


async def test_commit_capability_replay_guard_and_outbox(
    harness_env: SimpleNamespace,
) -> None:
    env = harness_env
    store = env.store
    broker = env.tool_broker
    redis = _FakeRedis()
    operator = env.users["operator"]

    view = await _frozen_and_approved(env)
    assert view.status is PreparationStatusEnum.FULLY_APPROVED
    assert len(store.ledger) == 3

    # ------------------------------------------------------------------
    # 1) 角色校验：非 OPERATOR 无法 Commit
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as not_operator:
        await broker.commit_and_enqueue_execution(store, redis, view.id, env.users["data_approver"])
    assert not_operator.value.status_code == 403
    assert not_operator.value.detail == "RBAC_OPERATOR_ROLE_REQUIRED"
    assert store.tokens == {}
    assert store.execution_runs == {}
    assert store.outbox == {}

    # ------------------------------------------------------------------
    # 2) Commit 成功：令牌 + 运行实例 + Outbox + 账本同一事务
    # ------------------------------------------------------------------
    response = await broker.commit_and_enqueue_execution(store, redis, view.id, operator)
    assert response.preparation_id == view.id
    assert response.preparation_status is PreparationStatusEnum.COMMITTED
    assert response.execution_status is ExecutionStatusEnum.QUEUED
    assert response.artifact_sha256 == env.version.version_sha256
    assert response.preparation_fingerprint == view.preparation_fingerprint
    # API 响应绝不携带令牌明文
    assert "capability_token" not in response.model_dump()

    preparation_record = store.preparations[view.id]
    assert preparation_record.status is PreparationStatusEnum.COMMITTED

    run = store.execution_runs[response.execution_run_id]
    assert run.status is ExecutionStatusEnum.QUEUED
    assert run.capability_jti == response.capability_jti
    assert run.preparation_id == view.id
    assert run.pipeline_version_id == env.version.id
    assert run.operator_id == operator.user_id
    assert run.tenant_id == env.tenant_id

    token = store.tokens[response.capability_jti]
    assert token.status is CapabilityTokenStatusEnum.ISSUED
    assert token.consumed_at is None
    assert token.consumed_by_run_id is None
    assert token.tool_name == HARNESS_TOOL_SEATUNNEL
    assert token.artifact_sha256 == env.version.version_sha256
    assert token.issued_to_operator_id == operator.user_id
    assert token.expires_at - token.issued_at == timedelta(seconds=300)

    outbox_record = store.outbox[response.outbox_event_id]
    assert outbox_record.status is OutboxStatusEnum.PENDING
    assert outbox_record.event_type == DISPATCH_SEATUNNEL_JOB
    assert outbox_record.aggregate_type == OUTBOX_AGGREGATE_EXECUTION_RUN
    assert outbox_record.aggregate_id == str(run.id)
    assert outbox_record.tenant_id == env.tenant_id
    token_str = outbox_record.payload_json["capability_token_str"]
    assert outbox_record.payload_json["run_id"] == str(run.id)
    assert outbox_record.payload_json["artifact_sha256"] == env.version.version_sha256
    assert outbox_record.payload_json["capability_jti"] == response.capability_jti

    # 账本：COMMIT_AND_CAPABILITY_ISSUED
    commit_entry = store.ledger[3]
    assert commit_entry.event_type == COMMIT_AND_CAPABILITY_ISSUED
    assert commit_entry.artifact_hash == env.version.version_sha256
    assert commit_entry.current_hash == response.ledger_hash
    assert commit_entry.prev_hash == store.ledger[2].current_hash
    commit_payload = json.loads(commit_entry.payload_canonical_json)
    assert commit_payload["execution_run_id"] == str(run.id)
    assert commit_payload["capability_jti"] == response.capability_jti
    assert commit_payload["outbox_event_id"] == str(outbox_record.id)
    assert commit_payload["approvers"] == [
        str(env.users["data_approver"].user_id),
        str(env.users["security_approver"].user_id),
    ]
    chain_report = await env.ledger.verify_tenant_chain(store, env.tenant_id)
    assert chain_report.is_valid is True
    assert chain_report.total_blocks == 4
    assert chain_report.head_hash == response.ledger_hash

    # T3-01 Contract C：Commit 阶段不写 Redis、不提前核销令牌（交由 Worker 核销）
    replay_key = env.replay_guard.key_for(response.capability_jti)
    assert replay_key not in redis.store
    assert redis.set_calls == []

    # ------------------------------------------------------------------
    # 3) 令牌声明与 Ed25519 验签（TTL 恰为 300 秒）
    # ------------------------------------------------------------------
    claims = env.verifier.verify(
        token_str,
        expected_tool=HARNESS_TOOL_SEATUNNEL,
        expected_artifact_sha256=env.version.version_sha256,
    )
    assert claims.v == 1
    assert claims.jti == response.capability_jti
    assert claims.iss == "etl-agent-harness-pdp"
    assert claims.sub == str(operator.user_id)
    assert claims.tenant_id == str(env.tenant_id)
    assert claims.tool == HARNESS_TOOL_SEATUNNEL
    assert claims.env == "PROD"
    assert claims.prep_id == str(view.id)
    assert claims.prep_fp == view.preparation_fingerprint
    assert claims.artifact_sha256 == env.version.version_sha256
    assert claims.once is True
    assert claims.exp - claims.iat == 300
    assert claims.scope == {
        "source_ds_id": str(env.source_ds.id),
        "target_ds_id": str(env.target_ds.id),
        "target_table": "user_orders_wide",
        "shadow_table": "user_orders_wide__shadow",
        "error_table": "user_orders_wide_err",
    }

    # 声明不匹配必须被拒绝
    with pytest.raises(HTTPException) as wrong_tool:
        env.verifier.verify(token_str, expected_tool="seatunnel.rollback_pipeline")
    assert wrong_tool.value.detail == "CAPABILITY_TOKEN_CLAIM_MISMATCH"

    # ------------------------------------------------------------------
    # 4) 重复 Commit：状态机拒绝
    # ------------------------------------------------------------------
    with pytest.raises(HTTPException) as already:
        await broker.commit_and_enqueue_execution(store, redis, view.id, operator)
    assert already.value.status_code == 409
    assert already.value.detail == "PREPARATION_ALREADY_COMMITTED"
    assert len(store.tokens) == 1
    assert len(store.execution_runs) == 1
    assert len(store.outbox) == 1

    # ------------------------------------------------------------------
    # 5) Worker/ReplayGuard 首次消费写入 Redis 并核销；二次重放必须被拦截
    # ------------------------------------------------------------------
    first_claims = await broker.invoke_with_capability(
        store,
        redis,
        token_str,
        expected_tool=HARNESS_TOOL_SEATUNNEL,
        expected_artifact_sha256=env.version.version_sha256,
    )
    assert first_claims["jti"] == response.capability_jti
    assert token.status is CapabilityTokenStatusEnum.CONSUMED
    assert token.consumed_at is not None
    assert redis.store[replay_key] == "CONSUMED"
    last_set = redis.set_calls[-1]
    assert last_set[2] is True
    assert last_set[3] == 600
    assert store.ledger[-1].event_type == "CAPABILITY_CONSUMED"
    assert len(store.ledger) == 5

    with pytest.raises(CapabilityReplayAttackError) as replay:
        await broker.invoke_with_capability(
            store,
            redis,
            token_str,
            expected_tool=HARNESS_TOOL_SEATUNNEL,
            expected_artifact_sha256=env.version.version_sha256,
        )
    assert replay.value.status_code == 403
    assert replay.value.detail == "SECURITY_REPLAY_ATTACK_BLOCKED"
    assert store.ledger[-1].event_type == SECURITY_REPLAY_BLOCKED
    assert len(store.ledger) == 6
    replay_report = await env.ledger.verify_tenant_chain(store, env.tenant_id)
    assert replay_report.is_valid is True

    # ------------------------------------------------------------------
    # 6) 独立签发的令牌：首次消费成功；删除 Redis 键后仍被 PostgreSQL 阻断
    # ------------------------------------------------------------------
    manual_issued = await env.issuer.issue(
        store,
        tenant_id=env.tenant_id,
        operator_id=operator.user_id,
        tool=HARNESS_TOOL_SEATUNNEL,
        environment=EnvironmentEnum.PROD,
        preparation_id=uuid.uuid4(),
        preparation_fingerprint=view.preparation_fingerprint,
        artifact_sha256=env.version.version_sha256,
        scope={"target_table": "user_orders_wide"},
    )
    consumed_claims = await broker.invoke_with_capability(
        store,
        redis,
        manual_issued.token,
        expected_tool=HARNESS_TOOL_SEATUNNEL,
        expected_artifact_sha256=env.version.version_sha256,
    )
    assert consumed_claims["jti"] == manual_issued.jti
    assert store.tokens[manual_issued.jti].status is CapabilityTokenStatusEnum.CONSUMED

    # 清空 Redis（模拟主从切换/重启），PostgreSQL 条件更新仍必须 100% 阻断
    await redis.delete(env.replay_guard.key_for(manual_issued.jti))
    with pytest.raises(CapabilityReplayAttackError) as db_level_replay:
        await broker.invoke_with_capability(
            store,
            redis,
            manual_issued.token,
            expected_tool=HARNESS_TOOL_SEATUNNEL,
            expected_artifact_sha256=env.version.version_sha256,
        )
    assert db_level_replay.value.detail == "SECURITY_REPLAY_ATTACK_BLOCKED"
    assert store.ledger[-1].event_type == SECURITY_REPLAY_BLOCKED

    # ------------------------------------------------------------------
    # 7) Redis 不可用：失败关闭（503），且令牌不被误消费
    # ------------------------------------------------------------------
    broken_issued = await env.issuer.issue(
        store,
        tenant_id=env.tenant_id,
        operator_id=operator.user_id,
        tool=HARNESS_TOOL_SEATUNNEL,
        environment=EnvironmentEnum.PROD,
        preparation_id=uuid.uuid4(),
        preparation_fingerprint=view.preparation_fingerprint,
        artifact_sha256=env.version.version_sha256,
    )
    with pytest.raises(ReplayGuardUnavailableError) as unavailable:
        await broker.invoke_with_capability(
            store,
            _BrokenRedis(),
            broken_issued.token,
            expected_tool=HARNESS_TOOL_SEATUNNEL,
            expected_artifact_sha256=env.version.version_sha256,
        )
    assert unavailable.value.status_code == 503
    assert unavailable.value.detail == "REPLAY_GUARD_UNAVAILABLE"
    assert store.tokens[broken_issued.jti].status is CapabilityTokenStatusEnum.ISSUED

    # Redis 恢复后该令牌仍可被正常消费一次
    await broker.invoke_with_capability(
        store,
        redis,
        broken_issued.token,
        expected_tool=HARNESS_TOOL_SEATUNNEL,
        expected_artifact_sha256=env.version.version_sha256,
    )
    assert store.tokens[broken_issued.jti].status is CapabilityTokenStatusEnum.CONSUMED

    # Commit 阶段不触碰 Redis（令牌保持 ISSUED）；
    # Worker 认领消费时若 Replay Guard 不可用则失败关闭（503）
    no_redis_env = _build_environment()
    no_redis_view = await _frozen_and_approved(no_redis_env)
    no_redis_commit = await no_redis_env.tool_broker.commit_and_enqueue_execution(
        no_redis_env.store,
        None,
        no_redis_view.id,
        no_redis_env.users["operator"],
    )
    assert no_redis_env.store.preparations[no_redis_view.id].status is (
        PreparationStatusEnum.COMMITTED
    )
    assert no_redis_env.store.tokens[no_redis_commit.capability_jti].status is (
        CapabilityTokenStatusEnum.ISSUED
    )
    with pytest.raises(ReplayGuardUnavailableError) as worker_unavailable:
        await no_redis_env.tool_broker.replay_guard.consume_once(
            no_redis_env.store,
            None,
            jti=no_redis_commit.capability_jti,
            run_id=no_redis_commit.execution_run_id,
        )
    assert worker_unavailable.value.status_code == 503
    assert worker_unavailable.value.detail == "REPLAY_GUARD_UNAVAILABLE"
    assert no_redis_env.store.tokens[no_redis_commit.capability_jti].status is (
        CapabilityTokenStatusEnum.ISSUED
    )

    # Redis 恢复后 ReplayGuard.consume_once 正常核销，二次重放仍被拦截
    restored_redis = _FakeRedis()
    consumed_rows = await no_redis_env.tool_broker.replay_guard.consume_once(
        no_redis_env.store,
        restored_redis,
        jti=no_redis_commit.capability_jti,
        run_id=no_redis_commit.execution_run_id,
    )
    assert consumed_rows == 1
    assert no_redis_env.store.tokens[no_redis_commit.capability_jti].status is (
        CapabilityTokenStatusEnum.CONSUMED
    )
    assert (
        no_redis_env.store.tokens[no_redis_commit.capability_jti].consumed_by_run_id
        == no_redis_commit.execution_run_id
    )
    with pytest.raises(CapabilityReplayAttackError):
        await no_redis_env.tool_broker.replay_guard.consume_once(
            no_redis_env.store,
            restored_redis,
            jti=no_redis_commit.capability_jti,
            run_id=no_redis_commit.execution_run_id,
        )

    # ------------------------------------------------------------------
    # 8) 未完全审批 / 已过期：Commit 必须被拒绝
    # ------------------------------------------------------------------
    pending_env = _build_environment()
    pending_view = await pending_env.preparation_service.prepare(
        pending_env.store,
        user=pending_env.users["maker"],
        pipeline_version_id=pending_env.version.id,
    )
    with pytest.raises(HTTPException) as pending_commit:
        await pending_env.tool_broker.commit_and_enqueue_execution(
            pending_env.store,
            _FakeRedis(),
            pending_view.id,
            pending_env.users["operator"],
        )
    assert pending_commit.value.status_code == 409
    assert pending_commit.value.detail == "PREPARATION_NOT_COMMITTABLE"
    assert pending_env.store.execution_runs == {}

    expired_env = _build_environment()
    expired_view = await _frozen_and_approved(expired_env)
    expired_env.store.preparations[expired_view.id].expires_at = datetime.now(UTC) - timedelta(
        seconds=1
    )
    with pytest.raises(HTTPException) as expired_commit:
        await expired_env.tool_broker.commit_and_enqueue_execution(
            expired_env.store,
            _FakeRedis(),
            expired_view.id,
            expired_env.users["operator"],
        )
    assert expired_commit.value.detail == "PREPARATION_EXPIRED"
    assert expired_env.store.preparations[expired_view.id].status is (PreparationStatusEnum.EXPIRED)
    assert expired_env.store.ledger[-1].event_type == PREPARATION_EXPIRED

    # ------------------------------------------------------------------
    # 9) 服务端二次重算：准备单指纹被篡改 → 403 + 安全账本
    # ------------------------------------------------------------------
    fingerprint_env = _build_environment()
    fingerprint_view = await _frozen_and_approved(fingerprint_env)
    fingerprint_env.store.preparations[fingerprint_view.id].resource_scope_json["target_table"] = (
        "doris_prod.evil_table"
    )
    ledger_before = len(fingerprint_env.store.ledger)
    with pytest.raises(FingerprintMismatchError) as mismatch:
        await fingerprint_env.tool_broker.commit_and_enqueue_execution(
            fingerprint_env.store,
            _FakeRedis(),
            fingerprint_view.id,
            fingerprint_env.users["operator"],
        )
    assert mismatch.value.status_code == 403
    assert mismatch.value.detail == "PREPARATION_FINGERPRINT_MISMATCH"
    assert fingerprint_env.store.preparations[fingerprint_view.id].status is (
        PreparationStatusEnum.FULLY_APPROVED
    )
    assert fingerprint_env.store.tokens == {}
    assert fingerprint_env.store.execution_runs == {}
    assert fingerprint_env.store.outbox == {}
    assert len(fingerprint_env.store.ledger) == ledger_before + 1
    assert fingerprint_env.store.ledger[-1].event_type == SECURITY_FINGERPRINT_MISMATCH
    assert (
        await fingerprint_env.ledger.verify_tenant_chain(
            fingerprint_env.store,
            fingerprint_env.tenant_id,
        )
    ).is_valid is True

    # ------------------------------------------------------------------
    # 10) 服务端二次重算：不可变制品 SHA256 被篡改 → 403 + 安全账本
    # ------------------------------------------------------------------
    version_env = _build_environment()
    version_view = await _frozen_and_approved(version_env)
    version_env.store.versions[version_env.version.id].hocon_content += "\n-- tampered\n"
    with pytest.raises(VersionArtifactMismatchError) as version_mismatch:
        await version_env.tool_broker.commit_and_enqueue_execution(
            version_env.store,
            _FakeRedis(),
            version_view.id,
            version_env.users["operator"],
        )
    assert version_mismatch.value.status_code == 403
    assert version_mismatch.value.detail == "VERSION_SHA256_MISMATCH"
    assert version_env.store.execution_runs == {}
    assert version_env.store.ledger[-1].event_type == SECURITY_VERSION_TAMPERED

    # ------------------------------------------------------------------
    # 11) 审批记录被篡改（comment 改动导致签名哈希不一致）→ 403
    # ------------------------------------------------------------------
    approval_env = _build_environment()
    approval_view = await _frozen_and_approved(approval_env)
    tampered_slot = next(
        slot
        for slot in approval_env.store.slots.values()
        if slot.slot_type is ApprovalSlotTypeEnum.DATA_REVIEW
    )
    tampered_slot.comment = "被数据库层篡改的审批意见"
    with pytest.raises(HTTPException) as signature_mismatch:
        await approval_env.tool_broker.commit_and_enqueue_execution(
            approval_env.store,
            _FakeRedis(),
            approval_view.id,
            approval_env.users["operator"],
        )
    assert signature_mismatch.value.status_code == 403
    assert signature_mismatch.value.detail == "APPROVAL_SIGNATURE_MISMATCH"
    assert approval_env.store.ledger[-1].event_type == SECURITY_APPROVAL_TAMPERED

    # 审批槽位缺失（被回滚为 PENDING）也必须阻断
    slot_env = _build_environment()
    slot_view = await _frozen_and_approved(slot_env)
    for slot in slot_env.store.slots.values():
        slot.decision = ApprovalDecisionEnum.PENDING
    with pytest.raises(HTTPException) as incomplete:
        await slot_env.tool_broker.commit_and_enqueue_execution(
            slot_env.store,
            _FakeRedis(),
            slot_view.id,
            slot_env.users["operator"],
        )
    assert incomplete.value.detail == "APPROVAL_SLOTS_INCOMPLETE"

    # ------------------------------------------------------------------
    # 12) Outbox Relay：成功投递、失败退避、死信
    # ------------------------------------------------------------------
    delivered: list[Any] = []

    async def dispatcher(event: Any) -> None:
        delivered.append(event)
        assert event.payload_json["capability_token_str"]
        assert event.payload_json["artifact_sha256"] == env.version.version_sha256

    relay_report = await env.outbox_service.relay_once(store, dispatcher)
    assert relay_report.scanned == 1
    assert relay_report.dispatched == 1
    assert relay_report.failed == 0
    assert relay_report.dead_lettered == 0
    assert len(delivered) == 1
    assert delivered[0].id == outbox_record.id
    assert store.outbox[outbox_record.id].status is OutboxStatusEnum.DISPATCHED
    assert store.outbox[outbox_record.id].processed_at is not None

    # 再次 Relay：已无待投递事件
    assert (await env.outbox_service.relay_once(store, dispatcher)).scanned == 0

    retry_event = await env.outbox_service.enqueue(
        store,
        tenant_id=env.tenant_id,
        aggregate_type=OUTBOX_AGGREGATE_EXECUTION_RUN,
        aggregate_id=str(uuid.uuid4()),
        event_type=DISPATCH_SEATUNNEL_JOB,
        payload={"run_id": str(uuid.uuid4()), "artifact_sha256": env.version.version_sha256},
    )

    async def failing_dispatcher(event: Any) -> None:
        raise RuntimeError("seatunnel zeta unreachable")

    retry_report = await env.outbox_service.relay_once(store, failing_dispatcher)
    assert retry_report.failed == 1
    assert retry_report.dead_lettered == 0
    retry_record = store.outbox[retry_event.id]
    assert retry_record.status is OutboxStatusEnum.PENDING
    assert retry_record.retry_count == 1
    assert retry_record.next_retry_at is not None
    assert retry_record.next_retry_at - datetime.now(UTC) > timedelta(seconds=5)
    assert compute_retry_backoff_seconds(1) == 10
    assert compute_retry_backoff_seconds(2) == 20
    assert compute_retry_backoff_seconds(10) == 3600

    dead_service = OutboxService(max_retries=1)
    dead_report = await dead_service.relay_once(
        store,
        failing_dispatcher,
        now=retry_record.next_retry_at,
    )
    assert dead_report.dead_lettered == 1
    assert retry_record.status is OutboxStatusEnum.FAILED_DEAD
    assert retry_record.processed_at is not None

    # ------------------------------------------------------------------
    # 13) 生产 SQL 契约：行锁与条件更新确实由 SqlAlchemyHarnessStore 生成
    # ------------------------------------------------------------------
    recorder = _RecordingSession()
    sql_store = SqlAlchemyHarnessStore(recorder)  # type: ignore[arg-type]
    await sql_store.lock_preparation(uuid.uuid4())
    await sql_store.list_approval_slots(uuid.uuid4(), for_update=True)
    await sql_store.latest_ledger_entry(env.tenant_id, for_update=True)
    await sql_store.list_pending_outbox_events(now=datetime.now(UTC))
    compiled = [
        str(statement.compile(dialect=postgresql.dialect())) for statement in recorder.statements
    ]
    assert len(compiled) == 4
    assert all("FOR UPDATE" in sql for sql in compiled)
    assert "FOR UPDATE SKIP LOCKED" in compiled[-1]

    rowcount = await sql_store.consume_capability_token(
        "cap_does_not_exist",
        run_id=None,
        now=datetime.now(UTC),
    )
    assert rowcount == 0
    update_sql = str(recorder.statements[-1].compile(dialect=postgresql.dialect()))
    assert "UPDATE capability_tokens" in update_sql
    assert "status" in update_sql
    assert "expires_at" in update_sql


# ===========================================================================
# T4.5 Harness API：路由集成与结构化错误契约
# ===========================================================================
class _UserSwitcher:
    """测试用可变当前用户（模拟顶部角色切换栏）。"""

    def __init__(self, user: UserContext) -> None:
        self.user = user

    def __call__(self) -> UserContext:
        return self.user


def _collect_route_paths(routes: Any) -> set[str]:
    """递归展开 ``APIRouter.include_router`` 产生的嵌套路由（含 _IncludedRouter）。"""
    paths: set[str] = set()
    for route in routes:
        path = getattr(route, "path", None)
        if isinstance(path, str):
            paths.add(path)
        nested = getattr(route, "routes", None)
        if nested is None:
            original = getattr(route, "original_router", None)
            nested = getattr(original, "routes", None) if original is not None else None
        if nested:
            paths |= _collect_route_paths(nested)
    return paths


def _build_api_client(env: SimpleNamespace) -> tuple[TestClient, _UserSwitcher, _FakeRedis]:
    application = FastAPI(title="harness-api-test")
    application.include_router(harness_router)
    switcher = _UserSwitcher(env.users["maker"])
    redis = _FakeRedis()
    application.dependency_overrides[get_current_user] = switcher
    application.dependency_overrides[get_harness_store] = lambda: env.store
    application.dependency_overrides[get_harness_preparation_service] = lambda: (
        env.preparation_service
    )
    application.dependency_overrides[get_harness_approval_service] = lambda: env.approval_service
    application.dependency_overrides[get_evidence_ledger_service] = lambda: env.ledger
    application.dependency_overrides[get_tool_broker] = lambda: env.tool_broker
    application.dependency_overrides[get_redis_client] = lambda: redis
    return TestClient(application), switcher, redis


def test_harness_api_routes_and_structured_errors(
    harness_env: SimpleNamespace,
) -> None:
    env = harness_env
    client, switcher, redis = _build_api_client(env)

    try:
        # ------------------------------------------------------------ 路由注册
        registered = _collect_route_paths(api_router.routes)
        assert {
            "/api/v1/harness/prepare",
            "/api/v1/harness/preparations",
            "/api/v1/harness/preparations/{preparation_id}",
            "/api/v1/harness/preparations/{preparation_id}/approve",
            "/api/v1/harness/preparations/{preparation_id}/commit",
            "/api/v1/harness/ledger",
            "/api/v1/harness/ledger/verify",
        } <= registered

        # ------------------------------------------------------ Maker 冻结准备单
        prepared = client.post(
            "/api/v1/harness/prepare",
            json={
                "pipeline_version_id": str(env.version.id),
                "justification": "场景 1：订单宽表去重投产",
            },
        )
        assert prepared.status_code == 201, prepared.text
        preparation = prepared.json()
        preparation_id = preparation["id"]
        assert preparation["status"] == "FROZEN_PENDING_APPROVAL"
        assert preparation["pdp_risk_level"] == "P3_HIGH"
        assert preparation["environment"] == "PROD"
        assert preparation["resource_scope"]["shadow_table"] == (
            "doris_prod.user_orders_wide__shadow"
        )
        assert [slot["slot_type"] for slot in preparation["approval_slots"]] == [
            "DATA_REVIEW",
            "SECURITY_REVIEW",
        ]
        assert preparation["pdp_rationale"]
        assert preparation["can_commit"] is False

        # 重复冻结：409 结构化错误
        duplicated = client.post(
            "/api/v1/harness/prepare",
            json={"pipeline_version_id": str(env.version.id)},
        )
        assert duplicated.status_code == 409
        assert duplicated.json()["error_code"] == "PREPARATION_ALREADY_FROZEN"
        assert duplicated.json()["message"]

        # -------------------------------------------------------- 列表与详情查询
        listing = client.get("/api/v1/harness/preparations")
        assert listing.status_code == 200
        listing_body = listing.json()
        assert listing_body["total"] == 1
        assert listing_body["items"][0]["id"] == preparation_id
        filtered = client.get(
            "/api/v1/harness/preparations",
            params={"status": "FROZEN_PENDING_APPROVAL"},
        )
        assert filtered.status_code == 200
        assert filtered.json()["total"] == 1

        detail = client.get(f"/api/v1/harness/preparations/{preparation_id}")
        assert detail.status_code == 200
        assert detail.json()["preparation_fingerprint"] == (preparation["preparation_fingerprint"])
        assert detail.json()["rollback_plan"]["strategy"] == "DROP_SHADOW_AND_KEEP_TARGET"

        # ------------------------------------------- 禁止自批：403 + error_code
        self_approval = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/approve",
            json={
                "slot_type": "DATA_REVIEW",
                "decision": "APPROVED",
                "comment": "Maker 试图自批",
            },
        )
        assert self_approval.status_code == 403
        self_body = self_approval.json()
        assert self_body["error_code"] == "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN"
        assert "message" in self_body

        # ------------------------------------------------ Checker 1 独立审批
        switcher.user = env.users["data_approver"]
        one = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/approve",
            json={
                "slot_type": "DATA_REVIEW",
                "decision": "APPROVED",
                "comment": "数据口径复核通过",
            },
        )
        assert one.status_code == 200, one.text
        assert one.json()["status"] == "PARTIALLY_APPROVED"

        # 同一人兼任第二个槽位：403 结构化错误
        dual = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/approve",
            json={
                "slot_type": "SECURITY_REVIEW",
                "decision": "APPROVED",
                "comment": "同一人试图兼任双槽",
            },
        )
        assert dual.status_code == 403
        assert dual.json()["error_code"] == ("SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN")

        # ------------------------------------------------ Checker 2 独立审批
        switcher.user = env.users["security_approver"]
        two = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/approve",
            json={
                "slot_type": "SECURITY_REVIEW",
                "decision": "APPROVED",
                "comment": "安全策略复核通过",
            },
        )
        assert two.status_code == 200, two.text
        assert two.json()["status"] == "FULLY_APPROVED"
        assert two.json()["can_commit"] is True

        # -------------------------------------------------- Commit 权限与执行
        switcher.user = env.users["data_approver"]
        forbidden_commit = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/commit",
            json={},
        )
        assert forbidden_commit.status_code == 403
        assert forbidden_commit.json()["error_code"] == "RBAC_OPERATOR_ROLE_REQUIRED"

        switcher.user = env.users["operator"]
        committed = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/commit",
            json={"comment": "投产窗口确认"},
        )
        assert committed.status_code == 201, committed.text
        commit_body = committed.json()
        assert commit_body["preparation_id"] == preparation_id
        assert commit_body["preparation_status"] == "COMMITTED"
        assert commit_body["execution_status"] == "QUEUED"
        assert "capability_token" not in commit_body
        assert commit_body["capability_jti"] in env.store.tokens
        assert uuid.UUID(commit_body["outbox_event_id"]) in env.store.outbox
        assert uuid.UUID(commit_body["execution_run_id"]) in env.store.execution_runs

        repeated_commit = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/commit",
            json={},
        )
        assert repeated_commit.status_code == 409
        assert repeated_commit.json()["error_code"] == "PREPARATION_ALREADY_COMMITTED"

        # ------------------------------------------------------- 账本与全链验真
        switcher.user = env.users["auditor"]
        ledger_response = client.get("/api/v1/harness/ledger")
        assert ledger_response.status_code == 200
        ledger_body = ledger_response.json()
        assert ledger_body["tenant_id"] == str(env.tenant_id)
        assert ledger_body["total"] == 4
        assert [item["seq_no"] for item in ledger_body["items"]] == [1, 2, 3, 4]
        assert [item["event_type"] for item in ledger_body["items"]] == [
            PREPARATION_FROZEN,
            APPROVAL_SLOT_DECIDED,
            APPROVAL_SLOT_DECIDED,
            COMMIT_AND_CAPABILITY_ISSUED,
        ]
        assert ledger_body["items"][0]["prev_hash"] == GENESIS_PREV_HASH
        assert ledger_body["items"][0]["payload"]["preparation_id"] == preparation_id
        for previous, current in zip(
            ledger_body["items"],
            ledger_body["items"][1:],
            strict=False,
        ):
            assert current["prev_hash"] == previous["current_hash"]
            assert current["timestamp_text"].endswith("Z")

        verified = client.post("/api/v1/harness/ledger/verify", json={})
        assert verified.status_code == 200, verified.text
        verify_body = verified.json()
        assert verify_body["is_valid"] is True
        assert verify_body["total_blocks"] == 4
        assert verify_body["broken_at_seq_no"] is None
        assert verify_body["head_hash"] == commit_body["ledger_hash"]

        # 非审计角色不得触发验真
        switcher.user = env.users["operator"]
        forbidden_verify = client.post("/api/v1/harness/ledger/verify", json={})
        assert forbidden_verify.status_code == 403
        assert forbidden_verify.json()["error_code"] == "RBAC_INSUFFICIENT_ROLE"

        # -------------------------------------------------------- 跨租户隔离
        other_tenant_auditor = UserContext(
            user_id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            username="outside_auditor",
            roles={RoleEnum.AUDITOR},
        )
        switcher.user = other_tenant_auditor
        cross_tenant_ledger = client.post(
            "/api/v1/harness/ledger/verify",
            json={"tenant_id": str(env.tenant_id)},
        )
        assert cross_tenant_ledger.status_code == 404
        assert cross_tenant_ledger.json()["error_code"] == "LEDGER_TENANT_NOT_FOUND"

        cross_tenant_detail = client.get(f"/api/v1/harness/preparations/{preparation_id}")
        assert cross_tenant_detail.status_code == 404
        assert cross_tenant_detail.json()["error_code"] == "PREPARATION_NOT_FOUND"

        # -------------------------------------------------- 角色越权（Prepare）
        switcher.user = env.users["auditor"]
        forbidden_prepare = client.post(
            "/api/v1/harness/prepare",
            json={"pipeline_version_id": str(env.version.id)},
        )
        assert forbidden_prepare.status_code == 403
        assert forbidden_prepare.json()["error_code"] == "RBAC_MAKER_ROLE_REQUIRED"

        # ------------------------------------------------ 输入契约（FastAPI 422）
        switcher.user = env.users["security_approver"]
        invalid_comment = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/approve",
            json={
                "slot_type": "DATA_REVIEW",
                "decision": "APPROVED",
                "comment": "ok",
            },
        )
        assert invalid_comment.status_code == 422

        invalid_slot = client.post(
            f"/api/v1/harness/preparations/{preparation_id}/approve",
            json={
                "slot_type": "NOT_A_SLOT",
                "decision": "APPROVED",
                "comment": "非法槽位",
            },
        )
        assert invalid_slot.status_code == 422

        # T3-01 Contract C：Commit 后令牌保持 ISSUED 且不写 Redis；
        # Worker/ReplayGuard 消费后写 Redis 并拦截重放
        committed_token = env.store.tokens[commit_body["capability_jti"]]
        assert committed_token.status is CapabilityTokenStatusEnum.ISSUED
        replay_key = env.replay_guard.key_for(commit_body["capability_jti"])
        assert replay_key not in redis.store

        outbox_event = env.store.outbox[uuid.UUID(commit_body["outbox_event_id"])]
        token_str = outbox_event.payload_json["capability_token_str"]
        run_id = uuid.UUID(commit_body["execution_run_id"])
        asyncio.run(
            env.tool_broker.replay_guard.consume_once(
                env.store,
                redis,
                jti=commit_body["capability_jti"],
                run_id=run_id,
            )
        )
        assert committed_token.status is CapabilityTokenStatusEnum.CONSUMED
        assert committed_token.consumed_by_run_id == run_id
        assert redis.store[replay_key] == "CONSUMED"

        with pytest.raises(CapabilityReplayAttackError) as api_replay:
            asyncio.run(
                env.tool_broker.invoke_with_capability(
                    env.store,
                    redis,
                    token_str,
                    expected_tool=HARNESS_TOOL_SEATUNNEL,
                    expected_artifact_sha256=commit_body["artifact_sha256"],
                )
            )
        assert api_replay.value.status_code == 403
        assert api_replay.value.detail == "SECURITY_REPLAY_ATTACK_BLOCKED"
    finally:
        client.close()
