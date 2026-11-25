"""Phase 5 / Phase 6 测试共用的持久化替身与 Harness 环境构造器。

**仅替代 I/O**：``HarnessStore`` / ``ExecutionStore`` 端口的内存实现、Redis SETNX
替身与 SQLite 数据面辅助函数。所有安全内核逻辑（指纹公式、Ed25519 签名、四眼校验、
Replay Guard 判定、原子 Swap、运行时监督、根因诊断、账本链）全部由生产实现执行。

注意：本文件不是 pytest 测试模块（前缀无 ``test_``），仅被测试文件 import。
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from app.core.crypto_canonical import AesGcmEnvelope, Ed25519KeyManager
from app.core.secret_provider import (
    EncryptedDatabaseSecretProvider,
)
from app.harness.approval_service import ApprovalService
from app.harness.capability_issuer import CapabilityIssuer, CapabilityVerifier
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.outbox_service import OutboxService
from app.harness.pdp import PolicyDecisionPoint
from app.harness.preparation_service import PreparationService
from app.harness.tool_broker import ReplayGuard, ToolBroker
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
    QualityContract,
    RuntimeSupervisionContract,
    compile_etl_plan_to_seatunnel_hocon,
)
from app.schemas.studio import build_schema_mapping_snapshot, compute_pipeline_version_sha256
from app.worker.seatunnel_client import ExecutionMode, SeaTunnelZetaClient
from app.worker.tasks import WorkerContext


# ===========================================================================
# Redis 替身（真实 SETNX 语义 + Hash 指标旁路）
# ===========================================================================
class FakeRedis:
    """真实 ``SET NX EX`` 语义的内存 Redis（仅测试替身）。"""

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.hashes: dict[str, dict[str, Any]] = {}
        self.lists: dict[str, list[Any]] = {}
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
        self.lists.pop(key, None)
        self.hashes.pop(key, None)
        return int(self.store.pop(key, None) is not None)

    async def hset(self, key: str, mapping: Mapping[str, Any]) -> int:
        bucket = self.hashes.setdefault(key, {})
        bucket.update({str(k): v for k, v in mapping.items()})
        return len(bucket)

    async def expire(self, key: str, ttl: int) -> int:
        return 1

    async def hgetall(self, key: str) -> dict[str, Any]:
        return dict(self.hashes.get(key, {}))

    # ------------------------------------------------------------- List 语义
    async def rpush(self, key: str, *values: Any) -> int:
        bucket = self.lists.setdefault(key, [])
        bucket.extend(values)
        return len(bucket)

    async def lrange(self, key: str, start: int, end: int) -> list[Any]:
        bucket = list(self.lists.get(key, []))
        if not bucket:
            return []
        # 复刻 Redis 负索引语义（-1 表示最后一个元素）。
        length = len(bucket)
        begin = start if start >= 0 else max(length + start, 0)
        stop = end if end >= 0 else length + end
        if stop < begin:
            return []
        return bucket[begin : stop + 1]

    async def ltrim(self, key: str, start: int, end: int) -> Any:
        bucket = self.lists.get(key)
        if not bucket:
            return True
        length = len(bucket)
        begin = start if start >= 0 else max(length + start, 0)
        stop = end if end >= 0 else length + end
        self.lists[key] = bucket[begin : stop + 1] if stop >= begin else []
        return True


# ===========================================================================
# 记录模型（与数据库列一一对应，仅用于内存 I/O）
# ===========================================================================
@dataclass
class LedgerRecord:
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


@dataclass
class PipelineRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    source_ds_id: uuid.UUID
    target_ds_id: uuid.UUID
    name: str = "pipeline"
    created_by: uuid.UUID | None = None


@dataclass
class VersionRecord:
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
class DataSourceRecord:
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
class SecretReferenceRecord:
    id: uuid.UUID
    tenant_id: uuid.UUID
    secret_uri: str
    provider_type: SecretProviderTypeEnum = SecretProviderTypeEnum.LOCAL_AES_GCM
    ciphertext_blob: bytes | None = None
    nonce: bytes | None = None
    key_version: int = 1
    rotated_at: datetime | None = None


@dataclass
class ProfileRecord:
    id: uuid.UUID
    datasource_id: uuid.UUID
    table_name: str
    approx_row_count: int | None = None
    pii_columns: list[dict[str, Any]] = field(default_factory=list)
    schema_snapshot: dict[str, Any] = field(default_factory=dict)


@dataclass
class PreparationRecord:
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
class ApprovalSlotRecord:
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
class CapabilityTokenRecord:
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
class ExecutionRunRecord:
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
    avg_throughput_rps: Any = None
    amplification_ratio: Any = None
    rejection_rate: Any = None
    root_cause_diagnosis_json: dict[str, Any] | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class OutboxRecord:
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


# ===========================================================================
# SecretProvider 的内存仓库（仅 I/O）
# ===========================================================================
class MemorySecretRepository:
    """``SecretReferenceRepository`` 端口的字典实现。"""

    def __init__(self) -> None:
        self.records: dict[str, SecretReferenceRecord] = {}

    async def add(self, reference: Any) -> None:
        self.records[reference.secret_uri] = reference

    async def get_by_uri(self, secret_uri: str) -> Any | None:
        return self.records.get(secret_uri)

    async def update_material(
        self,
        *,
        secret_uri: str,
        tenant_id: uuid.UUID,
        ciphertext: bytes | None,
        nonce: bytes | None,
        key_version: int,
        rotated_at: datetime | None,
    ) -> bool:
        record = self.records.get(secret_uri)
        if record is None or record.tenant_id != tenant_id:
            return False
        record.ciphertext_blob = ciphertext
        record.nonce = nonce
        record.key_version = key_version
        record.rotated_at = rotated_at
        return True


# ===========================================================================
# HarnessStore + ExecutionStore 的内存实现（仅 I/O）
# ===========================================================================
class InMemoryExecutionStore:
    """``ExecutionStore`` 端口的内存实现（生产编排逻辑全部复用真实实现）。"""

    def __init__(self) -> None:
        self.ledger: list[LedgerRecord] = []
        self.pipelines: dict[uuid.UUID, PipelineRecord] = {}
        self.versions: dict[uuid.UUID, VersionRecord] = {}
        self.datasources: dict[uuid.UUID, DataSourceRecord] = {}
        self.secret_references: dict[uuid.UUID, SecretReferenceRecord] = {}
        self.profiles: list[ProfileRecord] = []
        self.preparations: dict[uuid.UUID, PreparationRecord] = {}
        self.slots: dict[uuid.UUID, ApprovalSlotRecord] = {}
        self.tokens: dict[str, CapabilityTokenRecord] = {}
        self.execution_runs: dict[uuid.UUID, ExecutionRunRecord] = {}
        self.quality_reports: dict[uuid.UUID, Any] = {}
        self.outbox: dict[uuid.UUID, OutboxRecord] = {}
        self.commits = 0
        self.rollbacks = 0

    # --------------------------------------------------------------- pipeline
    async def get_pipeline_version(
        self,
        version_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> VersionRecord | None:
        return self.versions.get(version_id)

    async def get_pipeline(self, pipeline_id: uuid.UUID) -> PipelineRecord | None:
        return self.pipelines.get(pipeline_id)

    async def get_datasource(self, datasource_id: uuid.UUID) -> DataSourceRecord | None:
        return self.datasources.get(datasource_id)

    async def get_secret_reference(self, secret_reference_id: uuid.UUID) -> Any:
        return self.secret_references.get(secret_reference_id)

    async def list_metadata_profiles(self, datasource_ids: Sequence[uuid.UUID]) -> Any:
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
    ) -> list[ApprovalSlotRecord]:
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
    ) -> list[PreparationRecord]:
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
        if record is None or record.status != CapabilityTokenStatusEnum.ISSUED:
            return 0
        expires_at = record.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= now:
            return 0
        record.status = CapabilityTokenStatusEnum.CONSUMED
        record.consumed_at = now
        record.consumed_by_run_id = run_id
        return 1

    # -------------------------------------------------------------- execution
    async def add_execution_run(self, run: Any) -> Any:
        self.execution_runs[run.id] = run
        return run

    async def get_execution_run(
        self,
        run_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any:
        return self.execution_runs.get(run_id)

    async def list_execution_runs(
        self,
        tenant_id: uuid.UUID,
        *,
        status: ExecutionStatusEnum | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Any]:
        records = [
            record
            for record in self.execution_runs.values()
            if record.tenant_id == tenant_id and (status is None or record.status == status)
        ]
        records.sort(key=lambda record: record.created_at, reverse=True)
        return records[offset : offset + limit]

    async def count_execution_runs(
        self,
        tenant_id: uuid.UUID,
        *,
        status: ExecutionStatusEnum | None = None,
    ) -> int:
        return sum(
            1
            for record in self.execution_runs.values()
            if record.tenant_id == tenant_id and (status is None or record.status == status)
        )

    async def get_quality_report(self, execution_run_id: uuid.UUID) -> Any:
        return self.quality_reports.get(execution_run_id)

    async def add_quality_report(self, report: Any) -> Any:
        self.quality_reports[report.execution_run_id] = report
        return report

    # ----------------------------------------------------------------- outbox
    async def add_outbox_event(self, event: Any) -> Any:
        self.outbox[event.id] = event
        return event

    async def list_pending_outbox_events(
        self,
        *,
        now: datetime,
        limit: int = 50,
    ) -> list[OutboxRecord]:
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

    # ----------------------------------------------------------------- ledger
    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> LedgerRecord | None:
        candidates = [entry for entry in self.ledger if entry.tenant_id == tenant_id]
        return max(candidates, key=lambda entry: entry.seq_no) if candidates else None

    async def add_ledger_entry(self, entry: Mapping[str, Any]) -> LedgerRecord:
        record = LedgerRecord(id=uuid.uuid4(), **dict(entry))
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
    ) -> list[LedgerRecord]:
        ordered = sorted(
            (entry for entry in self.ledger if entry.tenant_id == tenant_id),
            key=lambda entry: entry.seq_no,
        )
        window = ordered[offset:]
        return window if limit is None else window[:limit]

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int:
        return sum(1 for entry in self.ledger if entry.tenant_id == tenant_id)

    # ------------------------------------------------------------ transaction
    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1

    # ------------------------------------------------------ 演示环境种子写入
    async def add_secret_reference(self, reference: Any) -> Any:
        self.secret_references[reference.id] = reference
        return reference

    async def add_datasource(self, **fields: Any) -> Any:
        record = DataSourceRecord(id=uuid.uuid4(), **fields)
        self.datasources[record.id] = record
        return record

    async def add_metadata_profile(self, **fields: Any) -> Any:
        record = ProfileRecord(id=uuid.uuid4(), **fields)
        self.profiles.append(record)
        return record

    async def add_pipeline(self, **fields: Any) -> Any:
        record = PipelineRecord(id=uuid.uuid4(), **fields)
        self.pipelines[record.id] = record
        return record

    async def add_pipeline_version(self, **fields: Any) -> Any:
        record = VersionRecord(id=uuid.uuid4(), **fields)
        self.versions[record.id] = record
        return record


# ===========================================================================
# SQLite 数据面辅助函数（真实文件库读写，不使用 Mock）
# ===========================================================================
def create_sqlite_database(path: Any, statements: Sequence[str]) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()


def fetch_sqlite_rows(path: Any, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(sql, tuple(params)).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def insert_sqlite_rows(path: Any, sql: str, rows: Sequence[Sequence[Any]]) -> None:
    """批量写入真实种子数据（参数化，杜绝字符串拼接）。"""
    connection = sqlite3.connect(str(path))
    try:
        connection.executemany(sql, [tuple(row) for row in rows])
        connection.commit()
    finally:
        connection.close()


def sqlite_table_count(path: Any, table: str) -> int:
    sql = f'SELECT COUNT(*) AS row_count FROM "{table}"'  # noqa: S608
    rows = fetch_sqlite_rows(path, sql)
    return int(rows[0]["row_count"]) if rows else 0


# ===========================================================================
# Harness 环境构造器（真实服务 + 内存 I/O）
# ===========================================================================
def make_users(tenant_id: uuid.UUID) -> dict[str, Any]:
    """构造五个独立演示账号（严禁同一账号绑定多个冲突审批角色）。"""
    from app.core.security import UserContext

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
        "operator": user("operator_dave", RoleEnum.OPERATOR),
        "auditor": user("auditor_eve", RoleEnum.AUDITOR),
    }


async def build_harness_env(
    *,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    source_profiles: Sequence[Mapping[str, Any]],
    target_profile: Mapping[str, Any],
    source_ds_type: DataSourceTypeEnum = DataSourceTypeEnum.MYSQL,
    target_ds_type: DataSourceTypeEnum = DataSourceTypeEnum.POSTGRESQL,
    source_environment: EnvironmentEnum = EnvironmentEnum.PROD,
    target_environment: EnvironmentEnum | None = None,
    source_sensitivity: SensitivityLevelEnum = SensitivityLevelEnum.L3_CONFIDENTIAL,
    target_sensitivity: SensitivityLevelEnum | None = None,
    approx_rows_by_table: Mapping[str, int] | None = None,
    pii_columns_by_table: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    source_secret: str = "Source-Plaintext-Secret-For-Tests",
    target_secret: str = "Target-Plaintext-Secret-For-Tests",
    gate_status: GateStatusEnum = GateStatusEnum.PASSED,
    hocon: str | None = None,
    pipeline_tenant: uuid.UUID | None = None,
    tenant_id: uuid.UUID | None = None,
    key_manager: Ed25519KeyManager | None = None,
) -> SimpleNamespace:
    """构造一套隔离的 Harness 环境：真实服务 + 内存 I/O + 真实受管凭据。"""
    resolved_tenant = tenant_id or uuid.uuid4()
    resolved_key_manager = key_manager or Ed25519KeyManager(
        key_id=f"harness-test-{uuid.uuid4().hex[:8]}"
    )
    target_environment = target_environment or source_environment
    target_sensitivity = target_sensitivity or source_sensitivity
    approx_rows_by_table = approx_rows_by_table or {}
    pii_columns_by_table = pii_columns_by_table or {}

    store = InMemoryExecutionStore()
    users = make_users(resolved_tenant)

    envelope = AesGcmEnvelope(key=bytes(range(32)))
    secret_repository = MemorySecretRepository()
    secret_provider = EncryptedDatabaseSecretProvider(
        envelope=envelope,
        repository=secret_repository,
    )

    source_ds = DataSourceRecord(
        id=uuid.uuid4(),
        tenant_id=resolved_tenant,
        name="mysql_prod",
        ds_type=source_ds_type,
        environment=source_environment,
        host="localhost",
        port=3306,
        database_name="shop_oltp",
        username="etl_reader",
        secret_ref_id=uuid.uuid4(),
        sensitivity_level=source_sensitivity,
    )
    target_ds = DataSourceRecord(
        id=uuid.uuid4(),
        tenant_id=resolved_tenant,
        name="pg_dw_prod",
        ds_type=target_ds_type,
        environment=target_environment,
        host="localhost",
        port=5433,
        database_name="dw_olap",
        username="dw_writer",
        secret_ref_id=uuid.uuid4(),
        sensitivity_level=target_sensitivity,
    )

    source_reference = await secret_provider.store_secret(
        tenant_id=resolved_tenant,
        raw_secret=source_secret,
    )
    target_reference = await secret_provider.store_secret(
        tenant_id=resolved_tenant,
        raw_secret=target_secret,
    )
    source_ds.secret_ref_id = source_reference.id
    target_ds.secret_ref_id = target_reference.id
    store.datasources = {source_ds.id: source_ds, target_ds.id: target_ds}
    store.secret_references = {
        source_reference.id: source_reference,
        target_reference.id: target_reference,
    }

    profiles: list[ProfileRecord] = []
    for snapshot in source_profiles:
        table_name = str(snapshot.get("table_name"))
        profiles.append(
            ProfileRecord(
                id=uuid.uuid4(),
                datasource_id=source_ds.id,
                table_name=table_name,
                approx_row_count=approx_rows_by_table.get(table_name),
                pii_columns=[dict(item) for item in pii_columns_by_table.get(table_name, ())],
                schema_snapshot=dict(snapshot),
            )
        )
    profiles.append(
        ProfileRecord(
            id=uuid.uuid4(),
            datasource_id=target_ds.id,
            table_name=str(target_profile.get("table_name")),
            approx_row_count=None,
            pii_columns=[],
            schema_snapshot=dict(target_profile),
        )
    )
    store.profiles = profiles

    schema_mapping = build_schema_mapping_snapshot(
        plan,
        list(source_profiles),
        target_profile,
    )
    hocon_text = (
        hocon
        if hocon is not None
        else compile_etl_plan_to_seatunnel_hocon(plan, quality, source_ds, target_ds)
    )
    version_sha256 = compute_pipeline_version_sha256(
        plan=plan,
        quality=quality,
        supervision=supervision,
        hocon_text=hocon_text,
        schema_mapping=schema_mapping,
        source_datasource_id=source_ds.id,
        target_datasource_id=target_ds.id,
    )
    pipeline = PipelineRecord(
        id=uuid.uuid4(),
        tenant_id=pipeline_tenant or resolved_tenant,
        source_ds_id=source_ds.id,
        target_ds_id=target_ds.id,
        name="演示流水线",
    )
    version = VersionRecord(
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

    ledger = EvidenceLedgerService(resolved_key_manager)
    issuer = CapabilityIssuer(resolved_key_manager)
    verifier = CapabilityVerifier(resolved_key_manager)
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
        tenant_id=resolved_tenant,
        store=store,
        users=users,
        source_ds=source_ds,
        target_ds=target_ds,
        source_secret=source_secret,
        target_secret=target_secret,
        secret_repository=secret_repository,
        secret_provider=secret_provider,
        pipeline=pipeline,
        version=version,
        plan=plan,
        quality=quality,
        supervision=supervision,
        schema_mapping=schema_mapping,
        hocon=hocon_text,
        key_manager=resolved_key_manager,
        ledger=ledger,
        pdp=PolicyDecisionPoint(),
        preparation_service=PreparationService(ledger=ledger, pdp=PolicyDecisionPoint()),
        approval_service=ApprovalService(ledger=ledger),
        issuer=issuer,
        verifier=verifier,
        replay_guard=replay_guard,
        outbox_service=outbox_service,
        tool_broker=tool_broker,
        redis=FakeRedis(),
    )


def build_worker_context(
    env: SimpleNamespace,
    *,
    connection_factory: Any,
    batch_size: int = 50,
    metrics_sink: Any = None,
) -> WorkerContext:
    """由 Harness 环境装配 WorkerContext（嵌入式 Runner + 真实监督/账本）。"""
    return WorkerContext(
        store=env.store,
        verifier=env.verifier,
        ledger=env.ledger,
        secret_provider=env.secret_provider,
        connection_factory=connection_factory,
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        batch_size=batch_size,
        metrics_sink=metrics_sink,
        control_redis=env.redis,
        replay_guard=env.replay_guard,
    )


async def prepare_approve_commit(env: SimpleNamespace) -> Any:
    """Prepare -> 双槽位独立审批 -> Operator Commit，返回 Commit 响应。"""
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
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
        env.users["security_approver"],
        "APPROVED",
        "凭据隔离、影子表与 PII 脱敏策略复核通过",
    )
    return await env.tool_broker.commit_and_enqueue_execution(
        env.store,
        env.redis,
        view.id,
        env.users["operator"],
    )
