"""Wave 1 Track 3 Harness 回归测试（T3-01 & X-02 + 架构红线）。

覆盖：
1. T3-01：``ToolBroker.commit_and_enqueue_execution`` 仅签发 ``ISSUED`` 令牌并落库/入队，
   不写 Redis、不提前核销；由 Worker 认领时通过 ``ReplayGuard.consume_once`` 原子消费；
2. T3-01：``ReplayGuard.consume_once`` 的 PG-First 锁序（真实 SQLite +
   ``SqlAlchemyHarnessStore``）：
   - DB 拒绝（不存在/已消费/已过期）时不污染 Redis；
   - DB 更新成功后 Redis 异常或 SETNX 竞争失败时触发 DB ``rollback()``，
     令牌保持 ``ISSUED``；
   - Redis 恢复后令牌可正常消费一次，二次重放被拦截；
3. T3-01：Outbox 重试窗口与 300s Capability TTL 对齐
   （总退避 < 300s，越过有效期直接 ``FAILED_DEAD``）；
4. X-02：``ToolBroker.issue_rollback_capability`` 接口契约、``execution_run_id`` 绑定校验、
   与 Wave 0 ``uq_capability_tokens_submit_preparation_id`` 兼容（真实 SQLite）、
   ``ROLLBACK_CAPABILITY_ISSUED`` 账本落盘、签发时不写 Redis/不提前核销；
5. 架构红线：``backend/app/harness/*.py`` 零 LLM 导入。
"""

from __future__ import annotations

import ast
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from fastapi import HTTPException

from app.core.crypto_canonical import Ed25519KeyManager
from app.core.security import UserContext
from app.harness.capability_issuer import (
    CAPABILITY_TOKEN_TTL_SECONDS,
    HARNESS_TOOL_ROLLBACK,
    HARNESS_TOOL_SEATUNNEL,
    CapabilityIssuer,
    CapabilityVerifier,
)
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.outbox_service import (
    DISPATCH_SEATUNNEL_JOB,
    OUTBOX_AGGREGATE_EXECUTION_RUN,
    OutboxService,
    compute_retry_backoff_seconds,
)
from app.harness.preparation_service import SqlAlchemyHarnessStore
from app.harness.tool_broker import (
    COMMIT_AND_CAPABILITY_ISSUED,
    ROLLBACK_CAPABILITY_ISSUED,
    CapabilityReplayAttackError,
    ReplayGuard,
    ReplayGuardUnavailableError,
    ToolBroker,
    VersionArtifactMismatchError,
)
from app.models.enums import (
    CapabilityTokenStatusEnum,
    EnvironmentEnum,
    OutboxStatusEnum,
    PreparationStatusEnum,
    RoleEnum,
)
from app.models.harness import CapabilityToken
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
)
from support_fakes import FakeRedis, InMemoryExecutionStore, build_harness_env


def _sample_plan() -> EtlPlan:
    return EtlPlan(
        source_tables=["orders"],
        target_table="dw_orders",
        shadow_table="dw_orders__shadow",
        error_table="dw_orders_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
        field_mappings=[
            FieldMapping(
                source_table="orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            )
        ],
    )


def _sample_quality() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="POSITIVE_ORDER_ID",
                column="order_id",
                sql_predicate="order_id > 0",
                error_code="ERR_INVALID_ORDER_ID",
                description="订单号必须大于 0",
            )
        ],
        max_rejection_rate=0.2,
    )


def _sample_supervision() -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_execution_seconds=300,
        max_amplification_ratio=2.0,
        max_read_rows=100_000,
        max_rejection_rate=0.2,
        max_write_bytes=100 * 1024 * 1024,
    )


async def _build_env() -> Any:
    return await build_harness_env(
        plan=_sample_plan(),
        quality=_sample_quality(),
        supervision=_sample_supervision(),
        source_profiles=[
            {
                "table_name": "orders",
                "columns": [{"name": "order_id", "data_type": "BIGINT"}],
                "primary_keys": ["order_id"],
            }
        ],
        target_profile={
            "table_name": "dw_orders",
            "columns": [{"name": "order_id", "data_type": "BIGINT"}],
            "primary_keys": ["order_id"],
        },
        approx_rows_by_table={"orders": 500},
    )


async def _prepare_and_approve(env: Any) -> Any:
    view = await env.preparation_service.prepare(
        env.store,
        user=env.users["maker"],
        pipeline_version_id=env.version.id,
    )
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        "DATA_REVIEW",
        env.users["data_approver"],
        "APPROVED",
        "数据口径复核通过",
    )
    return await env.approval_service.submit_decision(
        env.store,
        view.id,
        "SECURITY_REVIEW",
        env.users["security_approver"],
        "APPROVED",
        "安全策略复核通过",
    )


class _SqliteTxSessionAdapter:
    """支持真实事务回滚与 SQL 条件更新的 SQLite 异步 Session 适配器。"""

    def __init__(self, engine: sa.Engine) -> None:
        self._conn = engine.connect()
        self._tx = self._conn.begin()

    def _ensure_tx(self) -> None:
        if not self._tx.is_active:
            self._tx = self._conn.begin()

    def add(self, obj: Any) -> None:
        self._ensure_tx()
        if isinstance(obj, CapabilityToken):
            stmt = sa.insert(CapabilityToken).values(
                jti=obj.jti,
                tenant_id=obj.tenant_id,
                preparation_id=obj.preparation_id,
                issued_to_operator_id=obj.issued_to_operator_id,
                tool_name=obj.tool_name,
                artifact_sha256=obj.artifact_sha256,
                payload_json=obj.payload_json,
                ed25519_signature=obj.ed25519_signature,
                status=obj.status,
                issued_at=obj.issued_at,
                expires_at=obj.expires_at,
                consumed_at=obj.consumed_at,
                consumed_by_run_id=obj.consumed_by_run_id,
            )
            self._conn.execute(stmt)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        self._ensure_tx()
        return self._conn.execute(statement, *args, **kwargs)

    async def flush(self) -> None:
        return None

    async def commit(self) -> None:
        if self._tx.is_active:
            self._tx.commit()
        self._tx = self._conn.begin()

    async def rollback(self) -> None:
        if self._tx.is_active:
            self._tx.rollback()
        self._tx = self._conn.begin()

    def close(self) -> None:
        if self._tx.is_active:
            self._tx.rollback()
        self._conn.close()


def _create_capability_sqlite_db() -> tuple[sa.Engine, _SqliteTxSessionAdapter]:
    engine = sa.create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                """
                CREATE TABLE capability_tokens (
                    jti VARCHAR(128) PRIMARY KEY,
                    tenant_id CHAR(32) NOT NULL,
                    preparation_id CHAR(32) NOT NULL,
                    issued_to_operator_id CHAR(32) NOT NULL,
                    tool_name VARCHAR(128) NOT NULL,
                    artifact_sha256 VARCHAR(64) NOT NULL,
                    payload_json TEXT NOT NULL,
                    ed25519_signature TEXT NOT NULL,
                    status VARCHAR(32) NOT NULL,
                    issued_at DATETIME NOT NULL,
                    expires_at DATETIME NOT NULL,
                    consumed_at DATETIME,
                    consumed_by_run_id CHAR(32)
                )
                """
            )
        )
        conn.execute(
            sa.text(
                """
                CREATE UNIQUE INDEX uq_capability_tokens_submit_preparation_id
                ON capability_tokens (preparation_id)
                WHERE tool_name = 'seatunnel.execute_pipeline'
                """
            )
        )
        conn.execute(
            sa.text(
                """
                CREATE INDEX ix_capability_tokens_preparation_id
                ON capability_tokens (preparation_id)
                """
            )
        )
    return engine, _SqliteTxSessionAdapter(engine)


# ===========================================================================
# 1. T3-01：Commit 仅签发 ISSUED 令牌并入队，不提前核销、不写 Redis
# ===========================================================================
async def test_t3_01_commit_leaves_token_issued_and_worker_consumes_once() -> None:
    env = await _build_env()
    view = await _prepare_and_approve(env)
    redis = FakeRedis()

    # 即使 Commit 阶段未传入可用 Redis，Control Plane DB 提交仍应成功且保持令牌为 ISSUED
    response = await env.tool_broker.commit_and_enqueue_execution(
        env.store,
        redis,
        view.id,
        env.users["operator"],
    )

    assert response.preparation_status is PreparationStatusEnum.COMMITTED
    assert response.execution_status.value == "QUEUED"

    token_rec = env.store.tokens[response.capability_jti]
    assert token_rec.status is CapabilityTokenStatusEnum.ISSUED
    assert token_rec.consumed_at is None
    assert token_rec.consumed_by_run_id is None
    assert redis.set_calls == []
    assert redis.store == {}

    outbox_event = env.store.outbox[response.outbox_event_id]
    assert outbox_event.status is OutboxStatusEnum.PENDING
    token_str = outbox_event.payload_json["capability_token_str"]
    assert outbox_event.payload_json["capability_expires_at"] == token_rec.expires_at.isoformat()

    # 模拟 Data Plane Worker 认领：验签 + ReplayGuard.consume_once
    claims = env.verifier.verify(
        token_str,
        expected_tool=HARNESS_TOOL_SEATUNNEL,
        expected_artifact_sha256=env.version.version_sha256,
        expected_tenant_id=env.tenant_id,
        expected_preparation_id=view.id,
    )
    rowcount = await env.tool_broker.replay_guard.consume_once(
        env.store,
        redis,
        jti=claims.jti,
        run_id=response.execution_run_id,
    )
    assert rowcount == 1
    assert token_rec.status is CapabilityTokenStatusEnum.CONSUMED
    assert token_rec.consumed_by_run_id == response.execution_run_id
    assert redis.store[env.tool_broker.replay_guard.key_for(claims.jti)] == "CONSUMED"
    assert redis.set_calls[-1][2] is True
    assert redis.set_calls[-1][3] >= 600

    # 二次重放必须被拦截
    with pytest.raises(CapabilityReplayAttackError) as replay:
        await env.tool_broker.replay_guard.consume_once(
            env.store,
            redis,
            jti=claims.jti,
            run_id=response.execution_run_id,
        )
    assert replay.value.status_code == 403
    assert replay.value.detail == "SECURITY_REPLAY_ATTACK_BLOCKED"


async def test_t3_01_commit_succeeds_even_when_redis_is_none() -> None:
    env = await _build_env()
    view = await _prepare_and_approve(env)

    response = await env.tool_broker.commit_and_enqueue_execution(
        env.store,
        None,
        view.id,
        env.users["operator"],
    )
    assert env.store.tokens[response.capability_jti].status is CapabilityTokenStatusEnum.ISSUED
    assert env.store.ledger[-1].event_type == COMMIT_AND_CAPABILITY_ISSUED


# ===========================================================================
# 2. T3-01：ReplayGuard PG-First 锁序与真实 SQL 事务回滚保护
# ===========================================================================
async def test_t3_01_replay_guard_pg_first_ordering_and_rollback_on_sqlite() -> None:
    engine, session = _create_capability_sqlite_db()
    try:
        sql_store = SqlAlchemyHarnessStore(session)  # type: ignore[arg-type]
        key_manager = Ed25519KeyManager(key_id="pg-first-test")
        issuer = CapabilityIssuer(key_manager)
        guard = ReplayGuard(redis_ttl_seconds=600)

        tenant_id = uuid.uuid4()
        operator_id = uuid.uuid4()
        prep_id = uuid.uuid4()
        run_id = uuid.uuid4()
        artifact_sha = "a" * 64
        prep_fp = "b" * 64
        now = datetime.now(UTC).replace(microsecond=0)

        # 1) DB 中已经过期的令牌：DB 条件更新 rowcount == 0，绝不污染 Redis
        expired_issued = await issuer.issue(
            sql_store,
            tenant_id=tenant_id,
            operator_id=operator_id,
            tool=HARNESS_TOOL_SEATUNNEL,
            environment=EnvironmentEnum.PROD,
            preparation_id=uuid.uuid4(),
            preparation_fingerprint=prep_fp,
            artifact_sha256=artifact_sha,
            issued_at=now - timedelta(seconds=301),
        )
        await session.commit()

        redis = FakeRedis()
        with pytest.raises(CapabilityReplayAttackError):
            await guard.consume_once(
                sql_store,
                redis,
                jti=expired_issued.jti,
                run_id=run_id,
                now=now,
            )
        assert redis.set_calls == []
        assert guard.key_for(expired_issued.jti) not in redis.store

        # 2) 有效令牌 + Redis SET 失败：DB UPDATE 先执行，随后因 Redis 异常而 rollback
        valid_issued = await issuer.issue(
            sql_store,
            tenant_id=tenant_id,
            operator_id=operator_id,
            tool=HARNESS_TOOL_SEATUNNEL,
            environment=EnvironmentEnum.PROD,
            preparation_id=prep_id,
            preparation_fingerprint=prep_fp,
            artifact_sha256=artifact_sha,
            issued_at=now,
        )
        await session.commit()

        class _SetFailsAfterExistsRedis:
            def __init__(self) -> None:
                self.events: list[str] = []

            async def exists(self, key: str) -> int:
                self.events.append(f"exists:{key}")
                return 0

            async def set(
                self,
                key: str,
                value: Any,
                nx: bool = False,
                ex: int | None = None,
            ) -> Any:
                self.events.append(f"set:{key}")
                raise ConnectionError("redis write timeout")

        failing_redis = _SetFailsAfterExistsRedis()
        with pytest.raises(ReplayGuardUnavailableError):
            await guard.consume_once(
                sql_store,
                failing_redis,
                jti=valid_issued.jti,
                run_id=run_id,
                now=now,
            )
        assert len(failing_redis.events) == 2

        row = (
            await session.execute(
                sa.text(
                    "SELECT status, consumed_at, consumed_by_run_id "
                    "FROM capability_tokens WHERE jti = :jti"
                ),
                {"jti": valid_issued.jti},
            )
        ).mappings().one()
        assert row["status"] == CapabilityTokenStatusEnum.ISSUED.value
        assert row["consumed_at"] is None
        assert row["consumed_by_run_id"] is None

        # 3) Redis SETNX 竞争失败（返回 None/False）：同样触发 DB rollback，保持 ISSUED
        class _RaceLostRedis:
            async def exists(self, key: str) -> int:
                return 0

            async def set(
                self,
                key: str,
                value: Any,
                nx: bool = False,
                ex: int | None = None,
            ) -> Any:
                return None

        with pytest.raises(CapabilityReplayAttackError):
            await guard.consume_once(
                sql_store,
                _RaceLostRedis(),
                jti=valid_issued.jti,
                run_id=run_id,
                now=now,
            )
        row_after_race = (
            await session.execute(
                sa.text("SELECT status FROM capability_tokens WHERE jti = :jti"),
                {"jti": valid_issued.jti},
            )
        ).mappings().one()
        assert row_after_race["status"] == CapabilityTokenStatusEnum.ISSUED.value

        # 4) 验证严格执行顺序：exists -> DB consume_capability_token -> redis.set
        call_order: list[str] = []

        class _OrderTrackingStore:
            async def consume_capability_token(
                self, jti: str, *, run_id: uuid.UUID | None, now: datetime
            ) -> int:
                call_order.append("db.consume_capability_token")
                return await sql_store.consume_capability_token(jti, run_id=run_id, now=now)

            async def rollback(self) -> None:
                call_order.append("db.rollback")
                await sql_store.rollback()

        class _OrderTrackingRedis:
            async def exists(self, key: str) -> int:
                call_order.append("redis.exists")
                return 0

            async def set(
                self,
                key: str,
                value: Any,
                nx: bool = False,
                ex: int | None = None,
            ) -> Any:
                call_order.append("redis.set")
                return await redis.set(key, value, nx=nx, ex=ex)

        consumed = await guard.consume_once(
            _OrderTrackingStore(),  # type: ignore[arg-type]
            _OrderTrackingRedis(),
            jti=valid_issued.jti,
            run_id=run_id,
            now=now,
        )
        await session.commit()
        assert consumed == 1
        assert call_order == ["redis.exists", "db.consume_capability_token", "redis.set"]

        row_consumed = (
            await session.execute(
                sa.text(
                    "SELECT status, consumed_by_run_id FROM capability_tokens WHERE jti = :jti"
                ),
                {"jti": valid_issued.jti},
            )
        ).mappings().one()
        assert row_consumed["status"] == CapabilityTokenStatusEnum.CONSUMED.value
        assert row_consumed["consumed_by_run_id"] == run_id.hex

        # 5) 即使 Redis 键被删除，PG 条件更新仍阻止二次消费且不回写 Redis
        await redis.delete(guard.key_for(valid_issued.jti))
        calls_before = len(redis.set_calls)
        with pytest.raises(CapabilityReplayAttackError):
            await guard.consume_once(
                sql_store,
                redis,
                jti=valid_issued.jti,
                run_id=run_id,
                now=now,
            )
        assert len(redis.set_calls) == calls_before
        assert guard.key_for(valid_issued.jti) not in redis.store
    finally:
        session.close()
        engine.dispose()


# ===========================================================================
# 3. T3-01：Outbox 重试窗口与 300s Capability TTL 对齐
# ===========================================================================
async def test_t3_01_outbox_retry_horizon_aligns_with_capability_ttl() -> None:
    store = InMemoryExecutionStore()
    service = OutboxService()
    assert service.max_retries == 5
    assert service.retry_horizon_seconds == CAPABILITY_TOKEN_TTL_SECONDS == 300

    # 前 4 次退避总计 <= 130s < 300s
    total_backoff = sum(
        min(compute_retry_backoff_seconds(i), service.max_backoff_seconds)
        for i in range(1, service.max_retries)
    )
    assert total_backoff < CAPABILITY_TOKEN_TTL_SECONDS

    t0 = datetime(2026, 11, 25, 1, 0, 0, tzinfo=UTC)
    event = await service.enqueue(
        store,
        tenant_id=uuid.uuid4(),
        aggregate_type=OUTBOX_AGGREGATE_EXECUTION_RUN,
        aggregate_id=str(uuid.uuid4()),
        event_type=DISPATCH_SEATUNNEL_JOB,
        payload={
            "run_id": str(uuid.uuid4()),
            "capability_token_str": "tok",
            "capability_expires_at": (t0 + timedelta(seconds=300)).isoformat(),
        },
        created_at=t0,
    )

    async def fail_dispatcher(_event: Any) -> None:
        raise RuntimeError("broker down")

    # 临近 300s 过期窗口（t0 + 295s）触发失败：下一次重试将落在 >= 305s，应直接进 FAILED_DEAD
    report = await service.relay_once(
        store,
        fail_dispatcher,
        now=t0 + timedelta(seconds=295),
    )
    assert report.failed == 1
    assert report.dead_lettered == 1
    assert store.outbox[event.id].status is OutboxStatusEnum.FAILED_DEAD
    assert store.outbox[event.id].next_retry_at is None


# ===========================================================================
# 4. X-02：ToolBroker.issue_rollback_capability 契约、落库与防重放
# ===========================================================================
async def test_x02_issue_rollback_capability_contract_and_persistence() -> None:
    env = await _build_env()
    view = await _prepare_and_approve(env)
    redis = FakeRedis()
    commit = await env.tool_broker.commit_and_enqueue_execution(
        env.store,
        redis,
        view.id,
        env.users["operator"],
    )

    rollback_scope = {
        "target_table": "dw_orders",
        "shadow_table": "dw_orders__shadow",
        "error_table": "dw_orders_err",
        "execution_run_id": str(commit.execution_run_id),
    }

    # 非 OPERATOR 必须被拒绝
    with pytest.raises(HTTPException) as non_op:
        await env.tool_broker.issue_rollback_capability(
            env.store,
            preparation_id=view.id,
            execution_run_id=commit.execution_run_id,
            operator_context=env.users["maker"],
            artifact_sha256=commit.artifact_sha256,
            scope=rollback_scope,
        )
    assert non_op.value.status_code == 403
    assert non_op.value.detail == "RBAC_OPERATOR_ROLE_REQUIRED"

    # scope 中 execution_run_id 不一致必须拒绝
    with pytest.raises(HTTPException) as bad_scope:
        await env.tool_broker.issue_rollback_capability(
            env.store,
            preparation_id=view.id,
            execution_run_id=commit.execution_run_id,
            operator_context=env.users["operator"],
            artifact_sha256=commit.artifact_sha256,
            scope={**rollback_scope, "execution_run_id": str(uuid.uuid4())},
        )
    assert bad_scope.value.status_code == 403
    assert bad_scope.value.detail == "CAPABILITY_TOKEN_CLAIM_MISMATCH"

    # artifact_sha256 与冻结版本不一致必须拒绝
    with pytest.raises(VersionArtifactMismatchError):
        await env.tool_broker.issue_rollback_capability(
            env.store,
            preparation_id=view.id,
            execution_run_id=commit.execution_run_id,
            operator_context=env.users["operator"],
            artifact_sha256="f" * 64,
            scope=rollback_scope,
        )

    # 正常签发回滚令牌：落库 ISSUED + 账本 ROLLBACK_CAPABILITY_ISSUED + 不写 Redis
    token_str, jti = await env.tool_broker.issue_rollback_capability(
        env.store,
        preparation_id=view.id,
        execution_run_id=commit.execution_run_id,
        operator_context=env.users["operator"],
        artifact_sha256=commit.artifact_sha256,
        scope={"target_table": "dw_orders", "shadow_table": "dw_orders__shadow"},
    )
    assert jti.startswith("cap_")
    assert redis.set_calls == []
    assert redis.store == {}

    rollback_rec = env.store.tokens[jti]
    assert rollback_rec.tool_name == HARNESS_TOOL_ROLLBACK
    assert rollback_rec.status is CapabilityTokenStatusEnum.ISSUED
    assert rollback_rec.consumed_at is None
    assert rollback_rec.consumed_by_run_id is None
    assert rollback_rec.preparation_id == view.id

    claims = env.verifier.verify(
        token_str,
        expected_tool=HARNESS_TOOL_ROLLBACK,
        expected_artifact_sha256=commit.artifact_sha256,
        expected_tenant_id=env.tenant_id,
        expected_preparation_id=view.id,
    )
    assert claims.jti == jti
    assert claims.scope["execution_run_id"] == str(commit.execution_run_id)

    assert env.store.ledger[-1].event_type == ROLLBACK_CAPABILITY_ISSUED
    ledger_payload = json.loads(env.store.ledger[-1].payload_canonical_json)
    assert ledger_payload["capability_jti"] == jti
    assert ledger_payload["execution_run_id"] == str(commit.execution_run_id)
    assert ledger_payload["tool"] == HARNESS_TOOL_ROLLBACK
    chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    assert chain.is_valid is True

    # Worker 核销回滚令牌 -> CONSUMED；二次重放拦截
    await env.tool_broker.replay_guard.consume_once(
        env.store,
        redis,
        jti=jti,
        run_id=commit.execution_run_id,
    )
    assert rollback_rec.status is CapabilityTokenStatusEnum.CONSUMED
    with pytest.raises(CapabilityReplayAttackError):
        await env.tool_broker.replay_guard.consume_once(
            env.store,
            redis,
            jti=jti,
            run_id=commit.execution_run_id,
        )


async def test_x02_rollback_tokens_compatible_with_wave0_partial_unique_index() -> None:
    """同一 preparation_id 存在 execute_pipeline 令牌时，可持久化多枚 rollback 令牌。"""
    engine, session = _create_capability_sqlite_db()
    try:
        sql_store = SqlAlchemyHarnessStore(session)  # type: ignore[arg-type]
        key_manager = Ed25519KeyManager(key_id="x02-sqlite-test")
        issuer = CapabilityIssuer(key_manager)
        verifier = CapabilityVerifier(key_manager)
        ledger = EvidenceLedgerService(key_manager)
        broker = ToolBroker(issuer=issuer, verifier=verifier, ledger=ledger)

        tenant_id = uuid.uuid4()
        prep_id = uuid.uuid4()
        run_id = uuid.uuid4()
        operator = UserContext(
            user_id=uuid.uuid4(),
            tenant_id=tenant_id,
            username="operator_dave",
            roles={RoleEnum.OPERATOR},
        )
        artifact_sha = "c" * 64
        prep_fp = "d" * 64

        # 先插入同 preparation_id 的 execute_pipeline 令牌
        await issuer.issue(
            sql_store,
            tenant_id=tenant_id,
            operator_id=operator.user_id,
            tool=HARNESS_TOOL_SEATUNNEL,
            environment=EnvironmentEnum.PROD,
            preparation_id=prep_id,
            preparation_fingerprint=prep_fp,
            artifact_sha256=artifact_sha,
        )
        await session.commit()

        # 通过包装 store 提供 get_preparation / ledger_entries / commit
        mem = InMemoryExecutionStore()
        mem.preparations[prep_id] = type(
            "Prep",
            (),
            {
                "id": prep_id,
                "tenant_id": tenant_id,
                "project_id": None,
                "pipeline_version_id": None,
                "preparation_fingerprint": prep_fp,
                "resource_scope_json": {"_environment": "PROD"},
            },
        )()

        class _HybridStore:
            async def get_preparation(self, pid: uuid.UUID) -> Any:
                return await mem.get_preparation(pid)

            async def add_capability_token(self, token: Any) -> Any:
                return await sql_store.add_capability_token(token)

            async def latest_ledger_entry(self, tid: uuid.UUID, *, for_update: bool = False) -> Any:
                return await mem.latest_ledger_entry(tid, for_update=for_update)

            async def add_ledger_entry(self, entry: Any) -> Any:
                return await mem.add_ledger_entry(entry)

            async def commit(self) -> None:
                await sql_store.commit()

        hybrid = _HybridStore()
        _tok1, jti1 = await broker.issue_rollback_capability(
            hybrid,  # type: ignore[arg-type]
            preparation_id=prep_id,
            execution_run_id=run_id,
            operator_context=operator,
            artifact_sha256=artifact_sha,
            scope={"execution_run_id": str(run_id), "target_table": "dw_orders"},
        )
        _tok2, jti2 = await broker.issue_rollback_capability(
            hybrid,  # type: ignore[arg-type]
            preparation_id=prep_id,
            execution_run_id=run_id,
            operator_context=operator,
            artifact_sha256=artifact_sha,
            scope={"execution_run_id": str(run_id), "target_table": "dw_orders"},
        )
        assert jti1 != jti2
        rows = (
            await session.execute(
                sa.text(
                    "SELECT jti, tool_name, status FROM capability_tokens "
                    "WHERE preparation_id = :pid ORDER BY tool_name, jti"
                ),
                {"pid": prep_id.hex},
            )
        ).mappings().all()
        assert len(rows) == 3
        assert all(r["status"] == CapabilityTokenStatusEnum.ISSUED.value for r in rows)
    finally:
        session.close()
        engine.dispose()


# ===========================================================================
# 5. 架构红线：backend/app/harness/* 零 LLM 导入
# ===========================================================================
def test_architecture_redline_zero_llm_imports_in_harness() -> None:
    harness_dir = Path(__file__).resolve().parents[1] / "app" / "harness"
    forbidden_tokens = ("langgraph_agent", "openai", "anthropic", "litellm", "langchain", "llm_")
    for py_file in sorted(harness_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not any(tok in alias.name.lower() for tok in forbidden_tokens), (
                        f"禁止在 harness 中导入 LLM 模块：{py_file.name} -> {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                module = (node.module or "").lower()
                assert not any(tok in module for tok in forbidden_tokens), (
                    f"禁止在 harness 中导入 LLM 模块：{py_file.name} -> {node.module}"
                )
