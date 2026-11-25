"""Wave 2 Track 3 & Track 4 安全与数据面修复专项测试（T3-02~T3-06, T4-02~T4-06）。"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.core.config import Settings
from app.core.security import UserContext
from app.harness.evidence_ledger import (
    EvidenceLedgerService,
    get_default_evidence_ledger_service,
)
from app.harness.outbox_service import (
    DISPATCH_SEATUNNEL_JOB,
    OUTBOX_AGGREGATE_EXECUTION_RUN,
    OutboxService,
)
from app.harness.pdp import PdpBlockedError, PolicyDecisionPoint
from app.harness.preparation_service import (
    PreparationService,
    SqlAlchemyHarnessStore,
    compute_preparation_fingerprint,
)
from app.harness.tool_broker import FingerprintMismatchError
from app.models.enums import (
    ApprovalDecisionEnum,
    ApprovalSlotTypeEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    OutboxStatusEnum,
    PreparationStatusEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.models.execution import ExecutionRun
from app.models.harness import TransactionalOutbox
from app.supervision.root_cause_diagnoser import _redact_engine_error
from app.worker.atomic_swap import AtomicSwapExecutor
from app.worker.seatunnel_client import (
    JobExecutionStatus,
    SeaTunnelZetaClient,
    materialize_hocon_secrets,
)
from app.worker.tasks import (
    ExecutionOutcome,
    WorkerContext,
    _sanitize_error,
    abort_execution_workflow,
    build_datasource_connection_factory,
    execute_pipeline_workflow,
    outbox_relay_workflow,
    rollback_execution_workflow,
)
from tests.test_phase4_harness_kernel import (
    _FakeRedis,
    _build_environment,
)
from tests.test_phase5_execution_supervision import (
    _connection_factory,
    _seed_wide_source,
    _seed_wide_target,
    _wide_plan,
    _wide_quality,
    _wide_source_profiles,
    _wide_supervision,
    _wide_target_profile,
    build_harness_env,
    build_worker_context,
    prepare_approve_commit,
)


# ---------------------------------------------------------------------------
# T3-02: budget_quota 纳入指纹 + Commit 防 TOCTOU
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t3_02_budget_quota_in_fingerprint_and_commit_toctou() -> None:
    env = _build_environment()
    maker = env.users["maker"]
    view = await env.preparation_service.prepare(
        env.store,
        user=maker,
        pipeline_version_id=env.version.id,
    )
    # 1) budget_quota 变化必须导致指纹变化
    altered_budget = dict(view.budget_quota)
    altered_budget["max_read_rows"] = int(altered_budget.get("max_read_rows", 1000)) + 999
    fp_altered = compute_preparation_fingerprint(
        tenant_id=env.tenant_id,
        maker_id=maker.user_id,
        pipeline_version_sha256=env.version.version_sha256,
        pdp_risk_level=view.pdp_risk_level,
        environment=view.environment,
        data_sensitivity_level=view.data_sensitivity_level,
        resource_scope=view.resource_scope,
        budget_quota=altered_budget,
        rollback_plan=view.rollback_plan,
        secret_refs=view.secret_refs,
    )
    assert fp_altered != view.preparation_fingerprint

    # 2) TOCTOU：审批通过后、Commit 前数据源环境被漂移修改（preparation 表未动），Commit 必须阻断
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        ApprovalSlotTypeEnum.DATA_REVIEW,
        env.users["data_approver"],
        "APPROVED",
        "data ok",
    )
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        ApprovalSlotTypeEnum.SECURITY_REVIEW,
        env.users["security_approver"],
        "APPROVED",
        "sec ok",
    )
    env.store.datasources[env.target_ds.id].environment = EnvironmentEnum.DEV
    with pytest.raises(FingerprintMismatchError) as exc_info:
        await env.tool_broker.commit_and_enqueue_execution(
            env.store,
            _FakeRedis(),
            view.id,
            env.users["operator"],
        )
    assert exc_info.value.detail == "PREPARATION_FINGERPRINT_MISMATCH"


# ---------------------------------------------------------------------------
# T3-03: 证据账本租户级 PG 咨询锁（SQLite 安全跳过）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t3_03_ledger_acquires_pg_advisory_xact_lock() -> None:
    tenant_id = uuid.uuid4()
    actor_id = uuid.uuid4()
    ledger = get_default_evidence_ledger_service()

    # 1) 内存 store 若实现 acquire_tenant_ledger_lock 必须先于 latest_ledger_entry 调用
    call_order: list[str] = []

    class _LockTrackingStore:
        async def acquire_tenant_ledger_lock(self, tid: uuid.UUID) -> None:
            assert tid == tenant_id
            call_order.append("lock")

        async def latest_ledger_entry(self, tid: uuid.UUID, *, for_update: bool = False) -> Any:
            call_order.append("latest")
            return None

        async def add_ledger_entry(self, entry: dict[str, Any]) -> Any:
            call_order.append("add")
            return entry

        async def list_ledger_entries(
            self, tid: uuid.UUID, *, limit: int | None = None, offset: int = 0
        ) -> list[Any]:
            return []

        async def count_ledger_entries(self, tid: uuid.UUID) -> int:
            return 0

    await ledger.append_event(
        _LockTrackingStore(),
        tenant_id,
        actor_id,
        "TEST_EVENT",
        "a" * 64,
        {"ok": True},
    )
    assert call_order == ["lock", "latest", "add"]

    # 2) SqlAlchemyHarnessStore 对 postgresql 执行 pg_advisory_xact_lock，对 sqlite 安全跳过
    pg_session = MagicMock()
    pg_session.get_bind.return_value = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    pg_session.execute = AsyncMock()
    await SqlAlchemyHarnessStore(pg_session).acquire_tenant_ledger_lock(tenant_id)
    pg_session.execute.assert_awaited_once()
    sql_text = str(pg_session.execute.call_args[0][0])
    assert "pg_advisory_xact_lock" in sql_text

    sqlite_session = MagicMock()
    sqlite_session.get_bind.return_value = SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))
    sqlite_session.execute = AsyncMock()
    await SqlAlchemyHarnessStore(sqlite_session).acquire_tenant_ledger_lock(tenant_id)
    sqlite_session.execute.assert_not_awaited()


# ---------------------------------------------------------------------------
# T3-04: 终态准备单允许重新发起 Prepare，活跃态拦截
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "terminal_status",
    [
        PreparationStatusEnum.EXPIRED,
        PreparationStatusEnum.REJECTED,
        PreparationStatusEnum.COMMITTED,
    ],
)
async def test_t3_04_terminal_preparation_allows_reprepare(
    terminal_status: PreparationStatusEnum,
) -> None:
    env = _build_environment()
    maker = env.users["maker"]
    first = await env.preparation_service.prepare(
        env.store,
        user=maker,
        pipeline_version_id=env.version.id,
    )
    # 活跃态重复 prepare 必须 409
    with pytest.raises(HTTPException) as active_exc:
        await env.preparation_service.prepare(
            env.store,
            user=maker,
            pipeline_version_id=env.version.id,
        )
    assert active_exc.value.status_code == 409

    # 转为终态后允许重新发起 prepare
    env.store.preparations[first.id].status = terminal_status
    second = await env.preparation_service.prepare(
        env.store,
        user=maker,
        pipeline_version_id=env.version.id,
    )
    assert second.id != first.id
    assert second.status is PreparationStatusEnum.FROZEN_PENDING_APPROVAL


# ---------------------------------------------------------------------------
# T3-05 + T4-02: Outbox 逐条短事务 + FAILED_DEAD 联动 + 默认 Celery 异步投递
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t3_05_outbox_per_event_commit_and_dead_letter_links_run() -> None:
    env = _build_environment()
    tenant_id = env.tenant_id
    run_id = uuid.uuid4()
    event_id = uuid.uuid4()
    now = datetime.now(UTC)

    run = ExecutionRun(
        id=run_id,
        tenant_id=tenant_id,
        project_id=None,
        pipeline_version_id=env.version.id,
        preparation_id=uuid.uuid4(),
        capability_jti="jti-dead",
        operator_id=env.users["operator"].user_id,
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
    event = TransactionalOutbox(
        id=event_id,
        tenant_id=tenant_id,
        aggregate_type=OUTBOX_AGGREGATE_EXECUTION_RUN,
        aggregate_id=str(run_id),
        event_type=DISPATCH_SEATUNNEL_JOB,
        payload_json={
            "run_id": str(run_id),
            "capability_token_str": "tok",
            "artifact_sha256": env.version.version_sha256,
        },
        status=OutboxStatusEnum.PENDING,
        retry_count=4,
        next_retry_at=None,
        created_at=now,
        processed_at=None,
    )

    commit_count = 0

    class _MiniStore:
        async def list_pending_outbox_events(self, *, now: datetime, limit: int = 50) -> list[Any]:
            return [event]

        async def lock_outbox_event(self, eid: uuid.UUID) -> Any:
            return event if eid == event_id else None

        async def get_execution_run(self, rid: uuid.UUID, *, for_update: bool = False) -> Any:
            return run if rid == run_id else None

        async def latest_ledger_entry(self, tid: uuid.UUID, *, for_update: bool = False) -> Any:
            return None

        async def add_ledger_entry(self, entry: dict[str, Any]) -> Any:
            env.store.ledger.append(SimpleNamespace(**entry))
            return entry

        async def commit(self) -> None:
            nonlocal commit_count
            commit_count += 1

    async def _failing_dispatcher(_ev: Any) -> None:
        raise RuntimeError("broker down")

    outbox = OutboxService(max_retries=5, ledger=env.ledger)
    report = await outbox.relay_once(_MiniStore(), _failing_dispatcher, now=now)
    assert report.dead_lettered == 1
    assert commit_count == 1
    assert event.status is OutboxStatusEnum.FAILED_DEAD
    assert run.status is ExecutionStatusEnum.FAILED_ENGINE
    assert any(
        getattr(entry, "event_type", None) == "EXECUTION_FAILED_ENGINE"
        for entry in env.store.ledger
    )


@pytest.mark.asyncio
async def test_t4_02_outbox_relay_workflow_defaults_to_celery_send_task(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wide_source = tmp_path / "t402_src.db"
    wide_target = tmp_path / "t402_tgt.db"
    _seed_wide_source(wide_source)
    _seed_wide_target(wide_target)
    env = await build_harness_env(
        plan=_wide_plan(),
        quality=_wide_quality(),
        supervision=_wide_supervision(),
        source_profiles=_wide_source_profiles(),
        target_profile=_wide_target_profile(),
        approx_rows_by_table={"orders": 120, "users": 100},
    )
    context = build_worker_context(
        env,
        connection_factory=_connection_factory(env, wide_source, wide_target),
    )
    commit = await prepare_approve_commit(env)

    sent: list[tuple[str, list[Any], str]] = []
    fake_celery = SimpleNamespace(
        send_task=lambda name, args, queue: sent.append((name, list(args), queue))
    )
    import app.worker.celery_app as celery_mod

    monkeypatch.setattr(celery_mod, "celery_app", fake_celery)

    report = await outbox_relay_workflow(context)
    assert report.dispatched == 1
    assert len(sent) == 1
    assert sent[0][0] == "app.worker.tasks.execute_pipeline_task"
    assert sent[0][1][0] == str(commit.execution_run_id)
    assert sent[0][2] == "etl_agent_data_plane"
    # 控制面未内联执行数据面，ExecutionRun 仍为 QUEUED
    assert env.store.execution_runs[commit.execution_run_id].status is ExecutionStatusEnum.QUEUED


# ---------------------------------------------------------------------------
# T3-06: prepare() project_id 校验 + PDP._scan_cross_tenant(expected_tenant_id)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t3_06_project_and_expected_tenant_isolation() -> None:
    env = _build_environment()
    other_project = uuid.uuid4()
    user_project = uuid.uuid4()
    env.store.pipelines[env.pipeline.id].project_id = other_project

    scoped_maker = UserContext(
        user_id=env.users["maker"].user_id,
        tenant_id=env.tenant_id,
        username="maker",
        roles={RoleEnum.MAKER},
        project_id=user_project,
    )
    with pytest.raises(HTTPException) as exc_info:
        await env.preparation_service.prepare(
            env.store,
            user=scoped_maker,
            pipeline_version_id=env.version.id,
        )
    assert exc_info.value.status_code == 404

    # PDP._scan_cross_tenant 要求源/目标 tenant_id 均非空且等于 expected_tenant_id
    pdp = PolicyDecisionPoint()
    ds_no_tenant = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=None,
        environment=EnvironmentEnum.DEV,
        sensitivity_level=SensitivityLevelEnum.L1_PUBLIC,
    )
    ds_ok = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=env.tenant_id,
        environment=EnvironmentEnum.DEV,
        sensitivity_level=SensitivityLevelEnum.L1_PUBLIC,
    )
    decision = pdp.evaluate(
        env.version,
        ds_no_tenant,
        ds_ok,
        expected_tenant_id=env.tenant_id,
    )
    assert decision.blocked is True


# ---------------------------------------------------------------------------
# T4-03: 跨进程 Redis 控制键 + Swap 前状态重查阻断
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t4_03_abort_sets_redis_control_key_and_blocks_swap(tmp_path: Path) -> None:
    wide_source = tmp_path / "t403_src.db"
    wide_target = tmp_path / "t403_tgt.db"
    _seed_wide_source(wide_source)
    _seed_wide_target(wide_target)
    env = await build_harness_env(
        plan=_wide_plan(),
        quality=_wide_quality(),
        supervision=_wide_supervision(),
        source_profiles=_wide_source_profiles(),
        target_profile=_wide_target_profile(),
        approx_rows_by_table={"orders": 120, "users": 100},
    )
    redis = _FakeRedis()
    context = build_worker_context(
        env,
        connection_factory=_connection_factory(env, wide_source, wide_target),
        batch_size=50,
    )
    context = WorkerContext(
        store=context.store,
        verifier=context.verifier,
        ledger=context.ledger,
        secret_provider=context.secret_provider,
        connection_factory=context.connection_factory,
        client=context.client,
        batch_size=context.batch_size,
        metrics_sink=context.metrics_sink,
        control_redis=redis,
        replay_guard=context.replay_guard,
    )
    commit = await prepare_approve_commit(env)
    run_id = commit.execution_run_id
    token = next(iter(env.store.outbox.values())).payload_json["capability_token_str"]

    # 人工中断写入 Redis 控制键
    await abort_execution_workflow(
        run_id,
        operator_id=env.users["operator"].user_id,
        tenant_id=env.tenant_id,
        reason="紧急停止",
        context=context,
    )
    assert await redis.get(f"etl:run:{run_id}:control") == "abort"

    # 即使将 DB 状态强行改回 QUEUED 模拟竞态窗口，Worker 在 on_metrics / Swap 前仍会检查控制键并终止
    env.store.execution_runs[run_id].status = ExecutionStatusEnum.QUEUED
    outcome = await execute_pipeline_workflow(run_id, token, context=context)
    assert outcome.swap_executed is False


# ---------------------------------------------------------------------------
# T4-04: STARTING 之后异常处理 + Rollback 异常回退状态
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t4_04_starting_failure_and_rollback_revert(tmp_path: Path) -> None:
    wide_source = tmp_path / "t404_src.db"
    wide_target = tmp_path / "t404_tgt.db"
    _seed_wide_source(wide_source)
    _seed_wide_target(wide_target)
    env = await build_harness_env(
        plan=_wide_plan(),
        quality=_wide_quality(),
        supervision=_wide_supervision(),
        source_profiles=_wide_source_profiles(),
        target_profile=_wide_target_profile(),
        approx_rows_by_table={"orders": 120, "users": 100},
    )

    def _broken_factory(_ds: Any) -> Any:
        raise RuntimeError("password=secret123 connection refused")

    context = build_worker_context(
        env,
        connection_factory=_broken_factory,
    )
    commit = await prepare_approve_commit(env)
    run_id = commit.execution_run_id
    token = next(iter(env.store.outbox.values())).payload_json["capability_token_str"]

    outcome = await execute_pipeline_workflow(run_id, token, context=context)
    assert outcome.status is ExecutionStatusEnum.FAILED_ENGINE
    assert env.store.execution_runs[run_id].status is ExecutionStatusEnum.FAILED_ENGINE
    assert "secret123" not in (outcome.error or "")

    # 回滚阶段失败必须回退到原可回滚状态并记录脱敏日志
    rb_token, _jti = await env.tool_broker.issue_rollback_capability(
        env.store,
        preparation_id=commit.preparation_id,
        execution_run_id=run_id,
        operator_context=env.users["operator"],
        artifact_sha256=env.version.version_sha256,
        scope={
            "target_table": _wide_plan().target_table,
            "shadow_table": _wide_plan().shadow_table,
            "error_table": _wide_plan().error_table,
            "execution_run_id": str(run_id),
        },
    )
    with pytest.raises(RuntimeError):
        await rollback_execution_workflow(
            run_id,
            env.users["operator"].user_id,
            rb_token,
            context=context,
        )
    assert env.store.execution_runs[run_id].status is ExecutionStatusEnum.FAILED_ENGINE
    assert env.store.execution_runs[run_id].log_tail[-1]["level"] == "ERROR"
    assert "secret123" not in env.store.execution_runs[run_id].log_tail[-1]["message"]


# ---------------------------------------------------------------------------
# T4-05: 统一凭据脱敏 + 禁用 extra_params 明文口令 + HOCON 严格转义
# ---------------------------------------------------------------------------
def test_t4_05_redaction_no_extra_password_and_hocon_escape() -> None:
    msg = (
        "connect failed postgresql://admin:S3cr3tPass!@db:5432/prod "
        "ref=secret://vault/prod/db header='Bearer tok_abcdef123456'"
    )
    sanitized_worker = _sanitize_error(RuntimeError(msg))
    sanitized_rca = _redact_engine_error(msg) or ""
    for text in (sanitized_worker, sanitized_rca):
        assert "S3cr3tPass!" not in text
        assert "secret://vault/prod/db" not in text
        assert "tok_abcdef123456" not in text

    # HOCON 替换值中的反斜杠、双引号、换行符必须严格转义
    hocon = 'password = "${SECRET_SOURCE_PASSWORD}"'
    materialized = materialize_hocon_secrets(
        hocon,
        {"SECRET_SOURCE_PASSWORD": 'a\\b"c\nd'},
    )
    assert materialized == 'password = "a\\\\b\\"c\\nd"'

    # build_datasource_connection_factory 禁用 extra_params['password'] 明文旁路
    factory = build_datasource_connection_factory(Settings())
    ds = SimpleNamespace(
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        host="db.internal",
        port=5432,
        database_name="analytics",
        username="etl",
        extra_params={"password": "plaintext_bypass_password"},
    )
    conn = factory(ds, password="mem_password")
    assert "mem_password" in conn._dsn  # type: ignore[attr-defined]
    assert "plaintext_bypass_password" not in conn._dsn  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# T4-06: PG schema 前缀+双表锁、Doris 反引号、APPEND 跳过原子 Swap
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t4_06_pg_schema_doris_backticks_and_append_skips_swap(tmp_path: Path) -> None:
    # 1) PG Swap SQL 保留 schema 前缀并同时锁定正式表与影子表
    pg_conn = SimpleNamespace(
        dialect="postgresql",
        stream=AsyncMock(),
        execute=AsyncMock(),
        execute_many=AsyncMock(),
        execute_transaction=AsyncMock(),
    )
    pg_exec = AtomicSwapExecutor(pg_conn)
    stmts = pg_exec._postgresql_swap_statements("analytics.orders", "analytics.orders__shadow")
    lock_stmt = next(s for s in stmts if s.startswith("LOCK TABLE"))
    assert '"analytics"."orders"' in lock_stmt and '"analytics"."orders__shadow"' in lock_stmt
    backup_rename = stmts[-2]
    assert '"analytics"."orders__swap_' in backup_rename

    # 2) Doris 使用反引号引用标识符
    doris_conn = SimpleNamespace(
        dialect="doris",
        stream=AsyncMock(),
        execute=AsyncMock(return_value=0),
        execute_many=AsyncMock(),
        execute_transaction=AsyncMock(),
        table_exists=AsyncMock(return_value=True),
        column_names=AsyncMock(return_value=["id"]),
        count_rows=AsyncMock(return_value=10),
    )
    doris_exec = AtomicSwapExecutor(doris_conn)
    await doris_exec.execute_atomic_swap("ods.orders", "ods.orders__shadow")
    doris_sql = doris_conn.execute.call_args[0][0]
    assert "`ods`.`orders`" in doris_sql and "`ods`.`orders__shadow`" in doris_sql

    # 3) APPEND 模式不触发原子 Swap
    wide_source = tmp_path / "t406_src.db"
    wide_target = tmp_path / "t406_tgt.db"
    _seed_wide_source(wide_source)
    _seed_wide_target(wide_target)
    append_plan = _wide_plan().model_copy(update={"write_mode": "APPEND"})
    env = await build_harness_env(
        plan=append_plan,
        quality=_wide_quality(),
        supervision=_wide_supervision(),
        source_profiles=_wide_source_profiles(),
        target_profile=_wide_target_profile(),
        approx_rows_by_table={"orders": 120, "users": 100},
    )
    context = build_worker_context(
        env,
        connection_factory=_connection_factory(env, wide_source, wide_target),
    )
    commit = await prepare_approve_commit(env)
    run_id = commit.execution_run_id
    token = next(iter(env.store.outbox.values())).payload_json["capability_token_str"]

    outcome = await execute_pipeline_workflow(run_id, token, context=context)
    assert outcome.status is ExecutionStatusEnum.SUCCEEDED
    assert outcome.swap_executed is False
    assert env.store.quality_reports[run_id].swap_executed is False
