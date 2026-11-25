"""Wave 1 Track 4 回归测试：T4-01、T3-01 与 X-02。

覆盖：
- T4-01：ZETA_REST CANCELED / NOT_RUNNING->finished-jobs / Swap 前门禁；
- T3-01：Worker 端 ReplayGuard 原子认领与防重放；
- X-02：受管回滚收口至 ToolBroker.issue_rollback_capability + execution_run_id 绑定 + ReplayGuard。
"""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1.executions import (
    TableRowCounts,
    execution_table_row_counter,
    get_execution_store,
    get_worker_context,
)
from app.api.v1.executions import router as executions_router
from app.core.security import UserContext, get_current_user
from app.harness.capability_issuer import (
    HARNESS_TOOL_ROLLBACK,
    HARNESS_TOOL_SEATUNNEL,
    CapabilityClaimMismatchError,
    CapabilityExpiredError,
)
from app.harness.outbox_service import DISPATCH_SEATUNNEL_JOB, OUTBOX_AGGREGATE_EXECUTION_RUN
from app.harness.tool_broker import (
    SECURITY_REPLAY_BLOCKED,
    CapabilityReplayAttackError,
    ReplayGuard,
    ReplayGuardUnavailableError,
    ToolBroker,
    get_redis_client,
    get_tool_broker,
)
from app.models.enums import (
    CapabilityTokenStatusEnum,
    ExecutionStatusEnum,
)
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
)
from app.worker.seatunnel_client import (
    BatchMetricsSnapshot,
    ExecutionMode,
    JobExecutionResult,
    JobExecutionStatus,
    SeaTunnelJobCanceledError,
    SeaTunnelJobFailedError,
    SeaTunnelZetaClient,
    SqliteStreamingConnection,
)
from app.worker.tasks import (
    MANAGED_ROLLBACK_COMPLETED,
    ROLLBACK_CAPABILITY_ISSUED,
    WorkerContext,
    execute_pipeline_workflow,
    rollback_execution_workflow,
)
from support_fakes import (
    ExecutionRunRecord,
    build_harness_env,
    create_sqlite_database,
    fetch_sqlite_rows,
    insert_sqlite_rows,
    sqlite_table_count,
)


@pytest.fixture()
def workdir() -> Iterator[Path]:
    base = Path(__file__).resolve().parent / ".w1_track4_tmp"
    base.mkdir(parents=True, exist_ok=True)
    path = base / uuid.uuid4().hex
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
        try:
            base.rmdir()
        except OSError:
            pass


def _small_plan(target: str = "orders_clean") -> EtlPlan:
    return EtlPlan(
        source_tables=["orders_raw"],
        field_mappings=[
            FieldMapping(
                source_table="orders_raw",
                source_column="id",
                target_column="id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders_raw",
                source_column="amount",
                target_column="amount",
                json_value_kind="NUMBER",
            ),
        ],
        target_table=target,
        shadow_table=f"{target}__shadow",
        error_table=f"{target}_err",
        primary_keys=["id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _small_quality(max_rejection_rate: float = 0.20) -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="POSITIVE_AMOUNT",
                column="amount",
                sql_predicate="amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="金额必须非负",
            )
        ],
        max_rejection_rate=max_rejection_rate,
    )


def _small_supervision(max_rejection_rate: float = 0.20) -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_read_rows=1000,
        max_write_bytes=10_000_000,
        max_execution_seconds=60,
        max_amplification_ratio=3.0,
        max_rejection_rate=max_rejection_rate,
    )


def _small_profiles(target: str = "orders_clean") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    src = [
        {
            "table_name": "orders_raw",
            "columns": [
                {"name": "id", "data_type": "BIGINT", "nullable": False},
                {"name": "amount", "data_type": "DECIMAL(18,2)", "nullable": False},
            ],
            "primary_keys": ["id"],
        }
    ]
    tgt = {
        "table_name": target,
        "columns": [
            {"name": "id", "data_type": "BIGINT", "nullable": False},
            {"name": "amount", "data_type": "DECIMAL(18,2)", "nullable": False},
        ],
        "primary_keys": ["id"],
    }
    return src, tgt


def _seed_small_dbs(
    workdir: Path,
    *,
    rows: list[tuple[int, float]],
    target: str = "orders_clean",
    suffix: str = "",
) -> tuple[Path, Path]:
    src = workdir / f"src{suffix}.db"
    tgt = workdir / f"tgt{suffix}.db"
    create_sqlite_database(
        src,
        ["CREATE TABLE orders_raw (id INTEGER PRIMARY KEY, amount REAL NOT NULL)"],
    )
    insert_sqlite_rows(src, "INSERT INTO orders_raw VALUES (?, ?)", rows)
    create_sqlite_database(
        tgt,
        [
            f"CREATE TABLE {target} (id INTEGER PRIMARY KEY, amount REAL NOT NULL)",
            f"INSERT INTO {target} VALUES (999, 88.0)",  # noqa: S608
            f"CREATE TABLE {target}__shadow (id INTEGER PRIMARY KEY, amount REAL NOT NULL)",
        ],
    )
    return src, tgt


def _conn_factory(env: Any, src_path: Path, tgt_path: Path) -> Any:
    def factory(datasource: Any) -> Any:
        if datasource.id == env.source_ds.id:
            return SqliteStreamingConnection(src_path, read_only=True)
        return SqliteStreamingConnection(tgt_path)

    return factory


async def _prepare_and_issue_contract_c_execution(
    env: Any,
    *,
    expired: bool = False,
) -> tuple[uuid.UUID, str, str]:
    """按 Wave 0 Contract C 构造 `ISSUED` 状态的执行令牌与 `QUEUED` 运行实例。"""
    plan = env.plan
    prep = await env.preparation_service.prepare(
        env.store,
        user=env.users["maker"],
        pipeline_version_id=env.version.id,
    )
    scope = {
        "source_ds_id": str(env.source_ds.id),
        "target_ds_id": str(env.target_ds.id),
        "target_table": plan.target_table,
        "shadow_table": plan.shadow_table,
        "error_table": plan.error_table,
    }
    issued_at = datetime.now(UTC) - timedelta(seconds=600) if expired else datetime.now(UTC)
    issued = await env.issuer.issue(
        env.store,
        tenant_id=env.tenant_id,
        operator_id=env.users["operator"].user_id,
        tool=HARNESS_TOOL_SEATUNNEL,
        environment="PROD",
        preparation_id=prep.id,
        preparation_fingerprint=prep.preparation_fingerprint,
        artifact_sha256=env.version.version_sha256,
        scope=scope,
        issued_at=issued_at,
    )
    run_id = uuid.uuid4()
    run = ExecutionRunRecord(
        id=run_id,
        tenant_id=env.tenant_id,
        pipeline_version_id=env.version.id,
        preparation_id=prep.id,
        capability_jti=issued.jti,
        operator_id=env.users["operator"].user_id,
        status=ExecutionStatusEnum.QUEUED,
    )
    await env.store.add_execution_run(run)
    await env.outbox_service.enqueue(
        env.store,
        tenant_id=env.tenant_id,
        aggregate_type=OUTBOX_AGGREGATE_EXECUTION_RUN,
        aggregate_id=str(run_id),
        event_type=DISPATCH_SEATUNNEL_JOB,
        payload={
            "run_id": str(run_id),
            "capability_jti": issued.jti,
            "capability_token_str": issued.token,
        },
    )
    await env.store.commit()
    return run_id, issued.token, issued.jti


class _SpyReplayGuard(ReplayGuard):
    """记录 Worker 调用 `ReplayGuard.consume_once` 的精确参数。"""

    def __init__(self, *, redis_ttl_seconds: int = 600) -> None:
        super().__init__(redis_ttl_seconds=redis_ttl_seconds)
        self.calls: list[dict[str, Any]] = []

    async def consume_once(
        self,
        db: Any,
        redis: Any,
        *,
        jti: str,
        run_id: uuid.UUID | None = None,
        now: datetime | None = None,
    ) -> int:
        self.calls.append({"db": db, "redis": redis, "jti": jti, "run_id": run_id})
        return await super().consume_once(db, redis, jti=jti, run_id=run_id, now=now)


class _ContractCToolBroker(ToolBroker):
    """实现 Contract C `issue_rollback_capability` 契约的 ToolBroker（仅签发 ISSUED）。"""

    def __init__(self, base: ToolBroker) -> None:
        super().__init__(
            issuer=base.issuer,
            verifier=base.verifier,
            ledger=base.ledger,
            replay_guard=base.replay_guard,
            outbox=base.outbox,
        )
        self.rollback_issue_calls: list[dict[str, Any]] = []

    async def issue_rollback_capability(
        self,
        db: Any,
        *,
        preparation_id: uuid.UUID,
        execution_run_id: uuid.UUID,
        operator_context: UserContext,
        artifact_sha256: str,
        scope: dict[str, Any],
    ) -> tuple[str, str]:
        self.rollback_issue_calls.append(
            {
                "preparation_id": preparation_id,
                "execution_run_id": execution_run_id,
                "operator_context": operator_context,
                "artifact_sha256": artifact_sha256,
                "scope": dict(scope),
            }
        )
        preparation = await db.get_preparation(preparation_id)
        prep_scope = dict(getattr(preparation, "resource_scope_json", {}) or {})
        environment = str(prep_scope.get("_environment") or "PROD")
        merged_scope = dict(scope)
        merged_scope.setdefault("execution_run_id", str(execution_run_id))
        issued = await self.issuer.issue(
            db,
            tenant_id=operator_context.tenant_id,
            operator_id=operator_context.user_id,
            tool=HARNESS_TOOL_ROLLBACK,
            environment=environment,
            preparation_id=preparation_id,
            preparation_fingerprint=str(preparation.preparation_fingerprint),
            artifact_sha256=artifact_sha256,
            scope=merged_scope,
        )
        await self.ledger.append_event(
            db,
            operator_context.tenant_id,
            operator_context.user_id,
            ROLLBACK_CAPABILITY_ISSUED,
            artifact_sha256,
            {
                "execution_run_id": str(execution_run_id),
                "capability_jti": issued.jti,
                "tool": HARNESS_TOOL_ROLLBACK,
                "operator_id": str(operator_context.user_id),
                "artifact_sha256": artifact_sha256,
            },
        )
        await db.commit()
        return issued.token, issued.jti


# ===========================================================================
# T4-01: ZETA_REST CANCELED / NOT_RUNNING->finished-jobs / pre-Swap guard
# ===========================================================================
async def test_t4_01_zeta_rest_canceled_raises_and_never_returns_result() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/overview":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-canceled-1"})
        if request.url.path == "/job-info/job-canceled-1":
            return httpx.Response(
                200,
                json={"jobStatus": "CANCELED", "readRowCount": 50, "writeRowCount": 20},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            mode=ExecutionMode.ZETA_REST,
            http_client=hc,
            poll_interval=0.0,
        )
        with pytest.raises(SeaTunnelJobCanceledError):
            await client.execute(
                plan=_small_plan(),
                quality=_small_quality(),
                hocon_text='env { job.mode = "BATCH" }\n',
            )
        assert client.job_status("job-canceled-1") is JobExecutionStatus.CANCELED
        await client.aclose()


async def test_t4_01_zeta_rest_not_running_verifies_finished_jobs_across_outcomes() -> None:
    # 1) V2 /finished-jobs 确认 FINISHED -> 返回 FINISHED 及真实指标
    def v2_finished(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/overview":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-v2-done"})
        if request.url.path in {
            "/job-info/job-v2-done",
            "/hazelcast/rest/maps/running-job/job-v2-done",
        }:
            return httpx.Response(404)
        if request.url.path == "/finished-jobs":
            return httpx.Response(
                200,
                json=[
                    {"jobId": "other-job", "jobStatus": "FAILED"},
                    {
                        "jobId": "job-v2-done",
                        "jobStatus": "FINISHED",
                        "readRowCount": 100,
                        "writeRowCount": 95,
                        "errorRowCount": 5,
                        "writeBytes": 4096,
                    },
                ],
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(v2_finished)) as hc:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            mode=ExecutionMode.ZETA_REST,
            http_client=hc,
            poll_interval=0.0,
        )
        res = await client.execute(
            plan=_small_plan(),
            quality=_small_quality(),
            hocon_text='env { job.mode = "BATCH" }\n',
        )
        assert res.status is JobExecutionStatus.FINISHED
        assert res.metrics.read_rows == 100
        assert res.metrics.valid_write_rows == 95
        assert res.metrics.error_redirect_rows == 5
        await client.aclose()

    # 2) V1 fallback /hazelcast/rest/maps/finished-jobs 确认 FINISHED
    def v1_finished(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/overview":
            return httpx.Response(404)
        if request.url.path == "/hazelcast/rest/maps/system-monitoring-information":
            return httpx.Response(200, json={"clusterState": "RUNNING"})
        if request.url.path == "/hazelcast/rest/maps/submit-job":
            return httpx.Response(200, json={"jobId": "job-v1-done"})
        if request.url.path in {
            "/hazelcast/rest/maps/running-job/job-v1-done",
            "/job-info/job-v1-done",
        }:
            return httpx.Response(404)
        if request.url.path == "/hazelcast/rest/maps/finished-jobs":
            return httpx.Response(
                200,
                json={
                    "finishedJobs": [
                        {
                            "jobId": "job-v1-done",
                            "jobStatus": "FINISHED",
                            "readRowCount": 20,
                            "writeRowCount": 20,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(v1_finished)) as hc:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            mode=ExecutionMode.ZETA_REST,
            http_client=hc,
            poll_interval=0.0,
        )
        res = await client.execute(
            plan=_small_plan(),
            quality=_small_quality(),
            hocon_text='env { job.mode = "BATCH" }\n',
        )
        assert res.status is JobExecutionStatus.FINISHED
        assert res.metrics.read_rows == 20
        await client.aclose()

    # 3) NOT_RUNNING + finished-jobs 返回 CANCELED -> SeaTunnelJobCanceledError
    def finished_canceled(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/overview":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-fin-cancel"})
        if request.url.path == "/finished-jobs":
            return httpx.Response(200, json=[{"jobId": "job-fin-cancel", "jobStatus": "CANCELED"}])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(finished_canceled)) as hc:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            mode=ExecutionMode.ZETA_REST,
            http_client=hc,
            poll_interval=0.0,
        )
        with pytest.raises(SeaTunnelJobCanceledError):
            await client.execute(
                plan=_small_plan(),
                quality=_small_quality(),
                hocon_text='env { job.mode = "BATCH" }\n',
            )
        await client.aclose()

    # 4) NOT_RUNNING + finished-jobs 返回 FAILED / 缺失 / HTTP 500 -> SeaTunnelJobFailedError
    for mode_case in ("failed", "missing", "404", "500"):

        def make_handler(case: str) -> Any:
            def _h(request: httpx.Request) -> httpx.Response:
                if request.url.path == "/overview":
                    return httpx.Response(200, json={"status": "ok"})
                if request.url.path == "/submit-job":
                    return httpx.Response(200, json={"jobId": f"job-{case}"})
                if request.url.path == "/finished-jobs":
                    if case == "failed":
                        return httpx.Response(
                            200, json=[{"jobId": "job-failed", "jobStatus": "FAILED"}]
                        )
                    if case == "missing":
                        return httpx.Response(200, json=[])
                    if case == "404":
                        return httpx.Response(404)
                    return httpx.Response(500)
                return httpx.Response(404)

            return _h

        async with httpx.AsyncClient(transport=httpx.MockTransport(make_handler(mode_case))) as hc:
            client = SeaTunnelZetaClient(
                zeta_rest_url="http://zeta:5801",
                mode=ExecutionMode.ZETA_REST,
                http_client=hc,
                poll_interval=0.0,
            )
            with pytest.raises(SeaTunnelJobFailedError):
                await client.execute(
                    plan=_small_plan(),
                    quality=_small_quality(),
                    hocon_text='env { job.mode = "BATCH" }\n',
                )
            await client.aclose()


async def test_t4_01_execute_pipeline_pre_swap_guard_blocks_non_finished_and_high_rejection(
    workdir: Path,
) -> None:
    src_p, tgt_p = _small_profiles()

    # A) ZETA_REST 返回 CANCELED -> execute_pipeline_workflow 落 FAILED_ENGINE，严禁 Swap
    src_a, tgt_a = _seed_small_dbs(workdir, rows=[(1, 10.0)], suffix="_a")
    env_a = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(),
        supervision=_small_supervision(),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    run_id_a, token_a, _ = await _prepare_and_issue_contract_c_execution(env_a)

    def cancel_transport(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/overview":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-cancel-wf"})
        if request.url.path == "/job-info/job-cancel-wf":
            return httpx.Response(
                200,
                json={"jobStatus": "CANCELED", "readRowCount": 1, "writeRowCount": 1},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(cancel_transport)) as hc:
        ctx_a = WorkerContext(
            store=env_a.store,
            verifier=env_a.verifier,
            ledger=env_a.ledger,
            secret_provider=env_a.secret_provider,
            connection_factory=_conn_factory(env_a, src_a, tgt_a),
            client=SeaTunnelZetaClient(
                zeta_rest_url="http://zeta:5801",
                mode=ExecutionMode.ZETA_REST,
                http_client=hc,
                poll_interval=0.0,
            ),
            control_redis=env_a.redis,
            replay_guard=env_a.replay_guard,
        )
        outcome_a = await execute_pipeline_workflow(run_id_a, token_a, context=ctx_a)
        assert outcome_a.status is ExecutionStatusEnum.FAILED_ENGINE
        assert outcome_a.swap_executed is False
        assert fetch_sqlite_rows(tgt_a, "SELECT id FROM orders_clean") == [{"id": 999}]

    # B) client.execute 返回非 FINISHED JobExecutionResult -> pre-Swap guard 拦截，不 Swap
    src_b, tgt_b = _seed_small_dbs(workdir, rows=[(1, 10.0)], suffix="_b")
    env_b = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(),
        supervision=_small_supervision(),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    run_id_b, token_b, _ = await _prepare_and_issue_contract_c_execution(env_b)

    class _NonFinishedClient(SeaTunnelZetaClient):
        async def execute(self, **_kwargs: Any) -> JobExecutionResult:
            return JobExecutionResult(
                job_id="job-fake-canceled",
                mode=ExecutionMode.ZETA_REST,
                status=JobExecutionStatus.CANCELED,
                metrics=BatchMetricsSnapshot(
                    read_rows=10,
                    valid_write_rows=10,
                    error_redirect_rows=0,
                    write_bytes=128,
                    elapsed_seconds=0.1,
                    rejection_rate=0.0,
                    amplification_ratio=1.0,
                ),
                shadow_table="orders_clean__shadow",
                error_table="orders_clean_err",
            )

    ctx_b = WorkerContext(
        store=env_b.store,
        verifier=env_b.verifier,
        ledger=env_b.ledger,
        secret_provider=env_b.secret_provider,
        connection_factory=_conn_factory(env_b, src_b, tgt_b),
        client=_NonFinishedClient(mode=ExecutionMode.EMBEDDED),
        control_redis=env_b.redis,
        replay_guard=env_b.replay_guard,
    )
    outcome_b = await execute_pipeline_workflow(run_id_b, token_b, context=ctx_b)
    assert outcome_b.status is ExecutionStatusEnum.FAILED_ENGINE
    assert outcome_b.swap_executed is False
    assert fetch_sqlite_rows(tgt_b, "SELECT id FROM orders_clean") == [{"id": 999}]

    # C) 小样本（4 行中 2 行错误 = 50% > 20%）绕过流式阈值 -> Swap 前终态拒绝率复核拦截
    src_c, tgt_c = _seed_small_dbs(
        workdir,
        rows=[(1, 10.0), (2, -5.0), (3, -8.0), (4, 25.0)],
        suffix="_c",
    )
    env_c = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(max_rejection_rate=0.20),
        supervision=_small_supervision(max_rejection_rate=0.20),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    run_id_c, token_c, _ = await _prepare_and_issue_contract_c_execution(env_c)
    ctx_c = WorkerContext(
        store=env_c.store,
        verifier=env_c.verifier,
        ledger=env_c.ledger,
        secret_provider=env_c.secret_provider,
        connection_factory=_conn_factory(env_c, src_c, tgt_c),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        control_redis=env_c.redis,
        replay_guard=env_c.replay_guard,
    )
    outcome_c = await execute_pipeline_workflow(run_id_c, token_c, context=ctx_c)
    assert outcome_c.status is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    assert outcome_c.swap_executed is False
    assert env_c.store.quality_reports[run_id_c].swap_executed is False
    assert fetch_sqlite_rows(tgt_c, "SELECT id FROM orders_clean") == [{"id": 999}]


# ===========================================================================
# T3-01: Worker 端 ReplayGuard 原子核销与防重放
# ===========================================================================
async def test_t3_01_worker_atomic_claim_consumes_issued_token_and_blocks_replay(
    workdir: Path,
) -> None:
    src_p, tgt_p = _small_profiles()
    src_1, tgt_1 = _seed_small_dbs(workdir, rows=[(1, 10.0), (2, 20.0)], suffix="_t3_ok")
    env = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(),
        supervision=_small_supervision(),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    run_id, token_str, jti = await _prepare_and_issue_contract_c_execution(env)
    assert env.store.tokens[jti].status is CapabilityTokenStatusEnum.ISSUED
    assert env.replay_guard.key_for(jti) not in env.redis.store

    spy_guard = _SpyReplayGuard(redis_ttl_seconds=600)
    ctx = WorkerContext(
        store=env.store,
        verifier=env.verifier,
        ledger=env.ledger,
        secret_provider=env.secret_provider,
        connection_factory=_conn_factory(env, src_1, tgt_1),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        control_redis=env.redis,
        replay_guard=spy_guard,
    )
    outcome = await execute_pipeline_workflow(run_id, token_str, context=ctx)
    assert outcome.status is ExecutionStatusEnum.SUCCEEDED
    assert outcome.swap_executed is True
    assert len(spy_guard.calls) == 1
    assert spy_guard.calls[0]["jti"] == jti
    assert spy_guard.calls[0]["run_id"] == run_id
    assert spy_guard.calls[0]["redis"] is env.redis
    assert env.store.tokens[jti].status is CapabilityTokenStatusEnum.CONSUMED
    assert env.store.tokens[jti].consumed_by_run_id == run_id
    assert env.redis.store[env.replay_guard.key_for(jti)] == "CONSUMED"

    # 重放攻击：即使构造新的 QUEUED run 绑定同一 jti，也被 ReplayGuard 拦截并失败关闭
    src_r, tgt_r = _seed_small_dbs(workdir, rows=[(1, 10.0)], suffix="_t3_replay")
    replay_run_id = uuid.uuid4()
    prep_id = env.store.execution_runs[run_id].preparation_id
    await env.store.add_execution_run(
        ExecutionRunRecord(
            id=replay_run_id,
            tenant_id=env.tenant_id,
            pipeline_version_id=env.version.id,
            preparation_id=prep_id,
            capability_jti=jti,
            operator_id=env.users["operator"].user_id,
            status=ExecutionStatusEnum.QUEUED,
        )
    )
    ctx_replay = WorkerContext(
        store=env.store,
        verifier=env.verifier,
        ledger=env.ledger,
        secret_provider=env.secret_provider,
        connection_factory=_conn_factory(env, src_r, tgt_r),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        control_redis=env.redis,
        replay_guard=env.replay_guard,
    )
    with pytest.raises(CapabilityReplayAttackError):
        await execute_pipeline_workflow(replay_run_id, token_str, context=ctx_replay)
    assert env.store.execution_runs[replay_run_id].status is ExecutionStatusEnum.FAILED_ENGINE
    assert env.store.ledger[-1].event_type == SECURITY_REPLAY_BLOCKED
    assert fetch_sqlite_rows(tgt_r, "SELECT id FROM orders_clean") == [{"id": 999}]

    # 过期令牌：失败关闭为 FAILED_ENGINE，零副作用
    src_e, tgt_e = _seed_small_dbs(workdir, rows=[(1, 10.0)], suffix="_t3_expired")
    env_exp = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(),
        supervision=_small_supervision(),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    exp_run_id, exp_token, _ = await _prepare_and_issue_contract_c_execution(env_exp, expired=True)
    ctx_exp = WorkerContext(
        store=env_exp.store,
        verifier=env_exp.verifier,
        ledger=env_exp.ledger,
        secret_provider=env_exp.secret_provider,
        connection_factory=_conn_factory(env_exp, src_e, tgt_e),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        control_redis=env_exp.redis,
        replay_guard=env_exp.replay_guard,
    )
    with pytest.raises(CapabilityExpiredError):
        await execute_pipeline_workflow(exp_run_id, exp_token, context=ctx_exp)
    assert env_exp.store.execution_runs[exp_run_id].status is ExecutionStatusEnum.FAILED_ENGINE
    assert fetch_sqlite_rows(tgt_e, "SELECT id FROM orders_clean") == [{"id": 999}]

    # 缺失 Redis：失败关闭 ReplayGuardUnavailableError (503)
    src_n, tgt_n = _seed_small_dbs(workdir, rows=[(1, 10.0)], suffix="_t3_noredis")
    env_no_redis = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(),
        supervision=_small_supervision(),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    nr_run_id, nr_token, nr_jti = await _prepare_and_issue_contract_c_execution(env_no_redis)
    ctx_no_redis = WorkerContext(
        store=env_no_redis.store,
        verifier=env_no_redis.verifier,
        ledger=env_no_redis.ledger,
        secret_provider=env_no_redis.secret_provider,
        connection_factory=_conn_factory(env_no_redis, src_n, tgt_n),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        control_redis=None,
        replay_guard=env_no_redis.replay_guard,
    )
    with pytest.raises(ReplayGuardUnavailableError):
        await execute_pipeline_workflow(nr_run_id, nr_token, context=ctx_no_redis)
    assert env_no_redis.store.tokens[nr_jti].status is CapabilityTokenStatusEnum.ISSUED
    assert fetch_sqlite_rows(tgt_n, "SELECT id FROM orders_clean") == [{"id": 999}]


# ===========================================================================
# X-02: 受管回滚收口至 ToolBroker.issue_rollback_capability + 绑定 + ReplayGuard
# ===========================================================================
async def test_x02_rollback_via_tool_broker_scope_binding_and_replay_guard(
    workdir: Path,
) -> None:
    src_p, tgt_p = _small_profiles()
    src_path, tgt_path = _seed_small_dbs(workdir, rows=[(1, 10.0)], suffix="_x02")
    env = await build_harness_env(
        plan=_small_plan(),
        quality=_small_quality(),
        supervision=_small_supervision(),
        source_profiles=src_p,
        target_profile=tgt_p,
    )
    contract_broker = _ContractCToolBroker(env.tool_broker)
    run_id_a, _, _ = await _prepare_and_issue_contract_c_execution(env)
    run_a = env.store.execution_runs[run_id_a]
    run_a.status = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    conn = SqliteStreamingConnection(tgt_path)
    await conn.execute("INSERT INTO orders_clean__shadow VALUES (1, 10.0)")
    await conn.close()
    assert sqlite_table_count(tgt_path, "orders_clean__shadow") == 1

    # 1) 跨 run_id 复用回滚令牌 -> CAPABILITY_TOKEN_CLAIM_MISMATCH (403)
    run_id_b = uuid.uuid4()
    await env.store.add_execution_run(
        ExecutionRunRecord(
            id=run_id_b,
            tenant_id=env.tenant_id,
            pipeline_version_id=env.version.id,
            preparation_id=run_a.preparation_id,
            capability_jti=f"cap_{uuid.uuid4()}",
            operator_id=env.users["operator"].user_id,
            status=ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
        )
    )
    tok_for_b, jti_b = await contract_broker.issue_rollback_capability(
        env.store,
        preparation_id=run_a.preparation_id,
        execution_run_id=run_id_b,
        operator_context=env.users["operator"],
        artifact_sha256=env.version.version_sha256,
        scope={
            "target_table": "orders_clean",
            "shadow_table": "orders_clean__shadow",
            "error_table": "orders_clean_err",
            "execution_run_id": str(run_id_b),
        },
    )
    assert env.store.tokens[jti_b].status is CapabilityTokenStatusEnum.ISSUED

    ctx = WorkerContext(
        store=env.store,
        verifier=env.verifier,
        ledger=env.ledger,
        secret_provider=env.secret_provider,
        connection_factory=_conn_factory(env, src_path, tgt_path),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
        control_redis=env.redis,
        replay_guard=env.replay_guard,
    )
    with pytest.raises(CapabilityClaimMismatchError):
        await rollback_execution_workflow(
            run_id_a,
            env.users["operator"].user_id,
            tok_for_b,
            context=ctx,
        )
    assert env.store.execution_runs[run_id_a].status is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    assert sqlite_table_count(tgt_path, "orders_clean__shadow") == 1
    assert env.store.tokens[jti_b].status is CapabilityTokenStatusEnum.ISSUED

    # 2) 回滚重放攻击 -> CapabilityReplayAttackError + SECURITY_REPLAY_BLOCKED
    tok_replay, jti_replay = await contract_broker.issue_rollback_capability(
        env.store,
        preparation_id=run_a.preparation_id,
        execution_run_id=run_id_a,
        operator_context=env.users["operator"],
        artifact_sha256=env.version.version_sha256,
        scope={
            "target_table": "orders_clean",
            "shadow_table": "orders_clean__shadow",
            "error_table": "orders_clean_err",
            "execution_run_id": str(run_id_a),
        },
    )
    await env.redis.set(env.replay_guard.key_for(jti_replay), "CONSUMED", nx=True, ex=600)
    with pytest.raises(CapabilityReplayAttackError):
        await rollback_execution_workflow(
            run_id_a,
            env.users["operator"].user_id,
            tok_replay,
            context=ctx,
        )
    assert env.store.execution_runs[run_id_a].status is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    assert env.store.ledger[-1].event_type == SECURITY_REPLAY_BLOCKED
    assert sqlite_table_count(tgt_path, "orders_clean__shadow") == 1

    # 3) 通过 executions API POST /{run_id}/rollback -> ToolBroker 签发 + ReplayGuard 核销
    app = FastAPI(title="x02-test")
    app.include_router(executions_router)
    app.dependency_overrides[get_current_user] = lambda: env.users["operator"]
    app.dependency_overrides[get_execution_store] = lambda: env.store
    app.dependency_overrides[get_worker_context] = lambda: ctx
    app.dependency_overrides[get_tool_broker] = lambda: contract_broker
    app.dependency_overrides[get_redis_client] = lambda: env.redis

    class _Counter:
        async def count_tables(self, **_kwargs: Any) -> TableRowCounts:
            return TableRowCounts(0, 0, 0)

    app.dependency_overrides[execution_table_row_counter] = lambda: _Counter()
    api_client = TestClient(app)

    calls_before = len(contract_broker.rollback_issue_calls)
    resp = api_client.post(f"/api/v1/executions/{run_id_a}/rollback", json={"reason": "清理脏影子"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert len(contract_broker.rollback_issue_calls) == calls_before + 1
    last_call = contract_broker.rollback_issue_calls[-1]
    assert last_call["execution_run_id"] == run_id_a
    assert last_call["scope"]["execution_run_id"] == str(run_id_a)
    issued_jti = body["capability_jti"]
    assert env.store.tokens[issued_jti].status is CapabilityTokenStatusEnum.CONSUMED
    assert env.store.tokens[issued_jti].consumed_by_run_id == run_id_a
    assert env.redis.store[env.replay_guard.key_for(issued_jti)] == "CONSUMED"
    assert body["run"]["status"] == "ROLLED_BACK"
    assert sqlite_table_count(tgt_path, "orders_clean__shadow") == 0
    assert fetch_sqlite_rows(tgt_path, "SELECT id FROM orders_clean") == [{"id": 999}]
    assert env.store.ledger[-1].event_type == MANAGED_ROLLBACK_COMPLETED
    ledger_chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    assert ledger_chain.is_valid is True
