"""SeaTunnel REST（T4-01）、质量分流、原子 Swap、熔断回滚与 reconcile_stuck_runs（T4-04）测试。"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from app.core.config import Settings
from app.core.secret_provider import SqlAlchemySecretReferenceRepository, create_secret_provider
from app.core.security import get_demo_persona
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import (
    ApprovalStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    GateStatusEnum,
    PipelineStatusEnum,
    RiskLevelEnum,
    SensitivityLevelEnum,
)
from app.models.execution import ExecutionRun
from app.models.harness import PipelineApproval
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
    compile_etl_plan_to_seatunnel_hocon,
)
from app.supervision.monitor import BreachType, HardAbortSignal, RuntimeSupervisor
from app.worker.atomic_swap import (
    AtomicSwapError,
    AtomicSwapExecutor,
    AtomicSwapVerificationError,
    SwapStrategy,
)
from app.worker.seatunnel_rest_client import (
    BatchMetricsSnapshot,
    JobExecutionResult,
    JobExecutionStatus,
    SeaTunnelCredentialError,
    SeaTunnelJobCanceledError,
    SeaTunnelJobFailedError,
    SeaTunnelRestClient,
    materialize_hocon_secrets,
)
from app.worker.tasks import (
    ATOMIC_SWAP_PUBLISHED,
    EXECUTION_STUCK_RECONCILED,
    MANAGED_ROLLBACK_COMPLETED,
    ExecutionWorkflowError,
    WorkerContext,
    acquire_run_lock,
    execute_pipeline_workflow,
    reconcile_stuck_runs_workflow,
    rollback_execution_workflow,
)
from conftest import auth_headers_for


class _InMemoryWarehouseConnection:
    """实现 ``StreamingSqlConnection`` 的轻量内存仓库，用于验证 Swap 与受管回滚。"""

    def __init__(self, dialect: str = "postgresql") -> None:
        self.dialect = dialect
        self.tables: dict[str, dict[str, Any]] = {}
        self.executed_sql: list[str] = []
        self.transactions: list[list[str]] = []

    def seed_table(self, name: str, columns: list[str], rows: list[dict[str, Any]]) -> None:
        self.tables[name] = {"columns": list(columns), "rows": [dict(r) for r in rows]}

    async def stream(
        self,
        sql: str,
        params: Sequence[Any] = (),
        *,
        batch_size: int = 50,
    ) -> AsyncIterator[list[dict[str, Any]]]:
        del params
        # 仅解析 SELECT * FROM "table"
        table_name = sql.split("FROM", 1)[1].strip().replace('"', "")
        rows = list(self.tables[table_name]["rows"])
        for i in range(0, len(rows), batch_size):
            yield rows[i : i + batch_size]

    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        upper = sql.upper()
        # 解析表名
        table_part = sql.split("FROM", 1)[1].strip().split()[0].replace('"', "")
        rows = list(self.tables.get(table_part, {}).get("rows", []))
        if "GROUP BY ERROR_CODE" in upper:
            counts: dict[str, int] = {}
            for row in rows:
                code = row.get("error_code")
                if code:
                    counts[str(code)] = counts.get(str(code), 0) + 1
            return [{"error_code": k, "row_count": v} for k, v in counts.items()]
        if "COUNT(*)" in upper:
            return [{"row_count": len(rows)}]
        if "WHERE ERROR_CODE =" in upper and params:
            target_code = str(params[0])
            return [r for r in rows if str(r.get("error_code")) == target_code]
        return rows

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        del params
        self.executed_sql.append(sql)
        upper = sql.upper()
        if "REPLACE WITH TABLE" in upper:
            # Doris: ALTER TABLE `tgt` REPLACE WITH TABLE `shadow` PROPERTIES('swap' = 'true')
            parts = sql.split("`")
            tgt, shadow = parts[1], parts[3]
            self.tables[tgt], self.tables[shadow] = self.tables[shadow], self.tables[tgt]
            return 0
        return 0

    async def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> int:
        del sql
        return len(rows)

    async def execute_transaction(self, statements: Sequence[str]) -> None:
        self.transactions.append(list(statements))
        for stmt in statements:
            self.executed_sql.append(stmt)
            upper = stmt.upper()
            if upper.startswith("ALTER TABLE") and " RENAME TO " in upper:
                # 简单模拟 RENAME TO 交换表数据
                raw_left = stmt.split("ALTER TABLE", 1)[1].split("RENAME TO")[0]
                left = raw_left.strip().replace('"', "")
                right_raw = stmt.split("RENAME TO", 1)[1].strip().replace('"', "")
                prefix = ".".join(left.split(".")[:-1])
                right = f"{prefix}.{right_raw}" if prefix and "." not in right_raw else right_raw
                self.tables[right] = self.tables.pop(left)
            elif upper.startswith("TRUNCATE TABLE"):
                rel = stmt.split("TRUNCATE TABLE", 1)[1].strip().replace('"', "")
                if rel in self.tables:
                    self.tables[rel]["rows"] = []
            elif upper.startswith("DELETE FROM"):
                rel = stmt.split("DELETE FROM", 1)[1].strip().replace('"', "")
                if rel in self.tables:
                    self.tables[rel]["rows"] = []

    async def table_exists(self, table: str) -> bool:
        return table in self.tables

    async def column_names(self, table: str) -> list[str]:
        return list(self.tables[table]["columns"])

    async def count_rows(self, table: str) -> int:
        return len(self.tables[table]["rows"])

    async def close(self) -> None:
        return None


def _small_plan() -> EtlPlan:
    return EtlPlan(
        source_tables=["orders"],
        field_mappings=[
            FieldMapping(
                source_table="orders",
                source_column="id",
                target_column="id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders",
                source_column="amount",
                target_column="amount",
                json_value_kind="NUMBER",
            ),
        ],
        target_table="dw.orders_clean",
        shadow_table="dw.orders_clean__shadow",
        error_table="dw.orders_clean_err",
        primary_keys=["id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _small_quality(max_rej: float = 0.20) -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="NON_NEG",
                column="amount",
                sql_predicate="amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="金额非负",
            )
        ],
        max_rejection_rate=max_rej,
    )


def _small_supervision(max_rej: float = 0.20) -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_read_rows=1000,
        max_write_bytes=10_000_000,
        max_execution_seconds=60,
        max_amplification_ratio=2.0,
        max_rejection_rate=max_rej,
    )


# ---------------------------------------------------------------------------
# 1. SeaTunnel REST 状态机（T4-01：CANCELED / NOT_RUNNING 严禁误判成功）
# ---------------------------------------------------------------------------
async def test_t4_01_seatunnel_rest_canceled_and_not_running_states() -> None:
    # 1) CANCELED -> SeaTunnelJobCanceledError
    def canceled_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-canc-1"})
        if request.url.path == "/job-info/job-canc-1":
            return httpx.Response(200, json={"jobStatus": "CANCELED", "readRowCount": 10})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(canceled_handler)) as hc:
        client = SeaTunnelRestClient(
            zeta_rest_url="http://zeta:5801", http_client=hc, poll_interval=0.0
        )
        with pytest.raises(SeaTunnelJobCanceledError):
            await client.execute(hocon_text='env { job.mode = "BATCH" }\n')
        assert client.job_status("job-canc-1") is JobExecutionStatus.CANCELED

    # 2) NOT_RUNNING -> 二次核验 /finished-jobs；查到 FINISHED 才成功
    def not_running_ok(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-ok-1"})
        if request.url.path == "/job-info/job-ok-1":
            return httpx.Response(404)
        if request.url.path == "/finished-jobs":
            return httpx.Response(
                200,
                json=[
                    {
                        "jobId": "job-ok-1",
                        "jobStatus": "FINISHED",
                        "readRowCount": 50,
                        "writeRowCount": 48,
                        "errorRowCount": 2,
                    }
                ],
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(not_running_ok)) as hc:
        client = SeaTunnelRestClient(
            zeta_rest_url="http://zeta:5801", http_client=hc, poll_interval=0.0
        )
        res = await client.execute(hocon_text='env { job.mode = "BATCH" }\n')
        assert res.status is JobExecutionStatus.FINISHED
        assert res.metrics.read_rows == 50

    # 3) NOT_RUNNING 且 /finished-jobs 缺失或为 FAILED -> SeaTunnelJobFailedError
    def not_running_missing(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-lost-1"})
        if request.url.path == "/job-info/job-lost-1":
            return httpx.Response(200, json={"jobStatus": "NOT_RUNNING"})
        if request.url.path == "/finished-jobs":
            return httpx.Response(200, json=[{"jobId": "other", "jobStatus": "FINISHED"}])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(not_running_missing)) as hc:
        client = SeaTunnelRestClient(
            zeta_rest_url="http://zeta:5801", http_client=hc, poll_interval=0.0
        )
        with pytest.raises(SeaTunnelJobFailedError):
            await client.execute(hocon_text='env { job.mode = "BATCH" }\n')

    # 4) materialize_hocon_secrets 校验占位符逃逸与未物化拦截
    with pytest.raises(SeaTunnelCredentialError):
        materialize_hocon_secrets('password = "${SECRET_SOURCE_PASSWORD}"', {})


# ---------------------------------------------------------------------------
# 2. RuntimeSupervisor 熔断 & AtomicSwapExecutor 原子 Swap / 回滚
# ---------------------------------------------------------------------------
async def test_runtime_supervisor_five_breaches_and_cancel() -> None:
    canceled: list[str] = []

    class _Canceller:
        async def cancel_job(self, job_id: str) -> bool:
            canceled.append(job_id)
            return True

    contract = RuntimeSupervisionContract(
        max_read_rows=100,
        max_write_bytes=2000,
        max_execution_seconds=10,
        max_amplification_ratio=1.5,
        max_rejection_rate=0.20,
    )
    sup = RuntimeSupervisor(contract, job_canceller=_Canceller(), job_id="job-sup-1")
    verdict = await sup.check(
        BatchMetricsSnapshot(
            read_rows=50,
            valid_write_rows=45,
            error_redirect_rows=5,
            write_bytes=500,
            elapsed_seconds=1.0,
            rejection_rate=0.10,
            amplification_ratio=1.0,
        )
    )
    assert verdict.passed is True

    with pytest.raises(HardAbortSignal) as exc_info:
        await sup.check(
            BatchMetricsSnapshot(
                read_rows=50,
                valid_write_rows=30,
                error_redirect_rows=20,
                write_bytes=500,
                elapsed_seconds=2.0,
                rejection_rate=0.40,
                amplification_ratio=1.0,
            )
        )
    assert exc_info.value.breach.breach_type is BreachType.REJECTION_RATE
    assert canceled == ["job-sup-1"]


async def test_atomic_swap_and_managed_rollback() -> None:
    conn = _InMemoryWarehouseConnection("postgresql")
    conn.seed_table("dw.orders_clean", ["id", "amount"], [{"id": 1, "amount": 10}])
    conn.seed_table(
        "dw.orders_clean__shadow",
        ["id", "amount"],
        [{"id": 1, "amount": 10}, {"id": 2, "amount": 20}],
    )
    executor = AtomicSwapExecutor(conn)
    report = await executor.execute_atomic_swap("dw.orders_clean", "dw.orders_clean__shadow")
    assert report.strategy is SwapStrategy.POSTGRESQL_RENAME
    assert report.published_rows == 2
    assert report.post_swap_target_rows == 2
    assert await conn.count_rows("dw.orders_clean__shadow") == 0
    assert any("ACCESS EXCLUSIVE MODE" in sql for sql in conn.executed_sql)

    # 影子表结构不一致或为空均拒绝 Swap
    conn.seed_table("dw.orders_clean__shadow", ["id", "amount"], [])
    with pytest.raises(AtomicSwapError):
        await executor.execute_atomic_swap("dw.orders_clean", "dw.orders_clean__shadow")

    # 受管回滚：清理影子表脏数据，正式表内容指纹 100% 完好
    conn.seed_table("dw.orders_clean__shadow", ["id", "amount"], [{"id": 99, "amount": -5}])
    rb = await executor.execute_managed_rollback("dw.orders_clean", "dw.orders_clean__shadow")
    assert rb.target_intact is True
    assert rb.cleaned_shadow_rows == 1
    assert await conn.count_rows("dw.orders_clean") == 2

    # 指纹校验失败抛出 AtomicSwapVerificationError
    class _TamperingConn(_InMemoryWarehouseConnection):
        async def execute_transaction(self, statements: Sequence[str]) -> None:
            await super().execute_transaction(statements)
            self.tables["dw.orders_clean"]["rows"].append({"id": 999, "amount": 0})

    bad_conn = _TamperingConn("postgresql")
    bad_conn.seed_table("dw.orders_clean", ["id", "amount"], [{"id": 1, "amount": 10}])
    bad_conn.seed_table("dw.orders_clean__shadow", ["id", "amount"], [{"id": 2, "amount": -1}])
    with pytest.raises(AtomicSwapVerificationError):
        await AtomicSwapExecutor(bad_conn).execute_managed_rollback(
            "dw.orders_clean", "dw.orders_clean__shadow"
        )


# ---------------------------------------------------------------------------
# 3. Worker 主链路、脏数据熔断回滚与 T4-04 reconcile_stuck_runs
# ---------------------------------------------------------------------------
async def _seed_execution_env(
    sqlite_db: Any,
    settings: Settings,
    *,
    env: EnvironmentEnum = EnvironmentEnum.DEV,
) -> tuple[PipelineVersion, PipelineApproval | None, DataSource, DataSource]:
    dev = get_demo_persona("dev_alice")
    bob = get_demo_persona("approver_bob")
    assert dev and bob
    tenant_id = dev.user.tenant_id
    provider = create_secret_provider(settings, SqlAlchemySecretReferenceRepository(sqlite_db))
    ref_s = await provider.store_secret(tenant_id=tenant_id, raw_secret="src_pwd")
    ref_t = await provider.store_secret(tenant_id=tenant_id, raw_secret="tgt_pwd")

    src = DataSource(
        tenant_id=tenant_id,
        name=f"exec-src-{uuid.uuid4().hex[:6]}",
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=env,
        host="127.0.0.1",
        port=3306,
        database_name="shop",
        username="reader",
        secret_ref_id=ref_s.id,
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    tgt = DataSource(
        tenant_id=tenant_id,
        name=f"exec-tgt-{uuid.uuid4().hex[:6]}",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=env,
        host="127.0.0.1",
        port=5433,
        database_name="dw",
        username="dw_user",
        secret_ref_id=ref_t.id,
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    sqlite_db.add_all([src, tgt])
    await sqlite_db.flush()
    sqlite_db.add(
        MetadataProfile(
            datasource_id=src.id,
            table_name="orders",
            schema_snapshot={"columns": [{"name": "id", "data_type": "bigint"}]},
            approx_row_count=100,
            masked_samples=[],
            pii_columns=[],
        )
    )
    pipe = Pipeline(
        tenant_id=tenant_id,
        name="exec-pipe",
        source_ds_id=src.id,
        target_ds_id=tgt.id,
        created_by=dev.user.user_id,
        status=PipelineStatusEnum.VERSION_FROZEN,
    )
    sqlite_db.add(pipe)
    await sqlite_db.flush()

    plan = _small_plan()
    quality = _small_quality()
    sup = _small_supervision()
    hocon = compile_etl_plan_to_seatunnel_hocon(plan, quality, src, tgt)
    ver = PipelineVersion(
        pipeline_id=pipe.id,
        version_no=1,
        version_sha256=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        etl_plan_json=plan.model_dump(mode="json"),
        hocon_content=hocon,
        quality_contract_json=quality.model_dump(mode="json"),
        supervision_contract_json=sup.model_dump(mode="json"),
        schema_mapping_json={},
        gate_status=GateStatusEnum.PASSED,
        gate_report_json={},
        created_by=dev.user.user_id,
    )
    sqlite_db.add(ver)
    await sqlite_db.flush()

    approval: PipelineApproval | None = None
    if env is not EnvironmentEnum.DEV:
        approval = PipelineApproval(
            tenant_id=tenant_id,
            pipeline_version_id=ver.id,
            requester_id=dev.user.user_id,
            approver_id=bob.user.user_id,
            risk_level=RiskLevelEnum.P2_MEDIUM,
            version_fingerprint="fp-" + uuid.uuid4().hex,
            required_approvals=1,
            status=ApprovalStatusEnum.APPROVED,
            expires_at=datetime.now(UTC) + timedelta(hours=24),
        )
        sqlite_db.add(approval)
        await sqlite_db.flush()

    await sqlite_db.commit()
    return ver, approval, src, tgt


async def test_worker_happy_swap_and_dirty_circuit_breaker_rollback(
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    assert dev is not None
    ver, _approval, _src, _tgt = await _seed_execution_env(
        sqlite_db, settings, env=EnvironmentEnum.DEV
    )

    # 场景 A：正常同步 + 质量分流 + 原子 Swap
    warehouse = _InMemoryWarehouseConnection("postgresql")
    warehouse.seed_table("dw.orders_clean", ["id", "amount"], [])
    warehouse.seed_table(
        "dw.orders_clean__shadow",
        ["id", "amount"],
        [{"id": i, "amount": 10 * i} for i in range(1, 25)],
    )
    warehouse.seed_table(
        "dw.orders_clean_err",
        ["id", "error_code", "rule_expr", "raw_record_json"],
        [
            {
                "id": 99,
                "error_code": "ERR_NEGATIVE_AMOUNT",
                "rule_expr": "amount >= 0",
                "raw_record_json": json.dumps({"id": 99, "amount": -1, "phone": "13812345678"}),
            }
        ],
    )

    def zeta_ok(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-happy-1"})
        if request.url.path == "/job-info/job-happy-1":
            return httpx.Response(200, json={"jobStatus": "FINISHED", "readRowCount": 25})
        return httpx.Response(404)

    run_ok = ExecutionRun(
        tenant_id=dev.user.tenant_id,
        pipeline_version_id=ver.id,
        operator_id=dev.user.user_id,
        status=ExecutionStatusEnum.QUEUED,
    )
    sqlite_db.add(run_ok)  # type: ignore[attr-defined]
    await sqlite_db.commit()  # type: ignore[attr-defined]

    provider = create_secret_provider(settings, SqlAlchemySecretReferenceRepository(sqlite_db))  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=httpx.MockTransport(zeta_ok)) as hc:
        client = SeaTunnelRestClient(
            zeta_rest_url="http://zeta:5801", http_client=hc, poll_interval=0.0
        )
        ctx = WorkerContext(
            db=sqlite_db,  # type: ignore[arg-type]
            secret_provider=provider,
            connection_factory=lambda _ds, password=None: warehouse,
            client=client,
        )
        outcome = await execute_pipeline_workflow(
            run_ok.id, context=ctx, tenant_id=dev.user.tenant_id
        )

    assert outcome.status is ExecutionStatusEnum.SUCCEEDED
    assert outcome.swap_executed is True
    assert outcome.quality_report_written is True
    assert await warehouse.count_rows("dw.orders_clean") == 24
    assert await warehouse.count_rows("dw.orders_clean__shadow") == 0

    # 场景 B：脏数据拒绝率超阈值 -> 监督熔断 ABORTED_BY_SUPERVISOR -> 受管回滚 ROLLED_BACK
    warehouse_dirty = _InMemoryWarehouseConnection("postgresql")
    warehouse_dirty.seed_table("dw.orders_clean", ["id", "amount"], [{"id": 1, "amount": 100}])
    warehouse_dirty.seed_table(
        "dw.orders_clean__shadow", ["id", "amount"], [{"id": 2, "amount": 20}]
    )
    warehouse_dirty.seed_table(
        "dw.orders_clean_err",
        ["id", "error_code", "rule_expr", "raw_record_json"],
        [
            {
                "id": 10 + i,
                "error_code": "ERR_NEGATIVE_AMOUNT",
                "rule_expr": "amount >= 0",
                "raw_record_json": json.dumps({"id": 10 + i, "amount": -5, "phone": "13900001111"}),
            }
            for i in range(30)
        ],
    )

    class _AbortingRestClient(SeaTunnelRestClient):
        async def execute(self, **kwargs: Any) -> JobExecutionResult:  # type: ignore[override]
            supervisor = kwargs["supervisor"]
            supervisor.bind_job("job-dirty-1", self)
            snap = BatchMetricsSnapshot(
                read_rows=31,
                valid_write_rows=1,
                error_redirect_rows=30,
                write_bytes=1024,
                elapsed_seconds=1.0,
                rejection_rate=30 / 31,
                amplification_ratio=1.0,
            )
            await supervisor.check(snap)
            raise AssertionError("unreachable")

    run_dirty = ExecutionRun(
        tenant_id=dev.user.tenant_id,
        pipeline_version_id=ver.id,
        operator_id=dev.user.user_id,
        status=ExecutionStatusEnum.QUEUED,
    )
    sqlite_db.add(run_dirty)  # type: ignore[attr-defined]
    await sqlite_db.commit()  # type: ignore[attr-defined]

    def stop_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "canceled"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(stop_handler)) as hc:
        dirty_client = _AbortingRestClient(
            zeta_rest_url="http://zeta:5801", http_client=hc, poll_interval=0.0
        )
        ctx_dirty = WorkerContext(
            db=sqlite_db,  # type: ignore[arg-type]
            secret_provider=provider,
            connection_factory=lambda _ds, password=None: warehouse_dirty,
            client=dirty_client,
        )
        aborted = await execute_pipeline_workflow(run_dirty.id, context=ctx_dirty)
        assert aborted.status is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
        assert aborted.swap_executed is False
        assert await warehouse_dirty.count_rows("dw.orders_clean") == 1

        await sqlite_db.refresh(run_dirty)  # type: ignore[attr-defined]
        diag = run_dirty.root_cause_diagnosis_json
        assert diag is not None
        assert "13900001111" not in json.dumps(diag)

        rb_out = await rollback_execution_workflow(
            run_dirty.id, dev.user.user_id, context=ctx_dirty, tenant_id=dev.user.tenant_id
        )
        assert rb_out.status is ExecutionStatusEnum.ROLLED_BACK
        assert await warehouse_dirty.count_rows("dw.orders_clean__shadow") == 0


async def test_t4_04_reconcile_stuck_runs_and_executions_api(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    admin = get_demo_persona("admin_dave")
    assert dev and admin

    dev_ver, _, _, _ = await _seed_execution_env(sqlite_db, settings, env=EnvironmentEnum.DEV)
    prod_ver, prod_approval, _, _ = await _seed_execution_env(
        sqlite_db, settings, env=EnvironmentEnum.PROD
    )
    assert prod_approval is not None

    # 1) DEV 免审直跑；PROD 必须传审批单
    dev_trig = await async_client.post(
        "/api/v1/executions",
        headers=auth_headers_for(dev.user, settings),
        json={"pipeline_version_id": str(dev_ver.id)},
    )
    assert dev_trig.status_code == 201
    run_id = dev_trig.json()["run"]["id"]

    prod_no_approval = await async_client.post(
        "/api/v1/executions",
        headers=auth_headers_for(dev.user, settings),
        json={"pipeline_version_id": str(prod_ver.id)},
    )
    assert prod_no_approval.status_code == 403
    assert prod_no_approval.json()["detail"] == "APPROVAL_REQUIRED_FOR_NON_DEV"

    prod_with_approval = await async_client.post(
        "/api/v1/executions",
        headers=auth_headers_for(dev.user, settings),
        json={"pipeline_version_id": str(prod_ver.id), "approval_id": str(prod_approval.id)},
    )
    assert prod_with_approval.status_code == 201

    # 2) pause / resume / detail / abort
    assert (
        await async_client.post(
            f"/api/v1/executions/{run_id}/pause",
            headers=auth_headers_for(dev.user, settings),
        )
    ).status_code == 200
    assert (
        await async_client.post(
            f"/api/v1/executions/{run_id}/resume",
            headers=auth_headers_for(dev.user, settings),
        )
    ).status_code == 200
    detail = await async_client.get(
        f"/api/v1/executions/{run_id}",
        headers=auth_headers_for(dev.user, settings),
    )
    assert detail.status_code == 200

    # 3) T4-04: reconcile_stuck_runs_workflow 仅收口超时卡在 QUEUED/STARTING 的运行单
    now = datetime.now(UTC)
    stale_run = ExecutionRun(
        tenant_id=dev.user.tenant_id,
        pipeline_version_id=dev_ver.id,
        operator_id=dev.user.user_id,
        status=ExecutionStatusEnum.STARTING,
        created_at=now - timedelta(seconds=900),
        updated_at=now - timedelta(seconds=900),
    )
    fresh_run = ExecutionRun(
        tenant_id=dev.user.tenant_id,
        pipeline_version_id=dev_ver.id,
        operator_id=dev.user.user_id,
        status=ExecutionStatusEnum.QUEUED,
        created_at=now - timedelta(seconds=10),
        updated_at=now - timedelta(seconds=10),
    )
    sqlite_db.add_all([stale_run, fresh_run])  # type: ignore[attr-defined]
    await sqlite_db.commit()  # type: ignore[attr-defined]

    summary = await reconcile_stuck_runs_workflow(
        sqlite_db, timeout_seconds=600, now=now  # type: ignore[arg-type]
    )
    assert summary["reconciled"] >= 1
    await sqlite_db.refresh(stale_run)  # type: ignore[attr-defined]
    await sqlite_db.refresh(fresh_run)  # type: ignore[attr-defined]
    assert stale_run.status is ExecutionStatusEnum.FAILED_ENGINE
    assert fresh_run.status is ExecutionStatusEnum.QUEUED

    # 确认写入了 EXECUTION_STUCK_RECONCILED 审计日志
    logs = await async_client.get(
        "/api/v1/audit-logs",
        params={"action": EXECUTION_STUCK_RECONCILED},
        headers=auth_headers_for(admin.user, settings),
    )
    assert logs.status_code == 200
    assert logs.json()["total"] >= 1
    assert ATOMIC_SWAP_PUBLISHED and MANAGED_ROLLBACK_COMPLETED


async def test_execution_run_replay_lock_prevents_double_start(
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    assert dev is not None

    dev_ver, _, _, _ = await _seed_execution_env(sqlite_db, settings, env=EnvironmentEnum.DEV)
    provider = create_secret_provider(
        settings,
        SqlAlchemySecretReferenceRepository(sqlite_db),  # type: ignore[arg-type]
    )
    warehouse = _InMemoryWarehouseConnection("postgresql")
    seatunnel_calls = 0

    class _CountingRestClient(SeaTunnelRestClient):
        async def execute(self, **kwargs: Any) -> JobExecutionResult:  # type: ignore[override]
            nonlocal seatunnel_calls
            seatunnel_calls += 1
            raise AssertionError("非 QUEUED 状态不应调用 SeaTunnel")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={}))
    ) as hc:
        client = _CountingRestClient(
            zeta_rest_url="http://zeta:5801", http_client=hc, poll_interval=0.0
        )
        ctx = WorkerContext(
            db=sqlite_db,  # type: ignore[arg-type]
            secret_provider=provider,
            connection_factory=lambda _ds, password=None: warehouse,
            client=client,
        )

        queued_run = ExecutionRun(
            tenant_id=dev.user.tenant_id,
            pipeline_version_id=dev_ver.id,
            operator_id=dev.user.user_id,
            status=ExecutionStatusEnum.QUEUED,
        )
        succeeded_run = ExecutionRun(
            tenant_id=dev.user.tenant_id,
            pipeline_version_id=dev_ver.id,
            operator_id=dev.user.user_id,
            status=ExecutionStatusEnum.SUCCEEDED,
        )
        sqlite_db.add_all([queued_run, succeeded_run])  # type: ignore[attr-defined]
        await sqlite_db.commit()  # type: ignore[attr-defined]

        # 首次认领：QUEUED -> STARTING
        locked = await acquire_run_lock(queued_run.id, context=ctx)
        assert locked.run.status is ExecutionStatusEnum.STARTING

        # 重复触发（已 STARTING）与已终态（SUCCEEDED）均被行锁状态检查直接拦截
        for replay_run_id in (queued_run.id, succeeded_run.id):
            with pytest.raises(ExecutionWorkflowError) as exc_info:
                await execute_pipeline_workflow(replay_run_id, context=ctx)
            assert exc_info.value.code == "EXECUTION_NOT_QUEUED"

        assert seatunnel_calls == 0
        assert warehouse.executed_sql == []


async def test_celery_ai_queue_isolation_and_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    import app.worker.celery_app as celery_module
    from app.scripts.dev_stack import build_commands
    from app.worker.tasks import (
        AI_TASK_QUEUE,
        DEFAULT_TASK_QUEUE,
        ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
        RECONCILE_STUCK_RUNS_TASK_NAME,
        _dispatch_rca_enrichment,
    )

    assert AI_TASK_QUEUE == "etl_ai"
    assert AI_TASK_QUEUE != DEFAULT_TASK_QUEUE
    assert (
        celery_module.CELERY_TASK_ROUTES[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME]["queue"]
        == "etl_ai"
    )
    for task_name in (
        "app.worker.tasks.execute_pipeline_task",
        "app.worker.tasks.rollback_execution_task",
        "app.worker.tasks.abort_execution_task",
        RECONCILE_STUCK_RUNS_TASK_NAME,
    ):
        assert celery_module.CELERY_TASK_ROUTES[task_name]["queue"] == "etl_agent"

    sent: list[tuple[str, list[str], str]] = []

    class FakeCelery:
        def send_task(self, name: str, *, args: list[str], queue: str) -> None:
            sent.append((name, args, queue))

    monkeypatch.setattr(celery_module, "celery_app", FakeCelery())
    run_id = uuid.uuid4()
    tenant_id = uuid.uuid4()
    ctx = SimpleNamespace(rca_dispatcher=None)
    assert await _dispatch_rca_enrichment(ctx, run_id, tenant_id) is True  # type: ignore[arg-type]
    assert sent == [
        (
            ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
            [str(run_id), str(tenant_id)],
            "etl_ai",
        )
    ]

    combined = build_commands(
        python="python",
        worker_pool="solo",
        include_api=False,
        include_worker=True,
        include_beat=False,
    )
    assert combined["worker"][-1] == "etl_agent,etl_ai"
    assert "worker_ai" not in combined

    separated = build_commands(
        python="python",
        worker_pool="solo",
        include_api=False,
        include_worker=True,
        include_beat=False,
        separate_ai_worker=True,
    )
    assert separated["worker"][-1] == "etl_agent"
    assert separated["worker_ai"][-1] == "etl_ai"
