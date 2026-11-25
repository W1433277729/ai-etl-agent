"""Phase 5 验收测试：数据面执行与运行时监督。

T5.1（``test_seatunnel_shadow_and_error_diversion``）覆盖：

- ``SeaTunnelZetaClient`` 嵌入式模式的**真实**流式读写：从只读源库分批拉取，
  按 ``EtlPlan`` 主键去重（ROW_NUMBER 窗口 + Python 丢弃重复行），按
  ``QualityContract.rules`` 分流，有效数据写影子表，违规数据附带 ``error_code`` /
  ``rule_expr`` / ``raw_record_json`` / ``captured_at`` 写错误分流表；
- 每批真实指标（读取行数 / 写入字节 / 拒绝率 / 放大比）回调；
- 源库只读（``mode=ro`` + ``query_only``）与源表零写入；
- ``AtomicSwapExecutor`` 的影子表原子切换与受管回滚（正式表内容指纹不变）。

T5.2（``test_runtime_supervisor_hard_abort_and_diagnosis``）覆盖：

- 25% 脏数据场景下，拒绝率超过 20% 阈值时 ``RuntimeSupervisor`` 立即发出
  ``HardAbortSignal`` 并真实调用 ``cancel_job``，作业状态变为 ``CANCELED``，
  正式表未被 Swap；
- ``RootCauseDiagnoser`` 从错误分流表真实聚合错误码分布，定位主导错误码与违规列，
  生成脱敏（PII）后的结构化 ``RootCauseDiagnosis``；
- 五项预算违约码逐项判定与最小样本量门槛。
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app.api.v1.executions import (
    TableRowCounts,
    execution_table_row_counter,
    get_execution_store,
    get_worker_context,
)
from app.api.v1.executions import router as executions_router
from app.api.v1.router import api_router
from app.core.security import get_current_user
from app.harness.capability_issuer import HARNESS_TOOL_ROLLBACK
from app.harness.outbox_service import DISPATCH_SEATUNNEL_JOB
from app.harness.tool_broker import get_redis_client, get_tool_broker
from app.langgraph_agent.llm_provider import (
    ProfileColumn,
    ProfileTable,
    derive_quality_rules_from_request,
)
from app.models.enums import DataSourceTypeEnum, ExecutionStatusEnum, OutboxStatusEnum
from app.schemas.etl_plan import (
    DedupStrategy,
    EtlPlan,
    FieldMapping,
    JoinClause,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
)
from app.supervision.monitor import (
    MIN_AMPLIFICATION_SAMPLE_ROWS,
    MIN_REJECTION_SAMPLE_ROWS,
    BreachType,
    HardAbortSignal,
    RuntimeSupervisor,
)
from app.supervision.root_cause_diagnoser import (
    ENGINE_ERROR_BREACH_TYPE,
    RootCauseDiagnoser,
    RootCauseDiagnosis,
)
from app.worker.atomic_swap import AtomicSwapExecutor, SwapStrategy
from app.worker.seatunnel_client import (
    BatchMetricsSnapshot,
    ExecutionMode,
    JobExecutionStatus,
    RestApiFamily,
    SeaTunnelConfigurationError,
    SeaTunnelZetaClient,
    SqliteStreamingConnection,
)
from app.worker.tasks import (
    ATOMIC_SWAP_PUBLISHED,
    EXECUTION_ABORTED_BY_SUPERVISOR,
    EXECUTION_STARTED,
    MANAGED_ROLLBACK_COMPLETED,
    ExecutionWorkflowError,
    abort_execution_workflow,
    execute_pipeline_workflow,
    outbox_relay_workflow,
    rollback_execution_workflow,
)
from support_fakes import (
    build_harness_env,
    build_worker_context,
    create_sqlite_database,
    fetch_sqlite_rows,
    insert_sqlite_rows,
    prepare_approve_commit,
    sqlite_table_count,
)


# ===========================================================================
# 测试数据库工具（真实 sqlite3 文件库，不用 mock 替换数据面读写）
# ===========================================================================
@pytest.fixture()
def workdir() -> Iterator[Path]:
    """在当前测试目录下创建隔离工作目录。

    不使用 pytest 内置 ``tmp_path``：在部分受管 Windows 沙箱中，``os.mkdir(mode=0o700)``
    创建的系统临时目录会因 ACL 继承策略而无法再次枚举/写入。这里使用默认权限在工作区
    内创建目录，既能被测试进程完整读写，也不会污染业务代码。
    """
    base = Path(__file__).resolve().parent / ".phase5_tmp"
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


def _create_database(path: Path, statements: Sequence[str]) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()


def _fetch_rows(path: Path, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(sql, tuple(params)).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def _table_count(path: Path, table: str) -> int:
    sql = f'SELECT COUNT(*) AS row_count FROM "{table}"'  # noqa: S608
    return int(_fetch_rows(path, sql)[0]["row_count"])


# ===========================================================================
# T5.1 场景数据：订单 + 用户宽表（含重复主键 + 脏数据 + PII 列）
# ===========================================================================
def _seed_shop_source(path: Path) -> None:
    _create_database(
        path,
        [
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                full_name TEXT NOT NULL,
                phone TEXT,
                email TEXT
            )
            """,
            """
            CREATE TABLE orders (
                order_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                amount REAL,
                status TEXT,
                updated_at TEXT
            )
            """,
            "INSERT INTO users VALUES (1, '张三', '13800138000', 'zhangsan@example.com')",
            "INSERT INTO users VALUES (2, '李四', '13900139000', 'lisi@example.com')",
            # order_id=1001 重复：最新 updated_at 的记录必须胜出。
            "INSERT INTO orders VALUES (1001, 1, 99.5, 'PAID', '2026-01-01T00:00:00')",
            "INSERT INTO orders VALUES (1001, 1, 120.0, 'PAID', '2026-01-05T00:00:00')",
            # 负金额 + 空状态：必须分流到错误表。
            "INSERT INTO orders VALUES (1002, 1, -5.0, 'PAID', '2026-01-02T00:00:00')",
            "INSERT INTO orders VALUES (1003, 2, 10.0, '', '2026-01-03T00:00:00')",
            "INSERT INTO orders VALUES (1004, 2, 20.0, 'PAID', '2026-01-04T00:00:00')",
        ],
    )


def _seed_shop_target(path: Path) -> None:
    columns = (
        "order_id INTEGER, user_name TEXT, phone TEXT, email TEXT, "
        "amount REAL, status TEXT, updated_at TEXT"
    )
    _create_database(
        path,
        [
            f"CREATE TABLE order_wide ({columns})",
            "INSERT INTO order_wide VALUES "
            "  (9999, '旧用户', '13000000000', 'old@example.com', 1.0, 'PAID', "
            "   '2025-12-01T00:00:00')",
            # 影子表预置上一次运行的残留数据：执行器必须按 DROP_DATA 语义清除。
            f"CREATE TABLE order_wide__shadow ({columns})",
            "INSERT INTO order_wide__shadow VALUES "
            "  (8888, '残留', '13100000000', 'stale@example.com', 2.0, 'PAID', "
            "   '2025-11-01T00:00:00')",
        ],
    )


def _shop_plan() -> EtlPlan:
    return EtlPlan(
        source_tables=["orders", "users"],
        join_conditions=[
            JoinClause(
                left_table="orders",
                left_column="user_id",
                right_table="users",
                right_column="id",
                join_type="INNER",
            )
        ],
        dedup_strategy=DedupStrategy(
            partition_keys=["order_id"],
            order_by_column="updated_at",
            order_direction="DESC",
        ),
        field_mappings=[
            FieldMapping(
                source_table="orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="users",
                source_column="full_name",
                target_column="user_name",
                pii_transform="MASK_NAME",
            ),
            FieldMapping(
                source_table="users",
                source_column="phone",
                target_column="phone",
                pii_transform="MASK_PHONE",
            ),
            FieldMapping(
                source_table="users",
                source_column="email",
                target_column="email",
                pii_transform="MASK_EMAIL",
            ),
            FieldMapping(
                source_table="orders",
                source_column="amount",
                target_column="amount",
                cast_to="DECIMAL(18,2)",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders",
                source_column="status",
                target_column="status",
            ),
            FieldMapping(
                source_table="orders",
                source_column="updated_at",
                target_column="updated_at",
            ),
        ],
        target_table="order_wide",
        shadow_table="order_wide__shadow",
        error_table="order_wide_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _shop_quality() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="NEGATIVE_AMOUNT",
                column="amount",
                sql_predicate="amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="订单金额不得为负数",
            ),
            QualityRule(
                rule_id="STATUS_PRESENT",
                column="status",
                sql_predicate="status IS NOT NULL AND status <> ''",
                error_code="ERR_EMPTY_STATUS",
                description="订单状态不得为空",
            ),
        ],
        max_rejection_rate=0.20,
    )


# ===========================================================================
# T5.1 主验收：影子表 / 错误表双路分流 + 原子切换 + 受管回滚
# ===========================================================================
async def test_seatunnel_shadow_and_error_diversion(workdir: Path) -> None:
    source_path = workdir / "shop_source.db"
    target_path = workdir / "dw_target.db"
    _seed_shop_source(source_path)
    _seed_shop_target(target_path)

    plan = _shop_plan()
    quality = _shop_quality()
    source = SqliteStreamingConnection(source_path, read_only=True)
    target = SqliteStreamingConnection(target_path)
    client = SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED)
    snapshots: list[BatchMetricsSnapshot] = []

    async def on_metrics(snapshot: BatchMetricsSnapshot) -> None:
        snapshots.append(snapshot)

    try:
        # ------------------------------------------------------------------
        # 1) 真实流式执行：micro-batch=2，读 5 行 → 去重后 4 行 → 2 有效 / 2 违规
        # ------------------------------------------------------------------
        result = await client.execute(
            plan=plan,
            quality=quality,
            source_connection=source,
            target_connection=target,
            on_metrics=on_metrics,
            batch_size=2,
        )

        assert result.mode is ExecutionMode.EMBEDDED
        assert result.status is JobExecutionStatus.FINISHED
        assert client.job_status(result.job_id) is JobExecutionStatus.FINISHED
        assert result.shadow_table == "order_wide__shadow"
        assert result.error_table == "order_wide_err"
        assert result.duplicate_rows_dropped == 1

        # 影子表：残留数据被清除，只保留去重后的 2 条有效数据；1001 取最新 updated_at。
        shadow_rows = _fetch_rows(
            target_path,
            "SELECT * FROM order_wide__shadow ORDER BY order_id",
        )
        assert [row["order_id"] for row in shadow_rows] == [1001, 1004]
        assert shadow_rows[0]["amount"] == pytest.approx(120.0)
        assert shadow_rows[0]["status"] == "PAID"
        # PII 在写入影子表之前已由 SQL 脱敏（绝不落明文）。
        assert shadow_rows[0]["user_name"] == "张***三"
        assert shadow_rows[0]["phone"] == "138****8000"
        assert shadow_rows[0]["email"] == "z***@example.com"
        assert _table_count(target_path, "order_wide__shadow") == 2

        # 正式表在 Swap 之前绝不允许被修改。
        target_before_swap = _fetch_rows(target_path, "SELECT * FROM order_wide")
        assert [row["order_id"] for row in target_before_swap] == [9999]

        # 错误分流表：违规行附带 4 个元数据列，raw_record_json 为真实映射后记录。
        error_rows = _fetch_rows(
            target_path,
            "SELECT * FROM order_wide_err ORDER BY order_id",
        )
        assert [row["order_id"] for row in error_rows] == [1002, 1003]
        assert [row["error_code"] for row in error_rows] == [
            "ERR_NEGATIVE_AMOUNT",
            "ERR_EMPTY_STATUS",
        ]
        assert error_rows[0]["rule_expr"] == "amount >= 0"
        assert error_rows[1]["rule_expr"] == "status IS NOT NULL AND status <> ''"
        assert error_rows[0]["captured_at"]
        raw_record = json.loads(error_rows[0]["raw_record_json"])
        assert raw_record["order_id"] == 1002
        assert raw_record["amount"] == pytest.approx(-5.0)
        assert raw_record["status"] == "PAID"
        assert raw_record["user_name"] == "张***三"
        assert raw_record["phone"] == "138****8000"

        # ------------------------------------------------------------------
        # 2) 指标来自真实读写，不是硬编码
        # ------------------------------------------------------------------
        metrics = result.metrics
        assert metrics.read_rows == 4
        assert metrics.valid_write_rows == 2
        assert metrics.error_redirect_rows == 2
        assert metrics.rejection_rate == pytest.approx(0.5)
        assert metrics.write_bytes > 0
        # 源库基线行数 = orders 5 + users 2；放大比 = 4 / 7。
        assert metrics.amplification_ratio == pytest.approx(4 / 7)
        assert metrics.elapsed_seconds >= 0

        # 分批回调：2 行一批，首批恰好包含重复的 order_id=1001（一行被去重丢弃），
        # 因此累计读取行数为 1 → 3 → 4（重复行不计入质量校验样本）。
        assert len(snapshots) == 3
        assert snapshots[0].read_rows == 1
        assert snapshots[1].read_rows == 3
        assert snapshots[2].read_rows == 4
        assert snapshots[2].rejection_rate == pytest.approx(0.5)

        # ------------------------------------------------------------------
        # 3) 源库只读：源表零写入，且只读连接物理拒绝写入
        # ------------------------------------------------------------------
        assert _table_count(source_path, "orders") == 5
        assert _table_count(source_path, "users") == 2
        with pytest.raises(SeaTunnelConfigurationError):
            await source.execute("DELETE FROM orders")
        assert _table_count(source_path, "orders") == 5

        # ------------------------------------------------------------------
        # 4) 原子切换：影子表 -> 正式表，旧正式表进入影子表后被清空
        # ------------------------------------------------------------------
        executor = AtomicSwapExecutor(target)
        swap_report = await executor.execute_atomic_swap("order_wide", "order_wide__shadow")
        assert swap_report.strategy is SwapStrategy.SQLITE_RENAME
        assert swap_report.published_rows == 2
        assert swap_report.replaced_rows == 1
        assert swap_report.post_swap_target_rows == 2

        published = _fetch_rows(
            target_path,
            "SELECT * FROM order_wide ORDER BY order_id",
        )
        assert [row["order_id"] for row in published] == [1001, 1004]
        assert published[0]["phone"] == "138****8000"
        assert _table_count(target_path, "order_wide__shadow") == 0

        # ------------------------------------------------------------------
        # 5) 受管回滚：清空影子表脏数据，正式表内容指纹 100% 不变
        # ------------------------------------------------------------------
        connection = sqlite3.connect(str(target_path))
        try:
            connection.execute("INSERT INTO order_wide__shadow SELECT * FROM order_wide LIMIT 1")
            connection.commit()
        finally:
            connection.close()
        assert _table_count(target_path, "order_wide__shadow") == 1

        rollback_report = await executor.execute_managed_rollback(
            "order_wide",
            "order_wide__shadow",
        )
        assert rollback_report.target_intact is True
        assert rollback_report.target_rows_before == 2
        assert rollback_report.target_rows_after == 2
        assert rollback_report.shadow_rows_before == 1
        assert rollback_report.shadow_rows_after == 0
        assert rollback_report.cleaned_shadow_rows == 1
        assert rollback_report.target_fingerprint_before == rollback_report.target_fingerprint_after
        assert _table_count(target_path, "order_wide") == 2
        assert _table_count(target_path, "order_wide__shadow") == 0
    finally:
        await source.close()
        await target.close()
        await client.aclose()


# ===========================================================================
# T5.2 场景数据：访问日志（100 行，30 行脏数据 = 30% > 20%）
# ===========================================================================
def _seed_access_logs(path: Path) -> None:
    rows: list[tuple[Any, ...]] = []
    status_dirty_ids = {identifier for identifier in range(1, 101) if identifier % 4 == 0}
    latency_dirty_ids = {5, 25, 45, 65, 85}
    for identifier in range(1, 101):
        phone = f"1380013{identifier:04d}"
        status_code = 0 if identifier in status_dirty_ids else 200
        latency_ms = 999_999 if identifier in latency_dirty_ids else 120
        rows.append(
            (
                identifier,
                phone,
                status_code,
                latency_ms,
                f"2026-02-01T00:00:{identifier % 60:02d}",
            )
        )

    connection = sqlite3.connect(str(path))
    try:
        connection.execute(
            """
            CREATE TABLE raw_access_logs (
                id INTEGER NOT NULL,
                phone TEXT,
                status_code INTEGER,
                latency_ms INTEGER,
                logged_at TEXT
            )
            """
        )
        connection.executemany(
            "INSERT INTO raw_access_logs VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()


def _seed_access_target(path: Path) -> None:
    _create_database(
        path,
        [
            """
            CREATE TABLE access_logs (
                id INTEGER,
                phone TEXT,
                status_code INTEGER,
                latency_ms INTEGER,
                logged_at TEXT
            )
            """,
            # 上一次已发布的数据：监督硬中断后必须原样保留。
            "INSERT INTO access_logs VALUES "
            "  (999, '137****9999', 200, 100, '2026-01-01T00:00:00')",
        ],
    )


def _access_logs_plan() -> EtlPlan:
    return EtlPlan(
        source_tables=["raw_access_logs"],
        field_mappings=[
            FieldMapping(
                source_table="raw_access_logs",
                source_column="id",
                target_column="id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="phone",
                target_column="phone",
                pii_transform="MASK_PHONE",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="status_code",
                target_column="status_code",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="latency_ms",
                target_column="latency_ms",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="logged_at",
                target_column="logged_at",
            ),
        ],
        target_table="access_logs",
        shadow_table="access_logs__shadow",
        error_table="access_logs_err",
        primary_keys=["id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _access_logs_quality() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="STATUS_CODE_RANGE",
                column="status_code",
                sql_predicate="status_code >= 100 AND status_code <= 599",
                error_code="ERR_STATUS_CODE_OUT_OF_RANGE",
                description="HTTP 状态码必须位于 100..599",
            ),
            QualityRule(
                rule_id="LATENCY_RANGE",
                column="latency_ms",
                sql_predicate="latency_ms <= 60000",
                error_code="ERR_LATENCY_EXCEEDED",
                description="请求延迟不得超过 60 秒",
            ),
        ],
        max_rejection_rate=0.20,
    )


def _supervision_contract() -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_read_rows=1_000,
        max_write_bytes=50_000_000,
        max_execution_seconds=60,
        max_amplification_ratio=2.0,
        max_rejection_rate=0.20,
    )


def _snapshot(**overrides: Any) -> BatchMetricsSnapshot:
    base: dict[str, Any] = {
        "read_rows": 10,
        "valid_write_rows": 10,
        "error_redirect_rows": 0,
        "write_bytes": 256,
        "elapsed_seconds": 0.5,
        "rejection_rate": 0.0,
        "amplification_ratio": 1.0,
    }
    base.update(overrides)
    return BatchMetricsSnapshot(**base)


# ===========================================================================
# T5.2 主验收：拒绝率超限硬中断 + 可解释根因诊断
# ===========================================================================
async def test_runtime_supervisor_hard_abort_and_diagnosis(workdir: Path) -> None:
    source_path = workdir / "access_source.db"
    target_path = workdir / "access_target.db"
    _seed_access_logs(source_path)
    _seed_access_target(target_path)

    plan = _access_logs_plan()
    quality = _access_logs_quality()
    contract = _supervision_contract()
    source = SqliteStreamingConnection(source_path, read_only=True)
    target = SqliteStreamingConnection(target_path)
    client = SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED)
    supervisor = RuntimeSupervisor(contract)
    observed_snapshots: list[BatchMetricsSnapshot] = []

    async def on_metrics(snapshot: BatchMetricsSnapshot) -> None:
        observed_snapshots.append(snapshot)

    try:
        # ------------------------------------------------------------------
        # 1) 第一批 50 行里 15 行违规（30% > 20%）→ 立即硬中断并 cancel_job
        # ------------------------------------------------------------------
        with pytest.raises(HardAbortSignal) as exc_info:
            await client.execute(
                plan=plan,
                quality=quality,
                source_connection=source,
                target_connection=target,
                on_metrics=on_metrics,
                supervisor=supervisor,
                batch_size=50,
            )

        signal = exc_info.value
        assert signal.breach.breach_type is BreachType.REJECTION_RATE
        assert signal.breach_type == "SUPERVISION_REJECTION_RATE_EXCEEDED"
        assert signal.observed_value == pytest.approx(15 / 50)
        assert signal.threshold_limit == pytest.approx(0.20)
        assert signal.snapshot.read_rows == 50
        assert signal.snapshot.valid_write_rows == 35
        assert signal.snapshot.error_redirect_rows == 15
        assert signal.cancel_issued is True
        assert signal.job_id is not None

        # 监督器已真实调用 SeaTunnelZetaClient.cancel_job()。
        assert supervisor.aborted is True
        assert len(supervisor.breaches) == 1
        assert client.is_cancel_requested(signal.job_id) is True
        assert client.job_status(signal.job_id) is JobExecutionStatus.CANCELED

        # 硬中断后禁止原子 Swap：正式表仍是上一次发布的数据。
        assert _table_count(target_path, "access_logs") == 1
        assert _fetch_rows(target_path, "SELECT id FROM access_logs")[0]["id"] == 999
        # 影子表保留了中断前的部分有效数据（由受管回滚清理），错误表记录了真实违规行。
        assert _table_count(target_path, "access_logs__shadow") == 35
        assert _table_count(target_path, "access_logs_err") == 15
        # 只上报了一批，没有继续读取第二批。
        assert len(observed_snapshots) == 1

        # ------------------------------------------------------------------
        # 2) 根因诊断：真实聚合错误码分布 + 脱敏样本 + 可执行修复建议
        # ------------------------------------------------------------------
        diagnoser = RootCauseDiagnoser(
            error_connection=target,
            quality_contract=quality,
            supervision_contract=contract,
        )
        diagnosis = await diagnoser.diagnose(
            target_table="access_logs",
            breach=signal,
            metrics=signal.snapshot,
        )

        assert isinstance(diagnosis, RootCauseDiagnosis)
        assert diagnosis.breach_type == "SUPERVISION_REJECTION_RATE_EXCEEDED"
        assert diagnosis.rejection_rate_actual == pytest.approx(0.3)
        assert diagnosis.threshold_limit == pytest.approx(0.20)
        assert diagnosis.dominant_error_code == "ERR_STATUS_CODE_OUT_OF_RANGE"
        assert diagnosis.error_code_distribution == {
            "ERR_STATUS_CODE_OUT_OF_RANGE": 12,
            "ERR_LATENCY_EXCEEDED": 3,
        }
        assert diagnosis.total_error_rows == 15
        assert diagnosis.total_read_rows == 50
        assert diagnosis.violated_column == "status_code"
        assert diagnosis.engine_error is None
        assert diagnosis.pii_masked is True
        assert "拒绝率" in diagnosis.summary_zh
        assert "ERR_STATUS_CODE_OUT_OF_RANGE" in diagnosis.summary_zh
        assert len(diagnosis.remediation_suggestions) >= 3
        assert any("status_code" in item for item in diagnosis.remediation_suggestions)
        assert any("受管回滚" in item for item in diagnosis.remediation_suggestions)

        # 违规样本必须已脱敏：不得出现任何明文 11 位手机号。
        assert len(diagnosis.sample_corrupted_values_masked) == 5
        for sample in diagnosis.sample_corrupted_values_masked:
            assert sample["error_code"] == "ERR_STATUS_CODE_OUT_OF_RANGE"
            record = sample["record"]
            assert isinstance(record, dict)
            phone = str(record["phone"])
            assert phone == "138****" + phone[-4:]
            assert not phone.isdigit()
            assert record["status_code"] == 0

        # 可 JSONB 安全落库（T5.3/T5.4 直接写 execution_runs.root_cause_diagnosis_json）。
        serialized = json.dumps(diagnosis.to_json_dict(), ensure_ascii=False)
        assert "1380013" not in serialized
        assert isinstance(diagnosis.generated_at, datetime)
        assert diagnosis.generated_at.tzinfo is not None

        # ------------------------------------------------------------------
        # 3) 引擎异常路径：异常栈中的凭据必须脱敏，违约类型为 ENGINE_ERROR
        # ------------------------------------------------------------------
        engine_diagnosis = await diagnoser.diagnose(
            target_table="access_logs",
            engine_error=(
                "java.lang.RuntimeException: JDBC sink failed, "
                "password=SuperSecret-123, token=abcdef0123456789"
            ),
            metrics=signal.snapshot,
        )
        assert engine_diagnosis.breach_type == ENGINE_ERROR_BREACH_TYPE
        assert engine_diagnosis.engine_error is not None
        assert "SuperSecret-123" not in engine_diagnosis.engine_error
        assert "password=***" in engine_diagnosis.engine_error
        assert engine_diagnosis.threshold_limit == pytest.approx(0.20)

        # ------------------------------------------------------------------
        # 4) 五项预算违约码逐项判定 + 最小样本量门槛
        # ------------------------------------------------------------------
        guard = RuntimeSupervisor(contract)
        read_breach = guard.evaluate(_snapshot(read_rows=1_001))
        assert read_breach is not None
        assert read_breach.breach_type is BreachType.MAX_READ_ROWS

        byte_breach = guard.evaluate(_snapshot(write_bytes=50_000_001))
        assert byte_breach is not None
        assert byte_breach.breach_type is BreachType.MAX_WRITE_BYTES

        duration_breach = guard.evaluate(_snapshot(elapsed_seconds=60.5))
        assert duration_breach is not None
        assert duration_breach.breach_type is BreachType.MAX_DURATION

        amplification_breach = guard.evaluate(
            _snapshot(
                read_rows=MIN_AMPLIFICATION_SAMPLE_ROWS,
                valid_write_rows=250,
                amplification_ratio=5.0,
            )
        )
        assert amplification_breach is not None
        assert amplification_breach.breach_type is BreachType.AMPLIFICATION_RATIO

        rejection_breach = guard.evaluate(
            _snapshot(
                read_rows=MIN_REJECTION_SAMPLE_ROWS,
                valid_write_rows=14,
                error_redirect_rows=6,
                rejection_rate=0.30,
            )
        )
        assert rejection_breach is not None
        assert rejection_breach.breach_type is BreachType.REJECTION_RATE

        # 未达到最小样本量时不误杀。
        assert (
            guard.evaluate(_snapshot(read_rows=19, error_redirect_rows=10, rejection_rate=0.9))
            is None
        )
        assert guard.evaluate(_snapshot(read_rows=49, amplification_ratio=9.9)) is None
        assert guard.evaluate(_snapshot()) is None
    finally:
        await source.close()
        await target.close()
        await client.aclose()


# ===========================================================================
# T5.3 场景 1 数据面种子：100 用户 + 200 订单（11 条 order_id=1 重复版本，
# 去重后 190 个主键，其中 order_id=2..6 共 5 条负金额）
# ===========================================================================
def _seed_wide_source(source_path: Path) -> None:
    create_sqlite_database(
        source_path,
        [
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                full_name TEXT NOT NULL,
                phone TEXT NOT NULL,
                id_card TEXT NOT NULL,
                email TEXT NOT NULL,
                city TEXT,
                status INTEGER,
                updated_at TEXT
            )
            """,
            """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                order_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                order_amount REAL NOT NULL,
                order_status TEXT NOT NULL,
                order_source TEXT,
                updated_at TEXT NOT NULL
            )
            """,
        ],
    )
    user_rows: list[tuple[Any, ...]] = []
    for identifier in range(1, 101):
        phone = "13812345678" if identifier == 1 else f"139{10_000_000 + identifier * 137:08d}"
        user_rows.append(
            (
                identifier,
                f"user_{identifier:03d}",
                f"客户{identifier:03d}",
                phone,
                f"11010119900101{identifier % 1000:03d}X",
                f"user{identifier}@example.com",
                "Shanghai",
                1,
                "2026-01-01T00:00:00",
            )
        )
    insert_sqlite_rows(
        source_path,
        "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        user_rows,
    )

    order_rows: list[tuple[Any, ...]] = []
    sequence = 0
    for version in range(1, 12):
        sequence += 1
        order_rows.append(
            (
                sequence,
                1,
                1,
                99.0 + version * 10,
                "PAID" if version == 11 else "PENDING",
                "WEB",
                f"2026-01-01T00:{version:02d}:00",
            )
        )
    for order_id in range(2, 191):
        sequence += 1
        amount = -10.0 * (order_id - 1) if 2 <= order_id <= 6 else 20.0 + order_id * 3.75
        order_rows.append(
            (
                sequence,
                order_id,
                ((order_id - 1) % 100) + 1,
                amount,
                "REFUND_PENDING" if 2 <= order_id <= 6 else "PAID",
                "WEB",
                f"2026-01-02T00:{order_id % 60:02d}:00",
            )
        )
    insert_sqlite_rows(
        source_path,
        "INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)",
        order_rows,
    )


def _seed_wide_target(target_path: Path) -> None:
    columns = (
        "order_id INTEGER, user_id INTEGER, user_name TEXT, phone TEXT, email TEXT, "
        "order_amount NUMERIC, order_status TEXT, order_source TEXT, updated_at TEXT"
    )
    create_sqlite_database(
        target_path,
        [
            f"CREATE TABLE user_orders_wide ({columns})",
            "INSERT INTO user_orders_wide VALUES "
            "  (9999, 1, '旧用户', '130****0000', 'o***@example.com', 1.0, 'PAID', "
            "   'WEB', '2025-12-01T00:00:00')",
        ],
    )


def _wide_plan() -> EtlPlan:
    return EtlPlan(
        source_tables=["orders", "users"],
        join_conditions=[
            JoinClause(
                left_table="orders",
                left_column="user_id",
                right_table="users",
                right_column="id",
                join_type="INNER",
            )
        ],
        dedup_strategy=DedupStrategy(
            partition_keys=["order_id"],
            order_by_column="updated_at",
            order_direction="DESC",
        ),
        field_mappings=[
            FieldMapping(
                source_table="orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders",
                source_column="user_id",
                target_column="user_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="users",
                source_column="full_name",
                target_column="user_name",
                pii_transform="MASK_NAME",
            ),
            FieldMapping(
                source_table="users",
                source_column="phone",
                target_column="phone",
                pii_transform="MASK_PHONE",
            ),
            FieldMapping(
                source_table="users",
                source_column="email",
                target_column="email",
                pii_transform="MASK_EMAIL",
            ),
            FieldMapping(
                source_table="orders",
                source_column="order_amount",
                target_column="order_amount",
                cast_to="DECIMAL(18,2)",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="orders",
                source_column="order_status",
                target_column="order_status",
            ),
            FieldMapping(
                source_table="orders",
                source_column="order_source",
                target_column="order_source",
            ),
            FieldMapping(
                source_table="orders",
                source_column="updated_at",
                target_column="updated_at",
                cast_to="TIMESTAMPTZ",
            ),
        ],
        target_table="user_orders_wide",
        shadow_table="user_orders_wide__shadow",
        error_table="user_orders_wide_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _wide_quality() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="NEGATIVE_ORDER_AMOUNT",
                column="order_amount",
                sql_predicate="order_amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="订单金额不得为负数",
            )
        ],
        max_rejection_rate=0.20,
    )


def _wide_supervision() -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_read_rows=10_000,
        max_write_bytes=50_000_000,
        max_execution_seconds=120,
        max_amplification_ratio=3.0,
        max_rejection_rate=0.20,
    )


def _wide_source_profiles() -> list[dict[str, Any]]:
    return [
        {
            "table_name": "orders",
            "columns": [
                {"name": "order_id", "data_type": "BIGINT", "nullable": False},
                {"name": "user_id", "data_type": "BIGINT", "nullable": False},
                {"name": "order_amount", "data_type": "DECIMAL(18,2)", "nullable": False},
                {"name": "order_status", "data_type": "VARCHAR(32)", "nullable": False},
                {"name": "order_source", "data_type": "VARCHAR(32)"},
                {"name": "updated_at", "data_type": "DATETIME(6)", "nullable": False},
            ],
            "primary_keys": ["id"],
        },
        {
            "table_name": "users",
            "columns": [
                {"name": "id", "data_type": "BIGINT", "nullable": False},
                {"name": "full_name", "data_type": "VARCHAR(64)", "nullable": False},
                {"name": "phone", "data_type": "VARCHAR(20)", "nullable": False},
                {"name": "email", "data_type": "VARCHAR(128)", "nullable": False},
                {"name": "updated_at", "data_type": "DATETIME(6)"},
            ],
            "primary_keys": ["id"],
        },
    ]


def _wide_target_profile() -> dict[str, Any]:
    return {
        "table_name": "user_orders_wide",
        "columns": [
            {"name": "order_id", "data_type": "BIGINT", "nullable": False},
            {"name": "user_id", "data_type": "BIGINT", "nullable": False},
            {"name": "user_name", "data_type": "VARCHAR(64)", "nullable": False},
            {"name": "phone", "data_type": "VARCHAR(20)"},
            {"name": "email", "data_type": "VARCHAR(128)"},
            {"name": "order_amount", "data_type": "NUMERIC(18,2)", "nullable": False},
            {"name": "order_status", "data_type": "VARCHAR(32)", "nullable": False},
            {"name": "order_source", "data_type": "VARCHAR(32)"},
            {"name": "updated_at", "data_type": "TIMESTAMPTZ", "nullable": False},
        ],
        "primary_keys": ["order_id"],
    }


# ===========================================================================
# T5.3 场景 2 数据面种子：500 条日志，135 条（27%）延迟字段损坏
# ===========================================================================
def _seed_log_source(source_path: Path) -> None:
    create_sqlite_database(
        source_path,
        [
            """
            CREATE TABLE raw_access_logs (
                id INTEGER PRIMARY KEY,
                log_ts TEXT NOT NULL,
                user_id INTEGER,
                client_ip TEXT,
                request_path TEXT,
                http_status INTEGER,
                response_latency_ms TEXT NOT NULL,
                bytes_sent INTEGER
            )
            """
        ],
    )
    rows: list[tuple[Any, ...]] = []
    for identifier in range(1, 501):
        corrupted = identifier % 100 < 27
        rows.append(
            (
                identifier,
                f"2026-02-01T{identifier % 24:02d}:{identifier % 60:02d}:00",
                ((identifier - 1) % 100) + 1,
                f"10.20.{identifier % 200}.{identifier % 250}",
                "/api/v1/orders" if identifier % 2 else "/api/v1/users",
                0 if corrupted else 200,
                "TIMEOUT_CORRUPTED" if corrupted else str(20 + identifier % 380),
                512 + identifier * 8,
            )
        )
    insert_sqlite_rows(
        source_path,
        "INSERT INTO raw_access_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )


def _seed_log_target(target_path: Path) -> None:
    create_sqlite_database(
        target_path,
        [
            """
            CREATE TABLE clean_access_logs (
                log_id INTEGER,
                log_ts TEXT,
                user_id INTEGER,
                client_ip TEXT,
                request_path TEXT,
                http_status INTEGER,
                response_latency_ms TEXT,
                bytes_sent INTEGER
            )
            """,
            "INSERT INTO clean_access_logs VALUES "
            "  (999, '2026-01-01T00:00:00', 1, '10.0.0.1', '/api/v1/health', 200, '100', 42)",
        ],
    )


def _log_plan() -> EtlPlan:
    return EtlPlan(
        source_tables=["raw_access_logs"],
        field_mappings=[
            FieldMapping(
                source_table="raw_access_logs",
                source_column="id",
                target_column="log_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="log_ts",
                target_column="log_ts",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="user_id",
                target_column="user_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="client_ip",
                target_column="client_ip",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="request_path",
                target_column="request_path",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="http_status",
                target_column="http_status",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="response_latency_ms",
                target_column="response_latency_ms",
            ),
            FieldMapping(
                source_table="raw_access_logs",
                source_column="bytes_sent",
                target_column="bytes_sent",
                json_value_kind="NUMBER",
            ),
        ],
        target_table="clean_access_logs",
        shadow_table="clean_access_logs__shadow",
        error_table="clean_access_logs_err",
        primary_keys=["log_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )


def _log_quality() -> QualityContract:
    return QualityContract(
        rules=[
            QualityRule(
                rule_id="INVALID_LATENCY_FORMAT",
                column="response_latency_ms",
                sql_predicate="response_latency_ms <> 'TIMEOUT_CORRUPTED'",
                error_code="ERR_INVALID_LATENCY_FORMAT",
                description="响应延迟必须是合法数字，禁止 TIMEOUT_CORRUPTED 占位值",
            )
        ],
        max_rejection_rate=0.20,
    )


def _log_supervision() -> RuntimeSupervisionContract:
    return RuntimeSupervisionContract(
        max_read_rows=10_000,
        max_write_bytes=50_000_000,
        max_execution_seconds=120,
        max_amplification_ratio=3.0,
        max_rejection_rate=0.20,
    )


def _log_profiles() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    source = [
        {
            "table_name": "raw_access_logs",
            "columns": [
                {"name": "id", "data_type": "BIGINT", "nullable": False},
                {"name": "log_ts", "data_type": "DATETIME(6)", "nullable": False},
                {"name": "user_id", "data_type": "BIGINT"},
                {"name": "client_ip", "data_type": "VARCHAR(45)"},
                {"name": "request_path", "data_type": "VARCHAR(255)"},
                {"name": "http_status", "data_type": "INT"},
                {"name": "response_latency_ms", "data_type": "VARCHAR(32)", "nullable": False},
                {"name": "bytes_sent", "data_type": "BIGINT"},
            ],
            "primary_keys": ["id"],
        }
    ]
    target = {
        "table_name": "clean_access_logs",
        "columns": [
            {"name": "log_id", "data_type": "BIGINT", "nullable": False},
            {"name": "log_ts", "data_type": "TIMESTAMPTZ", "nullable": False},
            {"name": "user_id", "data_type": "BIGINT"},
            {"name": "client_ip", "data_type": "VARCHAR(45)"},
            {"name": "request_path", "data_type": "VARCHAR(255)"},
            {"name": "http_status", "data_type": "INT"},
            {"name": "response_latency_ms", "data_type": "VARCHAR(32)", "nullable": False},
            {"name": "bytes_sent", "data_type": "BIGINT"},
        ],
        "primary_keys": ["log_id"],
    }
    return source, target


def _connection_factory(env: Any, source_path: Path, target_path: Path) -> Any:
    """每次按角色打开**新的**物理连接（Worker 负责关闭，读源库只读）。"""

    def factory(datasource: Any) -> Any:
        if datasource.id == env.source_ds.id:
            return SqliteStreamingConnection(source_path, read_only=True)
        return SqliteStreamingConnection(target_path)

    return factory


def _ledger_payloads(env: Any) -> list[str]:
    return [entry.payload_canonical_json for entry in env.store.ledger]


# ===========================================================================
# T5.3 主验收：Worker 全生命周期（原子发布）+ 监督硬中断 + 受管回滚
# ===========================================================================
async def test_worker_full_lifecycle_and_rollback(workdir: Path) -> None:
    # ------------------------------------------------------------------
    # 1) 场景 1：200 订单（11 条重复 order_id=1）+ 100 用户（PII）
    # ------------------------------------------------------------------
    wide_source = workdir / "wide_source.db"
    wide_target = workdir / "wide_target.db"
    _seed_wide_source(wide_source)
    _seed_wide_target(wide_target)

    env = await build_harness_env(
        plan=_wide_plan(),
        quality=_wide_quality(),
        supervision=_wide_supervision(),
        source_profiles=_wide_source_profiles(),
        target_profile=_wide_target_profile(),
        source_ds_type=DataSourceTypeEnum.MYSQL,
        target_ds_type=DataSourceTypeEnum.POSTGRESQL,
        approx_rows_by_table={"orders": 200, "users": 100},
        pii_columns_by_table={
            "users": [
                {"column": "full_name", "pii_type": "NAME"},
                {"column": "phone", "pii_type": "PHONE"},
                {"column": "email", "pii_type": "EMAIL"},
            ]
        },
        source_secret="Source-Plaintext-Must-Never-Leak",
        target_secret="Target-Plaintext-Must-Never-Leak",
    )
    context = build_worker_context(
        env,
        connection_factory=_connection_factory(env, wide_source, wide_target),
        batch_size=50,
        metrics_sink=None,
    )

    # Worker 端必须拒绝伪造 / 越权的 Capability Token
    commit = await prepare_approve_commit(env)
    run_id = commit.execution_run_id
    forged = commit.capability_jti + ".deadbeef"
    with pytest.raises(HTTPException) as malformed:
        await execute_pipeline_workflow(run_id, forged, context=context)
    assert malformed.value.status_code == 403
    assert env.store.execution_runs[run_id].status is ExecutionStatusEnum.QUEUED

    # Outbox Relay：真实投递 PENDING 事件并驱动数据面执行（测试注入内联 dispatcher）
    relay_report = await outbox_relay_workflow(context, dispatcher=_inline_dispatcher(context))
    assert relay_report.scanned == 1
    assert relay_report.dispatched == 1
    assert relay_report.failed == 0
    assert relay_report.dead_lettered == 0

    run = env.store.execution_runs[run_id]
    assert run.status is ExecutionStatusEnum.SUCCEEDED
    assert run.engine_job_id is not None
    assert run.started_at is not None and run.finished_at is not None
    assert run.read_rows == 190
    assert run.valid_write_rows == 185
    assert run.error_redirect_rows == 5
    assert float(run.rejection_rate) == pytest.approx(5 / 190)

    outbox_event = next(iter(env.store.outbox.values()))
    assert outbox_event.status is OutboxStatusEnum.DISPATCHED
    assert outbox_event.processed_at is not None
    assert outbox_event.event_type == DISPATCH_SEATUNNEL_JOB
    assert env.store.tokens[commit.capability_jti].consumed_by_run_id == run_id

    # 原子 Swap 后的真实行数：正式表 185 / 影子表 0 / 错误表 5
    assert sqlite_table_count(wide_target, "user_orders_wide") == 185
    assert sqlite_table_count(wide_target, "user_orders_wide__shadow") == 0
    assert sqlite_table_count(wide_target, "user_orders_wide_err") == 5
    published = fetch_sqlite_rows(
        wide_target,
        "SELECT * FROM user_orders_wide WHERE order_id IN (1, 2) ORDER BY order_id",
    )
    assert len(published) == 1  # order_id=2 是负金额，已被分流
    assert published[0]["order_id"] == 1
    assert published[0]["order_amount"] == pytest.approx(209.0)  # 11 个版本中的最新值
    assert published[0]["order_status"] == "PAID"
    assert published[0]["user_name"] == "客***1"
    assert published[0]["phone"] == "138****5678"
    assert published[0]["email"] == "u***@example.com"
    error_rows = fetch_sqlite_rows(
        wide_target,
        "SELECT order_id, error_code FROM user_orders_wide_err ORDER BY order_id",
    )
    assert [row["order_id"] for row in error_rows] == [2, 3, 4, 5, 6]
    assert {row["error_code"] for row in error_rows} == {"ERR_NEGATIVE_AMOUNT"}

    # 质量报告：来自真实读写指标
    quality_report = env.store.quality_reports[run_id]
    assert quality_report.swap_executed is True
    assert quality_report.total_read_rows == 190
    assert quality_report.valid_rows == 185
    assert quality_report.error_rows == 5
    assert float(quality_report.rejection_rate) == pytest.approx(5 / 190)
    assert quality_report.error_code_distribution == {"ERR_NEGATIVE_AMOUNT": 5}
    assert len(quality_report.violated_samples_masked) == 5

    # 账本：EXECUTION_STARTED -> ATOMIC_SWAP_PUBLISHED，全链验真通过
    event_types = [entry.event_type for entry in env.store.ledger]
    assert EXECUTION_STARTED in event_types
    assert ATOMIC_SWAP_PUBLISHED in event_types
    swap_entry = next(
        entry for entry in env.store.ledger if entry.event_type == ATOMIC_SWAP_PUBLISHED
    )
    swap_payload = json.loads(swap_entry.payload_canonical_json)
    assert swap_payload["published_rows"] == 185
    assert swap_payload["replaced_rows"] == 1
    assert swap_payload["swap_executed"] is True
    chain_report = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    assert chain_report.is_valid is True
    assert chain_report.total_blocks == len(env.store.ledger)

    # 零明文凭据：账本与诊断中绝不出现源端/目标端口令
    joined_payloads = " ".join(_ledger_payloads(env))
    assert env.source_secret not in joined_payloads
    assert env.target_secret not in joined_payloads

    # 重复投递 / 重复执行都必须被幂等守卫阻断
    assert (await outbox_relay_workflow(context, dispatcher=_inline_dispatcher(context))).scanned == 0
    with pytest.raises(ExecutionWorkflowError) as not_queued:
        await execute_pipeline_workflow(run_id, _issued_pipeline_token(env), context=context)
    assert not_queued.value.code == "EXECUTION_NOT_QUEUED"

    # 已成功发布的运行实例不允许回滚（终态保护）
    with pytest.raises(ExecutionWorkflowError) as not_rollbackable:
        await rollback_execution_workflow(
            run_id,
            env.users["operator"].user_id,
            await _issued_rollback_token(env, run_id),
            context=context,
        )
    assert not_rollbackable.value.code == "EXECUTION_NOT_ROLLBACKABLE"

    # 人工紧急中断同样被终态保护拒绝
    with pytest.raises(ExecutionWorkflowError) as not_abortable:
        await abort_execution_workflow(
            run_id,
            operator_id=env.users["operator"].user_id,
            tenant_id=env.tenant_id,
            reason="已成功的运行不允许中断",
            context=context,
        )
    assert not_abortable.value.code == "EXECUTION_NOT_ABORTABLE"

    # ------------------------------------------------------------------
    # 2) 场景 2：500 条日志中 135 条（27%）延迟字段损坏 → 监督硬中断
    # ------------------------------------------------------------------
    log_source = workdir / "log_source.db"
    log_target = workdir / "log_target.db"
    _seed_log_source(log_source)
    _seed_log_target(log_target)
    log_profiles, log_target_profile = _log_profiles()
    log_env = await build_harness_env(
        plan=_log_plan(),
        quality=_log_quality(),
        supervision=_log_supervision(),
        source_profiles=log_profiles,
        target_profile=log_target_profile,
        approx_rows_by_table={"raw_access_logs": 500},
    )
    log_context = build_worker_context(
        log_env,
        connection_factory=_connection_factory(log_env, log_source, log_target),
        batch_size=500,
        metrics_sink=None,
    )
    log_commit = await prepare_approve_commit(log_env)
    log_run_id = log_commit.execution_run_id
    log_relay = await outbox_relay_workflow(log_context, dispatcher=_inline_dispatcher(log_context))
    assert log_relay.dispatched == 1

    log_run = log_env.store.execution_runs[log_run_id]
    assert log_run.status is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    assert log_run.read_rows == 500
    assert log_run.error_redirect_rows == 135
    assert float(log_run.rejection_rate) == pytest.approx(0.27)
    assert log_run.root_cause_diagnosis_json is not None
    diagnosis = log_run.root_cause_diagnosis_json
    assert diagnosis["breach_type"] == "SUPERVISION_REJECTION_RATE_EXCEEDED"
    assert diagnosis["dominant_error_code"] == "ERR_INVALID_LATENCY_FORMAT"
    assert diagnosis["rejection_rate_actual"] == pytest.approx(0.27)
    assert diagnosis["threshold_limit"] == pytest.approx(0.20)
    assert diagnosis["error_code_distribution"] == {"ERR_INVALID_LATENCY_FORMAT": 135}
    assert diagnosis["pii_masked"] is True

    aborted_report = log_env.store.quality_reports[log_run_id]
    assert aborted_report.swap_executed is False
    assert aborted_report.error_rows == 135

    # 正式表零污染，影子表保留未发布脏数据，错误表记录真实违规行
    assert sqlite_table_count(log_target, "clean_access_logs") == 1
    assert sqlite_table_count(log_target, "clean_access_logs__shadow") == 365
    assert sqlite_table_count(log_target, "clean_access_logs_err") == 135
    assert any(
        entry.event_type == EXECUTION_ABORTED_BY_SUPERVISOR for entry in log_env.store.ledger
    )

    # 回滚 Capability Token 必须是 rollback 工具专用：用 execute_pipeline 的令牌被拒绝
    wrong_tool_token = _issued_pipeline_token(log_env)
    with pytest.raises(HTTPException) as claim_mismatch:
        await rollback_execution_workflow(
            log_run_id,
            log_env.users["operator"].user_id,
            wrong_tool_token,
            context=log_context,
        )
    assert claim_mismatch.value.status_code == 403
    assert claim_mismatch.value.detail == "CAPABILITY_TOKEN_CLAIM_MISMATCH"

    # 受管回滚：清理影子表脏数据，正式表内容 100% 不变
    rollback_token = await _issued_rollback_token(log_env, log_run_id)
    rollback_outcome = await rollback_execution_workflow(
        log_run_id,
        log_env.users["operator"].user_id,
        rollback_token,
        context=log_context,
    )
    assert rollback_outcome.status is ExecutionStatusEnum.ROLLED_BACK
    assert log_env.store.execution_runs[log_run_id].status is ExecutionStatusEnum.ROLLED_BACK
    assert sqlite_table_count(log_target, "clean_access_logs") == 1
    assert sqlite_table_count(log_target, "clean_access_logs__shadow") == 0
    rollback_entry = log_env.store.ledger[-1]
    assert rollback_entry.event_type == MANAGED_ROLLBACK_COMPLETED
    rollback_payload = json.loads(rollback_entry.payload_canonical_json)
    assert rollback_payload["cleaned_shadow_rows"] == 365
    assert rollback_payload["target_intact"] is True
    assert rollback_payload["target_rows_before"] == 1
    assert rollback_payload["target_rows_after"] == 1
    log_chain = await log_env.ledger.verify_tenant_chain(log_env.store, log_env.tenant_id)
    assert log_chain.is_valid is True

    # 重复回滚：终态保护
    with pytest.raises(ExecutionWorkflowError) as rolled_back:
        await rollback_execution_workflow(
            log_run_id,
            log_env.users["operator"].user_id,
            rollback_token,
            context=log_context,
        )
    assert rolled_back.value.code == "EXECUTION_NOT_ROLLBACKABLE"

    # ------------------------------------------------------------------
    # 3) OPERATOR 人工紧急中断：QUEUED 运行实例
    # ------------------------------------------------------------------
    abort_env = await build_harness_env(
        plan=_log_plan(),
        quality=_log_quality(),
        supervision=_log_supervision(),
        source_profiles=log_profiles,
        target_profile=log_target_profile,
        approx_rows_by_table={"raw_access_logs": 500},
    )
    abort_target = workdir / "abort_target.db"
    _seed_log_target(abort_target)
    abort_context = build_worker_context(
        abort_env,
        connection_factory=_connection_factory(abort_env, log_source, abort_target),
        batch_size=500,
    )
    abort_commit = await prepare_approve_commit(abort_env)
    abort_outcome = await abort_execution_workflow(
        abort_commit.execution_run_id,
        operator_id=abort_env.users["operator"].user_id,
        tenant_id=abort_env.tenant_id,
        reason="投产窗口临时取消",
        context=abort_context,
    )
    assert abort_outcome.status is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    assert abort_outcome.quality_report_written is True
    assert sqlite_table_count(abort_target, "clean_access_logs") == 1
    # 中断发生在数据面启动之前：影子表与错误表从未被创建（零写入）
    abort_tables = {
        row["name"]
        for row in fetch_sqlite_rows(
            abort_target,
            "SELECT name FROM sqlite_master WHERE type = 'table'",
        )
    }
    assert "clean_access_logs__shadow" not in abort_tables
    assert "clean_access_logs_err" not in abort_tables
    abort_entry = abort_env.store.ledger[-1]
    assert abort_entry.event_type == EXECUTION_ABORTED_BY_SUPERVISOR
    abort_payload = json.loads(abort_entry.payload_canonical_json)
    assert abort_payload["abort_source"] == "MANUAL_OPERATOR_ABORT"
    assert abort_payload["swap_executed"] is False
    abort_report = abort_env.store.quality_reports[abort_commit.execution_run_id]
    assert abort_report.swap_executed is False
    abort_chain = await abort_env.ledger.verify_tenant_chain(abort_env.store, abort_env.tenant_id)
    assert abort_chain.is_valid is True


def _issued_pipeline_token(env: Any) -> str:
    """签发一枚 execute_pipeline 令牌（仅用于验签路径测试，不落库）。"""
    payload = env.issuer.build_payload(
        tenant_id=env.tenant_id,
        operator_id=env.users["operator"].user_id,
        tool="seatunnel.execute_pipeline",
        environment="PROD",
        preparation_id=uuid.uuid4(),
        preparation_fingerprint=env.store.versions[env.version.id].version_sha256,
        artifact_sha256=env.version.version_sha256,
        scope={},
    )
    token, _signature = env.issuer.encode_payload(payload)
    return token


async def _issued_rollback_token(env: Any, run_id: uuid.UUID) -> str:
    """签发并持久化一枚 ISSUED rollback 令牌，并与该运行实例 ID 绑定。"""
    run = env.store.execution_runs[run_id]
    preparation = env.store.preparations[run.preparation_id]
    issued = await env.issuer.issue(
        env.store,
        tenant_id=env.tenant_id,
        operator_id=env.users["operator"].user_id,
        tool=HARNESS_TOOL_ROLLBACK,
        environment="PROD",
        preparation_id=run.preparation_id,
        preparation_fingerprint=preparation.preparation_fingerprint,
        artifact_sha256=env.version.version_sha256,
        scope={
            "target_table": env.plan.target_table,
            "shadow_table": env.plan.shadow_table,
            "error_table": env.plan.error_table,
            "execution_run_id": str(run_id),
        },
    )
    return issued.token


# ===========================================================================
# T5.4 运行中心 API：列表 / 详情 / 人工中断 / 受管回滚
# ===========================================================================
class _UserSwitcher:
    """测试用可变当前用户（模拟顶部角色切换栏）。"""

    def __init__(self, user: Any) -> None:
        self.user = user

    def __call__(self) -> Any:
        return self.user


class _SqliteRowCounter:
    """``TableRowCounter`` 的文件库实现（真实 COUNT，表不存在时返回 0）。"""

    def __init__(self, target_path: Path) -> None:
        self._path = target_path

    def _count(self, table: str) -> int:
        try:
            return sqlite_table_count(self._path, table)
        except sqlite3.OperationalError:
            return 0

    async def count_tables(self, **kwargs: Any) -> Any:
        return TableRowCounts(
            target_table_row_count=self._count(kwargs["target_table"]),
            shadow_table_row_count=self._count(kwargs["shadow_table"]),
            error_table_row_count=self._count(kwargs["error_table"]),
        )


def _collect_route_paths(routes: Any) -> set[str]:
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


def _build_executions_client(
    env: Any,
    context: Any,
    counter: Any,
) -> tuple[Any, _UserSwitcher]:
    application = FastAPI(title="executions-api-test")
    application.include_router(executions_router)
    switcher = _UserSwitcher(env.users["operator"])
    application.dependency_overrides[get_current_user] = switcher
    application.dependency_overrides[get_execution_store] = lambda: env.store
    application.dependency_overrides[get_worker_context] = lambda: context
    application.dependency_overrides[execution_table_row_counter] = lambda: counter
    application.dependency_overrides[get_tool_broker] = lambda: env.tool_broker
    application.dependency_overrides[get_redis_client] = lambda: env.redis
    return TestClient(application), switcher


def _inline_dispatcher(context: WorkerContext):
    async def _dispatch(event: Any) -> None:
        payload = dict(event.payload_json or {})
        await execute_pipeline_workflow(
            uuid.UUID(str(payload["run_id"])),
            str(payload["capability_token_str"]),
            context=context,
        )

    return _dispatch


async def _run_wide_pipeline(workdir: Path) -> tuple[Any, Any]:
    wide_source = workdir / "api_wide_source.db"
    wide_target = workdir / "api_wide_target.db"
    _seed_wide_source(wide_source)
    _seed_wide_target(wide_target)
    env = await build_harness_env(
        plan=_wide_plan(),
        quality=_wide_quality(),
        supervision=_wide_supervision(),
        source_profiles=_wide_source_profiles(),
        target_profile=_wide_target_profile(),
        approx_rows_by_table={"orders": 200, "users": 100},
        pii_columns_by_table={
            "users": [{"column": "phone", "pii_type": "PHONE"}],
        },
    )
    context = build_worker_context(
        env,
        connection_factory=_connection_factory(env, wide_source, wide_target),
        batch_size=50,
    )
    commit = await prepare_approve_commit(env)
    await outbox_relay_workflow(context, dispatcher=_inline_dispatcher(context))
    return env, context, commit


async def _run_log_pipeline(
    workdir: Path,
    *,
    relay: bool,
    suffix: str = "",
) -> tuple[Any, Any, Any]:
    log_source = workdir / f"api_log_source{suffix}.db"
    log_target = workdir / f"api_log_target{suffix}.db"
    _seed_log_source(log_source)
    _seed_log_target(log_target)
    log_profiles, log_target_profile = _log_profiles()
    env = await build_harness_env(
        plan=_log_plan(),
        quality=_log_quality(),
        supervision=_log_supervision(),
        source_profiles=log_profiles,
        target_profile=log_target_profile,
        approx_rows_by_table={"raw_access_logs": 500},
    )
    context = build_worker_context(
        env,
        connection_factory=_connection_factory(env, log_source, log_target),
        batch_size=500,
    )
    commit = await prepare_approve_commit(env)
    if relay:
        await outbox_relay_workflow(context, dispatcher=_inline_dispatcher(context))
    return env, context, commit


def test_executions_api_routes_and_governance(workdir: Path) -> None:
    wide_env, wide_context, wide_commit = asyncio.run(_run_wide_pipeline(workdir))
    log_env, log_context, log_commit = asyncio.run(_run_log_pipeline(workdir, relay=True))
    queued_env, queued_context, queued_commit = asyncio.run(
        _run_log_pipeline(workdir, relay=False, suffix="_queued")
    )

    # ------------------------------------------------------------ 路由注册
    registered = _collect_route_paths(api_router.routes)
    assert {
        "/api/v1/executions",
        "/api/v1/executions/{run_id}",
        "/api/v1/executions/{run_id}/abort",
        "/api/v1/executions/{run_id}/rollback",
    } <= registered

    # ------------------------------------------- 场景 1：列表与详情（成功发布）
    client, switcher = _build_executions_client(
        wide_env,
        wide_context,
        _SqliteRowCounter(workdir / "api_wide_target.db"),
    )
    listing = client.get("/api/v1/executions")
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["id"] == str(wide_commit.execution_run_id)
    assert item["status"] == "SUCCEEDED"
    assert item["pipeline_name"] == "演示流水线"
    assert item["version_sha256"] == wide_env.version.version_sha256
    assert item["read_rows"] == 190
    assert item["valid_write_rows"] == 185
    assert item["error_redirect_rows"] == 5
    assert "capability_token_str" not in listing.text

    filtered = client.get("/api/v1/executions", params={"status": "SUCCEEDED"})
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    empty_filter = client.get("/api/v1/executions", params={"status": "FAILED_ENGINE"})
    assert empty_filter.json()["total"] == 0

    detail = client.get(f"/api/v1/executions/{wide_commit.execution_run_id}")
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["run"]["status"] == "SUCCEEDED"
    assert detail_body["quality_report"]["swap_executed"] is True
    assert detail_body["quality_report"]["total_read_rows"] == 190
    assert detail_body["quality_report"]["error_code_distribution"] == {"ERR_NEGATIVE_AMOUNT": 5}
    assert detail_body["root_cause_diagnosis"] is None
    assert detail_body["target_table_row_count"] == 185
    assert detail_body["shadow_table_row_count"] == 0
    assert detail_body["error_table_row_count"] == 5
    assert detail_body["live_metrics"]["rejection_rate"] > 0

    # 实时指标序列：必须是 Worker 真实微批采样（Redis List）或 execution_runs
    # 累计值兜底，绝不允许为空、也绝不允许伪造吞吐趋势。
    series = detail_body["metrics_series"]
    assert isinstance(series, list) and len(series) >= 1
    assert series[-1]["read_rows"] == 190
    assert series[-1]["valid_write_rows"] == 185
    assert series[-1]["error_redirect_rows"] == 5
    assert series[-1]["rejection_rate"] == pytest.approx(5 / 190, abs=1e-6)
    assert series[-1]["recorded_at"]

    missing = client.get(f"/api/v1/executions/{uuid.uuid4()}")
    assert missing.status_code == 404
    assert missing.json()["error_code"] == "EXECUTION_RUN_NOT_FOUND"

    # ------------------------------------------------- 权限与终态保护
    switcher.user = wide_env.users["data_approver"]
    forbidden = client.post(
        f"/api/v1/executions/{wide_commit.execution_run_id}/abort",
        json={"reason": "审批人试图中断作业"},
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["error_code"] == "RBAC_OPERATOR_ROLE_REQUIRED"

    switcher.user = wide_env.users["operator"]
    not_abortable = client.post(
        f"/api/v1/executions/{wide_commit.execution_run_id}/abort",
        json={"reason": "已投产的运行不允许中断"},
    )
    assert not_abortable.status_code == 409
    assert not_abortable.json()["error_code"] == "EXECUTION_NOT_ABORTABLE"

    not_rollbackable = client.post(
        f"/api/v1/executions/{wide_commit.execution_run_id}/rollback",
        json={"reason": "已投产的运行不允许回滚"},
    )
    assert not_rollbackable.status_code == 409
    assert not_rollbackable.json()["error_code"] == "EXECUTION_NOT_ROLLBACKABLE"

    # -------------------------------- 场景 2：硬中断详情 + 受管回滚闭环
    log_client, log_switcher = _build_executions_client(
        log_env,
        log_context,
        _SqliteRowCounter(workdir / "api_log_target.db"),
    )
    aborted_detail = log_client.get(f"/api/v1/executions/{log_commit.execution_run_id}")
    assert aborted_detail.status_code == 200, aborted_detail.text
    aborted_body = aborted_detail.json()
    assert aborted_body["run"]["status"] == "ABORTED_BY_SUPERVISOR"
    assert aborted_body["quality_report"]["swap_executed"] is False
    diagnosis = aborted_body["root_cause_diagnosis"]
    assert diagnosis["breach_type"] == "SUPERVISION_REJECTION_RATE_EXCEEDED"
    assert diagnosis["dominant_error_code"] == "ERR_INVALID_LATENCY_FORMAT"
    assert diagnosis["rejection_rate_actual"] == pytest.approx(0.27)
    assert diagnosis["threshold_limit"] == pytest.approx(0.20)
    assert diagnosis["pii_masked"] is True
    assert diagnosis["remediation_suggestions"]
    assert aborted_body["target_table_row_count"] == 1
    assert aborted_body["shadow_table_row_count"] == 365
    assert aborted_body["error_table_row_count"] == 135

    log_switcher.user = log_env.users["operator"]
    rollback_response = log_client.post(
        f"/api/v1/executions/{log_commit.execution_run_id}/rollback",
        json={"reason": "清理影子表未发布脏数据"},
    )
    assert rollback_response.status_code == 200, rollback_response.text
    rollback_body = rollback_response.json()
    assert rollback_body["run"]["status"] == "ROLLED_BACK"
    assert rollback_body["cleaned_shadow_rows"] == 365
    assert rollback_body["shadow_rows_before"] == 365
    assert rollback_body["shadow_rows_after"] == 0
    assert rollback_body["target_rows_before"] == 1
    assert rollback_body["target_rows_after"] == 1
    assert rollback_body["target_intact"] is True
    assert rollback_body["swap_executed"] is False
    assert rollback_body["capability_jti"].startswith("cap_")
    assert re.fullmatch(r"[0-9a-f]{64}", str(rollback_body["ledger_hash"]))
    # 回滚令牌已被 Redis SETNX 预占（防重放），且账本追加了签发事件
    assert (
        log_env.redis.store[log_env.replay_guard.key_for(rollback_body["capability_jti"])]
        == "CONSUMED"
    )
    rollback_entry = log_env.store.ledger[-1]
    assert rollback_entry.event_type == MANAGED_ROLLBACK_COMPLETED
    ledger_chain = asyncio.run(log_env.ledger.verify_tenant_chain(log_env.store, log_env.tenant_id))
    assert ledger_chain.is_valid is True

    repeated = log_client.post(
        f"/api/v1/executions/{log_commit.execution_run_id}/rollback",
        json={},
    )
    assert repeated.status_code == 409
    assert repeated.json()["error_code"] == "EXECUTION_NOT_ROLLBACKABLE"

    # --------------------------- 人工紧急中断：QUEUED 运行实例（真实 API 路径）
    queued_client, queued_switcher = _build_executions_client(
        queued_env,
        queued_context,
        _SqliteRowCounter(workdir / "api_log_target.db"),
    )
    queued_switcher.user = queued_env.users["operator"]
    abort_response = queued_client.post(
        f"/api/v1/executions/{queued_commit.execution_run_id}/abort",
        json={"reason": "投产窗口临时取消，立即中断"},
    )
    assert abort_response.status_code == 200, abort_response.text
    abort_body = abort_response.json()
    assert abort_body["run"]["status"] == "ABORTED_BY_SUPERVISOR"
    assert abort_body["swap_executed"] is False
    assert abort_body["quality_report"]["swap_executed"] is False
    assert abort_body["root_cause_diagnosis"]["engine_error"].startswith("MANUAL_ABORT_BY_OPERATOR")
    assert re.fullmatch(r"[0-9a-f]{64}", str(abort_body["ledger_hash"]))


# ===========================================================================
# Step 0 兼容补丁：SeaTunnel 3.1.0（V2 REST）/ 2.3.x（V1 REST）自适应回退
# ===========================================================================
async def test_seatunnel_rest_v2_v1_adaptive_fallback() -> None:
    requests: list[tuple[str, str]] = []

    def mixed_transport(request: httpx.Request) -> httpx.Response:
        """纯 2.3.x 容器：V2 两个提交路径都 404 -> 全面回退 V1。"""
        path = request.url.path
        requests.append((request.method, path))
        if path == "/overview":
            return httpx.Response(404, json={"message": "not found"})
        if path == "/hazelcast/rest/maps/system-monitoring-information":
            return httpx.Response(200, json={"clusterState": "RUNNING"})
        if path in {"/submit-job", "/seatunnel/api/v1/job/submit", "/job-info/job-v1-fallback"}:
            return httpx.Response(404, json={"message": "not found"})
        if path == "/hazelcast/rest/maps/submit-job":
            assert "jobId" in request.read().decode()
            return httpx.Response(200, json={"jobId": "job-v1-fallback"})
        if path == "/hazelcast/rest/maps/running-job/job-v1-fallback":
            return httpx.Response(
                200,
                json={
                    "jobStatus": "RUNNING",
                    "readRowCount": 190,
                    "writeRowCount": 185,
                    "sinkWriteBytes": 8192,
                    "errorRowCount": 5,
                },
            )
        if path == "/stop-job":
            return httpx.Response(404, json={"message": "not found"})
        if path == "/hazelcast/rest/maps/cancel-job/job-v1-fallback":
            return httpx.Response(200, json={"status": "canceled"})
        return httpx.Response(500, json={"message": f"unexpected {path}"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(mixed_transport)) as hc:
        client = SeaTunnelZetaClient(zeta_rest_url="http://zeta:5801", http_client=hc)
        assert await client.detect_mode() is ExecutionMode.ZETA_REST
        # V2 探活 404、V1 探活命中 -> 版本族判定为 V1
        assert client.api_family is RestApiFamily.V1

        job_id = await client.submit_job("env { job.mode = BATCH }", job_name="compat")
        assert job_id == "job-v1-fallback"
        assert client.api_family is RestApiFamily.V1
        assert ("POST", "/hazelcast/rest/maps/submit-job") in requests

        status = await client.get_job_status(job_id)
        assert status.state == "RUNNING"
        assert status.read_rows == 190
        assert status.write_rows == 185
        assert status.error_rows == 5
        assert ("GET", "/hazelcast/rest/maps/running-job/job-v1-fallback") in requests

        assert await client.cancel_job(job_id) is True
        assert client.job_status(job_id) is JobExecutionStatus.CANCELED
        assert ("POST", "/hazelcast/rest/maps/cancel-job/job-v1-fallback") in requests
        await client.aclose()

    # 纯 3.1.0 容器：三个动作全部命中 V2，且不再访问 V1 路径
    v2_paths: list[str] = []

    def v2_only_transport(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        v2_paths.append(path)
        if path == "/overview":
            return httpx.Response(200, json={"status": "ok"})
        if path == "/submit-job":
            return httpx.Response(200, json={"jobId": "job-v2-only"})
        if path == "/job-info/job-v2-only":
            return httpx.Response(200, json={"jobStatus": "FINISHED"})
        if path == "/stop-job":
            return httpx.Response(200, json={"status": "stopped"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(v2_only_transport)) as hc:
        client = SeaTunnelZetaClient(zeta_rest_url="http://zeta:5801", http_client=hc)
        await client.detect_mode()
        assert client.api_family is RestApiFamily.V2
        job_id = await client.submit_job("env { job.mode = BATCH }")
        assert job_id == "job-v2-only"
        assert (await client.get_job_status(job_id)).state == "FINISHED"
        assert await client.cancel_job(job_id) is True
        await client.aclose()
    assert not any(path.startswith("/hazelcast") for path in v2_paths)

    # 3.1.0 的别名提交路径 /seatunnel/api/v1/job/submit：仍属 V2 版本族
    alias_paths: list[str] = []

    def alias_only_transport(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        alias_paths.append(path)
        if path == "/overview":
            return httpx.Response(200, json={"status": "ok"})
        if path == "/submit-job":
            return httpx.Response(404, json={"message": "not found"})
        if path == "/seatunnel/api/v1/job/submit":
            return httpx.Response(200, json={"jobId": "job-v2-alias"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(alias_only_transport)) as hc:
        client = SeaTunnelZetaClient(zeta_rest_url="http://zeta:5801", http_client=hc)
        await client.detect_mode()
        assert await client.submit_job("env { job.mode = BATCH }") == "job-v2-alias"
        assert client.api_family is RestApiFamily.V2
        await client.aclose()
    assert "/seatunnel/api/v1/job/submit" in alias_paths
    assert not any(path.startswith("/hazelcast") for path in alias_paths)

    # 未启动 Zeta 容器 / 连接超时：无缝回退内置 Embedded Streaming Runner
    def unreachable_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("connect timeout", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(unreachable_transport)) as hc:
        client = SeaTunnelZetaClient(zeta_rest_url="http://zeta:5801", http_client=hc)
        assert await client.detect_mode() is ExecutionMode.EMBEDDED
        await client.aclose()

    # 未配置 REST 地址时直接使用嵌入式执行器（本地靶场默认路径）
    offline = SeaTunnelZetaClient()
    assert await offline.detect_mode() is ExecutionMode.EMBEDDED
    await offline.aclose()

    # 显式 ZETA_REST 且端口不可达：不得静默降级（暴露配置问题）
    async with httpx.AsyncClient(transport=httpx.MockTransport(unreachable_transport)) as hc:
        strict = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            mode=ExecutionMode.ZETA_REST,
            http_client=hc,
        )
        assert await strict.detect_mode() is ExecutionMode.ZETA_REST
        await strict.aclose()


# ===========================================================================
# 运行中心实时指标序列（Redis List 采样 + 行级累计值兜底）
# ===========================================================================
async def test_execution_metrics_series_round_trip_and_fallback() -> None:
    """吞吐曲线数据源：真实微批采样优先，Redis 故障/无采样时退化但绝不伪造。"""
    import uuid as _uuid
    from types import SimpleNamespace

    from app.api.v1.executions import _load_metrics_series
    from app.core.redis_client import (
        clear_redis_client_cache,
        redis_metrics_series_key,
        redis_metrics_snapshot_key,
        validate_redis_url,
    )
    from app.worker.seatunnel_client import BatchMetricsSnapshot
    from app.worker.tasks import build_redis_metrics_sink
    from support_fakes import FakeRedis

    run_id = _uuid.uuid4()
    redis = FakeRedis()
    sink = build_redis_metrics_sink(redis)

    first = BatchMetricsSnapshot(
        read_rows=50,
        valid_write_rows=48,
        error_redirect_rows=2,
        write_bytes=2048,
        elapsed_seconds=2.0,
        rejection_rate=0.04,
        amplification_ratio=1.0,
    )
    second = BatchMetricsSnapshot(
        read_rows=100,
        valid_write_rows=95,
        error_redirect_rows=5,
        write_bytes=4096,
        elapsed_seconds=4.0,
        rejection_rate=0.05,
        amplification_ratio=1.0,
    )
    await sink(run_id, first)
    await sink(run_id, second)

    # 最新快照仍写入 Hash（运行中心 live_metrics 的既有契约）
    assert (await redis.hgetall(redis_metrics_snapshot_key(run_id)))["read_rows"] == 100
    # 历史采样按时间顺序写入 List
    assert len(await redis.lrange(redis_metrics_series_key(run_id), 0, -1)) == 2

    run = SimpleNamespace(
        id=run_id,
        started_at=None,
        finished_at=None,
        updated_at=None,
        created_at=None,
        read_rows=100,
        valid_write_rows=95,
        error_redirect_rows=5,
        write_bytes=4096,
        avg_throughput_rps=25.0,
        rejection_rate=0.05,
        amplification_ratio=1.0,
    )
    points = await _load_metrics_series(redis, run)
    assert [point.read_rows for point in points] == [50, 100]
    assert points[-1].avg_throughput_rps == pytest.approx(25.0)
    assert points[-1].rejection_rate == pytest.approx(0.05)

    # Redis 未注入 / 无采样：退化为 execution_runs 行上真实累计指标（单点）
    fallback = await _load_metrics_series(None, run)
    assert len(fallback) == 1
    assert fallback[0].read_rows == 100
    assert fallback[0].avg_throughput_rps == pytest.approx(25.0)

    # Redis 故障：旁路降级，详情接口仍返回兜底点而不是 500
    class _BrokenRedis:
        async def lrange(self, *_args: object, **_kwargs: object) -> list[object]:
            raise RuntimeError("redis down")

    degraded = await _load_metrics_series(_BrokenRedis(), run)
    assert len(degraded) == 1
    assert degraded[0].read_rows == 100

    # Redis URL 校验：非法 scheme 失败关闭，且异常 detail 绝不回显凭据。
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as invalid:
        validate_redis_url("http://:secret@redis:6379/0")
    assert invalid.value.status_code == 503
    assert invalid.value.detail == "REDIS_CLIENT_UNAVAILABLE"
    assert "secret" not in str(invalid.value.detail)

    clear_redis_client_cache()


# ===========================================================================
# 自然语言推导的质量规则必须能被数据面真实执行（B 修复的端到端证明）
# ===========================================================================
async def test_nl_derived_quality_rule_is_executed_by_data_plane(workdir: Path) -> None:
    """需求文本推导出的谓词必须真的分流数据，而不是只停留在 Schema 里。"""
    source_path = workdir / "nl_rule_source.db"
    target_path = workdir / "nl_rule_target.db"
    _seed_shop_source(source_path)
    _seed_shop_target(target_path)

    plan = _shop_plan()
    target_profile = ProfileTable(
        table_name="order_wide",
        columns=(
            ProfileColumn(
                name="order_id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
            ),
            ProfileColumn(name="status", data_type="VARCHAR", nullable=True),
            ProfileColumn(name="amount", data_type="DECIMAL", nullable=True),
        ),
        primary_keys=("order_id",),
        pii_columns={},
    )
    mappings = [
        {
            "source_table": mapping.source_table,
            "source_column": mapping.source_column,
            "target_column": mapping.target_column,
        }
        for mapping in plan.field_mappings
    ]
    derived = derive_quality_rules_from_request(
        "汇总订单与用户，只保留 status 为 'PAID' 的记录",
        mappings,
        target_profile,
    )
    assert [(rule["column"], rule["sql_predicate"]) for rule in derived] == [
        ("status", "status = 'PAID'")
    ]
    quality = QualityContract(
        rules=[QualityRule(**rule) for rule in derived],
        max_rejection_rate=0.20,
    )

    source = SqliteStreamingConnection(source_path, read_only=True)
    target = SqliteStreamingConnection(target_path)
    client = SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED)
    try:
        result = await client.execute(
            plan=plan,
            quality=quality,
            source_connection=source,
            target_connection=target,
            batch_size=50,
        )
        assert result.status is JobExecutionStatus.FINISHED
        # 去重后 4 行；status='' 的 order_id=1003 被推导规则分流
        assert result.metrics.valid_write_rows == 3
        assert result.metrics.error_redirect_rows == 1
        assert result.metrics.rejection_rate == pytest.approx(0.25)

        error_rows = _fetch_rows(
            target_path,
            "SELECT order_id, error_code, rule_expr FROM order_wide_err",
        )
        assert [row["order_id"] for row in error_rows] == [1003]
        assert error_rows[0]["error_code"] == derived[0]["error_code"]
        assert error_rows[0]["rule_expr"] == "status = 'PAID'"
    finally:
        await source.close()
        await target.close()
        await client.aclose()


# ===========================================================================
# SeaTunnel REST 提交契约（3.1.0 V2 / 2.3.x V1）
# ===========================================================================
async def test_seatunnel_submit_job_v2_uses_official_hocon_contract() -> None:
    """V2（3.1.0）：format/jobId/jobName 走 query，body 为原始 HOCON 文本。"""
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["request"] = request
        return httpx.Response(200, json={"jobId": "job-v2-contract"})

    hocon = (
        'env { job.mode = "BATCH" }\n'
        'source { Jdbc { password = "${SECRET_SOURCE_PASSWORD}" } }\n'
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            http_client=http_client,
        )
        job_id = await client.submit_job(
            hocon,
            job_name="contract-job",
            secrets={"SECRET_SOURCE_PASSWORD": "s3cr3t-pw"},
        )
        assert job_id == "job-v2-contract"
        await client.aclose()

    request = captured["request"]
    assert request.method == "POST"
    assert request.url.path == "/submit-job"
    assert dict(request.url.params) == {
        "format": "hocon",
        "jobName": "contract-job",
    }
    assert request.headers["content-type"].startswith("text/plain")
    body = request.content.decode("utf-8")
    assert "${SECRET_SOURCE_PASSWORD}" not in body
    assert 'password = "s3cr3t-pw"' in body


async def test_seatunnel_submit_job_v1_uses_multipart_form() -> None:
    """V1（2.3.x）：V2 路径 404 后回退 Hazelcast multipart（config 文件 part）。"""
    captured: dict[str, Any] = {"requests": []}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["requests"].append(request)
        if request.url.path in {"/submit-job", "/seatunnel/api/v1/job/submit"}:
            return httpx.Response(404, json={"message": "not found"})
        if request.url.path == "/hazelcast/rest/maps/submit-job":
            captured["v1"] = request
            return httpx.Response(200, json={"jobId": "job-v1-multipart"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            http_client=http_client,
        )
        job_id = await client.submit_job(
            'env { job.mode = "BATCH" }\n',
            job_name="v1-job",
        )
        assert job_id == "job-v1-multipart"
        await client.aclose()

    request = captured["v1"]
    assert request.headers["content-type"].startswith("multipart/form-data")
    body = request.content.decode("utf-8", errors="replace")
    assert 'name="config"' in body
    assert 'filename="job.conf"' in body
    assert 'name="jobName"' in body
    assert 'name="jobId"' in body
    assert 'job.mode = "BATCH"' in body


async def test_seatunnel_submit_job_accepts_numeric_engine_job_id() -> None:
    """SeaTunnel 3.x 返回 long 型 jobId（JSON 数字），必须正确转成字符串。"""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jobId": 862976196311253000})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = SeaTunnelZetaClient(
            zeta_rest_url="http://zeta:5801",
            http_client=http_client,
        )
        job_id = await client.submit_job(
            'env { job.mode = "BATCH" }\n',
            job_name="numeric-job",
        )
        assert job_id == "862976196311253000"
        await client.aclose()


def test_celery_task_runner_disposes_engine_between_event_loops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Celery 每个任务新建事件循环；必须释放 AsyncEngine，避免旧连接跨循环复用。"""
    from app.worker import tasks as worker_tasks

    disposed: list[str] = []

    async def fake_dispose() -> None:
        disposed.append("disposed")

    monkeypatch.setattr(worker_tasks, "dispose_engine", fake_dispose)

    async def _ok() -> int:
        return 42

    assert worker_tasks._run_celery_async(_ok()) == 42
    assert disposed == ["disposed"]

    async def _boom() -> None:
        raise RuntimeError("task failed")

    with pytest.raises(RuntimeError):
        worker_tasks._run_celery_async(_boom())
    # 失败路径同样必须释放，否则下一个任务仍会踩旧连接。
    assert disposed == ["disposed", "disposed"]
