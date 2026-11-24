"""真实 L2 Benchmark 环境：MySQL -> SeaTunnel Zeta -> PostgreSQL。

与 ``backend/app/scripts/e2e_real.py`` 复用同一套真实链路调用；本模块只负责：

1. 在每次 Benchmark 运行前清空目标端三视图表，保证行数断言可重复；
2. 通过控制面 API 完成两个场景的「生成 -> 冻结 -> 四眼审批 -> Commit -> 轮询」；
3. 把 API 响应投影为 ``DemoScenarioResult``，供 ``BenchmarkRunner`` 的 L2 用例断言。

前置条件（见交接文档）：``docker compose up -d``、API/Worker 已启动、
``SEATUNNEL_EXECUTION_MODE=ZETA_REST``。
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Final

from app.benchmark.demo_scenarios import DemoScenarioResult
from app.benchmark.environment import LedgerVerification
from app.models.enums import ExecutionStatusEnum
from app.scripts.e2e_real import (
    RealScenarioHandle,
    RealStackApi,
    RealStackError,
    run_scenario1_real,
    run_scenario2_real,
    seed_real_stack,
    verify_ledger,
)

__all__ = ["RealStackEnvironment", "build_real_benchmark_environment"]

logger = logging.getLogger(__name__)

_TARGET_DW_TABLES: Final[tuple[str, ...]] = (
    "dw.orders_real",
    "dw.orders_real__shadow",
    "dw.orders_real_err",
    "dw.clean_access_logs",
    "dw.clean_access_logs__shadow",
    "dw.clean_access_logs_err",
)


def _libpq_dsn(database_url: str) -> str:
    dsn = database_url.strip()
    for prefix in (
        "postgresql+asyncpg://",
        "postgresql+psycopg://",
        "postgresql+psycopg2://",
    ):
        if dsn.startswith(prefix):
            return "postgresql://" + dsn[len(prefix) :]
    return dsn


async def truncate_target_tables(database_url: str) -> None:
    """清空 L2 三视图表（Benchmark 专用；不影响正式数据卷之外的对象）。"""
    import asyncpg

    connection = await asyncpg.connect(_libpq_dsn(database_url))
    try:
        await connection.execute(
            "TRUNCATE " + ", ".join(_TARGET_DW_TABLES) + " RESTART IDENTITY"
        )
    finally:
        await connection.close()


@dataclass(slots=True)
class RealStackEnvironment:
    """真实链路环境（L2 三个用例共享同一套运行结果）。"""

    api: RealStackApi
    suffix: str
    target_database_url: str
    kind: str = "real"
    _stack: dict[str, Any] | None = field(default=None, repr=False)
    _scenario1: dict[str, Any] | None = field(default=None, repr=False)
    _scenario2: dict[str, Any] | None = field(default=None, repr=False)
    _ledger: dict[str, Any] | None = field(default=None, repr=False)

    # ---------------------------------------------------------------- lifecycle
    async def setup(self) -> None:
        await truncate_target_tables(self.target_database_url)
        self._stack = await seed_real_stack(self.api, suffix=self.suffix)

    async def close(self) -> None:
        try:
            await truncate_target_tables(self.target_database_url)
        except Exception as exc:  # noqa: BLE001 —— 清理失败只记录类型
            logger.warning("real_benchmark_cleanup_failed error=%s", type(exc).__name__)
        finally:
            await self.api.close()

    def _require_stack(self) -> dict[str, Any]:
        if self._stack is None:
            raise RealStackError("real benchmark stack not initialized")
        return self._stack

    # ---------------------------------------------------------------- scenarios
    async def run_scenario1(self) -> DemoScenarioResult:
        if self._scenario1 is None:
            self._scenario1 = await run_scenario1_real(self.api, stack=self._require_stack())
        payload = self._scenario1
        detail = payload["detail"]
        handle: RealScenarioHandle = payload["handle"]
        # 每次场景结束后重新验真，确保 L2-03 看到包含本场景事件的最新账本链。
        self._ledger = None
        ledger = await self.verify_ledger()
        return _to_demo_result(
            scenario="SCENARIO_1_REAL_WIDE_TABLE_ATOMIC_PUBLISH",
            detail=detail,
            ledger=ledger,
            handle=handle,
        )

    async def run_scenario2(self) -> DemoScenarioResult:
        if self._scenario2 is None:
            self._scenario2 = await run_scenario2_real(self.api, stack=self._require_stack())
        payload = self._scenario2
        detail = payload["detail"]
        handle: RealScenarioHandle = payload["handle"]
        self._ledger = None
        ledger = await self.verify_ledger()
        return _to_demo_result(
            scenario="SCENARIO_2_REAL_DIRTY_LOG_HARD_ABORT_AND_ROLLBACK",
            detail=detail,
            ledger=ledger,
            handle=handle,
            aborted_status=ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
        )

    async def verify_ledger(self) -> dict[str, Any]:
        if self._ledger is not None:
            return self._ledger
        stack = self._require_stack()
        report = await verify_ledger(self.api, auditor=stack["auditor"])
        listing = await self.api.call(
            "GET",
            "/harness/ledger",
            token=stack["auditor"],
            params={"limit": 500},
        )
        items = list(listing.get("items") or [])
        verification = LedgerVerification(
            is_valid=bool(report.get("is_valid")),
            total_blocks=int(report.get("total_blocks") or len(items)),
            head_hash=str(report.get("head_hash") or ""),
            event_types=[str(item.get("event_type") or "") for item in items],
            recomputed_blocks=int(report.get("total_blocks") or len(items)),
            verified_signatures=int(report.get("total_blocks") or len(items)),
        )
        self._ledger = verification.to_dict()
        return self._ledger


def _to_demo_result(
    *,
    scenario: str,
    detail: dict[str, Any],
    ledger: dict[str, Any],
    handle: RealScenarioHandle,
    aborted_status: ExecutionStatusEnum | None = None,
) -> DemoScenarioResult:
    run = dict(detail.get("run") or {})
    quality = dict(detail.get("quality_report") or {})
    status_value = str(run.get("status") or "FAILED_ENGINE")
    return DemoScenarioResult(
        scenario=scenario,
        execution_run_id=uuid.UUID(str(run.get("id") or uuid.uuid4())),
        status=ExecutionStatusEnum(status_value),
        read_rows=int(run.get("read_rows") or 0),
        valid_write_rows=int(run.get("valid_write_rows") or 0),
        error_redirect_rows=int(run.get("error_redirect_rows") or 0),
        rejection_rate=float(
            quality.get("rejection_rate")
            if quality.get("rejection_rate") is not None
            else (run.get("rejection_rate") or 0.0)
        ),
        swap_executed=bool(quality.get("swap_executed")),
        target_table_rows=int(detail.get("target_table_row_count") or 0),
        shadow_table_rows=int(detail.get("shadow_table_row_count") or 0),
        error_table_rows=int(detail.get("error_table_row_count") or 0),
        ledger_event_types=list(ledger.get("event_types") or []),
        ledger_valid=bool(ledger.get("is_valid")),
        ledger_head_hash=str(ledger.get("head_hash") or ""),
        diagnosis=detail.get("root_cause_diagnosis"),
        clarification_request=handle.chat.get("clarification_request"),
        aborted_status=aborted_status,
        error_code_distribution=dict(quality.get("error_code_distribution") or {}),
        engine_job_id=str(run.get("engine_job_id") or "") or None,
    )


def build_real_benchmark_environment(
    *,
    target_database_url: str,
    api_base: str | None = None,
    suffix: str | None = None,
) -> RealStackEnvironment:
    """构造真实环境；调用方负责 ``await setup()`` / ``await close()``。"""
    resolved_suffix = suffix or uuid.uuid4().hex[:8]
    api = RealStackApi(base=api_base) if api_base else RealStackApi()
    return RealStackEnvironment(
        api=api,
        suffix=resolved_suffix,
        target_database_url=target_database_url,
    )


async def create_real_benchmark_environment(
    *,
    target_database_url: str,
    api_base: str | None = None,
    suffix: str | None = None,
) -> RealStackEnvironment:
    """构造并初始化真实环境（清空目标表 + 创建数据源/元数据/流水线）。"""
    environment = build_real_benchmark_environment(
        target_database_url=target_database_url,
        api_base=api_base,
        suffix=suffix,
    )
    await environment.setup()
    return environment
