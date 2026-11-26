"""端到端集成测试：对接真实 Docker Compose 靶场（MySQL -> SeaTunnel Zeta -> PostgreSQL）。

默认离线回归（``pytest -m "not integration"``）会自动跳过本文件；
仅在启动 ``docker-compose`` 靶场、API 与 Worker 且设置 ``BENCHMARK_ENV=real`` 时执行。
"""

from __future__ import annotations

import os
import uuid

import pytest

from app.scripts.e2e_real import (
    RealStackApi,
    run_scenario1_real,
    run_scenario2_real,
    seed_real_stack,
)

pytestmark = pytest.mark.integration


def _real_stack_enabled() -> bool:
    return os.environ.get("BENCHMARK_ENV", "").strip().lower() == "real"


@pytest.mark.skipif(
    not _real_stack_enabled(),
    reason="需要真实 Docker Compose 靶场与 BENCHMARK_ENV=real",
)
async def test_e2e_real_sync_swap_and_dirty_circuit_breaker() -> None:
    suffix = uuid.uuid4().hex[:8]
    api = RealStackApi()
    try:
        stack = await seed_real_stack(api, suffix=suffix)

        # 1) 主链路：MySQL -> Zeta -> PostgreSQL 质量分流 + 影子表原子 Swap
        s1 = await run_scenario1_real(api, stack=stack)
        detail1 = s1["detail"]
        run1 = detail1["run"]
        quality1 = detail1["quality_report"]
        assert run1["status"] == "SUCCEEDED"
        assert s1["engine_job_id"]
        assert quality1["swap_executed"] is True
        assert detail1["target_table_row_count"] > 0
        assert detail1["shadow_table_row_count"] == 0
        assert detail1["error_table_row_count"] >= 5
        assert s1["audit"]["total"] >= 1

        # 2) 脏数据熔断主链路：触发运行时硬中断并执行受管回滚，正式表零污染
        s2 = await run_scenario2_real(api, stack=stack)
        assert s2["aborted_status"] == "ABORTED_BY_SUPERVISOR"
        detail2 = s2["detail"]
        assert detail2["run"]["status"] == "ROLLED_BACK"
        assert detail2["quality_report"]["swap_executed"] is False
        assert detail2["root_cause_diagnosis"] is not None
        assert detail2["target_table_row_count"] == 0
        assert detail2["shadow_table_row_count"] == 0
    finally:
        await api.close()
