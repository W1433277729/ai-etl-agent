"""Phase 7：L2 真实 SeaTunnel 链路 Benchmark（需 Docker 靶场 + API/Worker）。

默认 ``pytest tests`` **不会**执行本文件（``@pytest.mark.integration`` +
``BENCHMARK_ENV=real`` 双闸门）。运行方式：

```bash
make benchmark-real
# 等价于 BENCHMARK_ENV=real pytest tests/test_phase7_real_benchmark.py -m integration
```

前置条件：``make up``、``make api``、``make worker``、``make beat`` 均已启动，
且 ``SEATUNNEL_EXECUTION_MODE=ZETA_REST``。
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.integration


def _integration_enabled() -> bool:
    return os.environ.get("BENCHMARK_ENV", "").strip().lower() == "real"


@pytest.mark.skipif(
    not _integration_enabled(),
    reason="需要 BENCHMARK_ENV=real（真实 MySQL -> Zeta -> PostgreSQL 靶场）",
)
async def test_l2_real_benchmark_end_to_end() -> None:
    from app.benchmark.real_environment import create_real_benchmark_environment
    from app.benchmark.runner import BenchmarkRunner
    from app.core.config import Settings

    settings = Settings()

    async def l2_factory() -> object:
        return await create_real_benchmark_environment(
            target_database_url=settings.target_database_url,
            api_base=settings.benchmark_api_base,
        )

    async def local_factory() -> object:
        raise RuntimeError("L2-only 运行不应构造本地离线环境")

    runner = BenchmarkRunner(
        environment_factory=local_factory,  # type: ignore[arg-type]
        l2_environment_factory=l2_factory,  # type: ignore[arg-type]
        environment_mode="real",
    )
    report = await runner.run_suite(["L2_REAL_E2E"])

    failures = [
        (result.case_code, result.failure_reason)
        for result in report.case_results
        if not result.passed
    ]
    assert report.total_cases == 3
    assert report.passed_cases == 3, failures

    scenario1 = report.result_for("L2-01")
    assert scenario1 is not None
    assert scenario1.evidence["engine_job_id"], "执行记录缺少真实 engine_job_id"
    assert scenario1.evidence["status"] == "SUCCEEDED"
    assert scenario1.evidence["swap_executed"] is True
    assert scenario1.evidence["read_rows"] == 191
    assert scenario1.evidence["target_rows"] == 186
    assert scenario1.evidence["shadow_rows"] == 0
    assert scenario1.evidence["error_rows"] == 5
    assert abs(float(scenario1.evidence["rejection_rate"]) - (5 / 191)) < 1e-6

    scenario2 = report.result_for("L2-02")
    assert scenario2 is not None
    assert scenario2.evidence["aborted_status"] == "ABORTED_BY_SUPERVISOR"
    assert scenario2.evidence["final_status"] == "ROLLED_BACK"
    assert scenario2.evidence["error_rows"] == 135
    assert scenario2.evidence["target_rows"] == 0
    assert scenario2.evidence["shadow_rows"] == 0
    distribution = scenario2.evidence["error_code_distribution"]
    assert distribution.get("ERR_RESPONSE_LATENCY_MS_INVALID_VALUE") == 135

    ledger = report.result_for("L2-03")
    assert ledger is not None
    assert ledger.evidence["total_blocks"] >= 4
    assert ledger.evidence["environment"] == "real"

    assert report.generation_accuracy_pct == pytest.approx(0.0)
    assert report.supervision_hit_rate_pct == pytest.approx(100.0)
