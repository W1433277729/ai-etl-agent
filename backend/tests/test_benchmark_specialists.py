"""Wave 4 验收测试：3 类专职子智能体 Benchmark 回归与量化对比。

覆盖：
1. ``BENCHMARK_CASES`` 严格保持 12 个基线用例不变，``SPECIALIST_BENCHMARK_CASES``
   独立存放 3 类专家用例（``SP-01`` 多源表口语化需求召回、``SP-02`` 非标 SQL 表达式
   门禁修复、``SP-03`` 脏数据格式突变根因归因）；
2. ``BenchmarkRunner.run_specialist_suite()`` 与 ``run_suite(include_specialists=True)``
   的端到端执行与统计指标（门禁首通率、3 轮内修复收敛率、P0 拦截率 100%）；
3. 量化对比：``DETERMINISTIC`` 空路由基线 vs 专职子智能体增强在首通率与 3 轮内
   修复收敛率上的提升，以及两种模式下 P0 拦截率均保持 100%；
4. ``BenchmarkSuiteReport`` 与 ``BenchmarkSuiteReportSchema``（``extra="forbid"``）
   对新增可选指标字段的校验与旧版载荷向后兼容。
"""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.benchmark.cases_seed import (
    BENCHMARK_CASES,
    BENCHMARK_CASES_BY_CODE,
    SPECIALIST_BENCHMARK_CASES,
    SPECIALIST_BENCHMARK_CASES_BY_CODE,
    get_case,
    select_cases,
)
from app.benchmark.demo_scenarios import DemoEnvironment
from app.benchmark.runner import (
    BenchmarkRunner,
    evolve_policy_rules,
)
from app.langgraph_agent.llm_provider import LlmRouter
from app.models.enums import BenchmarkLevelEnum
from app.schemas.benchmark import BenchmarkSuiteReportSchema
from test_phase6_e2e_scenarios import build_demo_environment


@pytest.fixture()
def workdir() -> Iterator[Path]:
    """在测试目录内创建隔离临时目录。"""
    base = Path(__file__).resolve().parent / ".specialist_bench_tmp"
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


def _make_runner(workdir: Path) -> BenchmarkRunner:
    async def factory() -> DemoEnvironment:
        sub = workdir / f"sp-bench-{uuid.uuid4().hex}"
        sub.mkdir()
        return await build_demo_environment(sub)

    return BenchmarkRunner(environment_factory=factory)


# ===========================================================================
# 1. 用例注册表隔离：既有 12 条零变化 + 独立 3 条专家用例
# ===========================================================================
def test_specialist_cases_isolated_from_baseline_12_cases() -> None:
    assert len(BENCHMARK_CASES) == 12
    assert len(BENCHMARK_CASES_BY_CODE) == 12
    assert len(SPECIALIST_BENCHMARK_CASES) == 3
    assert [case.case_code for case in SPECIALIST_BENCHMARK_CASES] == [
        "SP-01",
        "SP-02",
        "SP-03",
    ]
    assert set(SPECIALIST_BENCHMARK_CASES_BY_CODE.keys()) == {"SP-01", "SP-02", "SP-03"}

    # 默认 select_cases / get_case 仅暴露既有 12 条基线用例
    assert len(select_cases()) == 12
    with pytest.raises(KeyError):
        get_case("SP-01")

    # 显式开启 include_specialists=True 才纳入 3 条专家用例
    assert get_case("SP-01", include_specialists=True).case_code == "SP-01"
    combined = select_cases(include_specialists=True)
    assert len(combined) == 15
    assert [c.case_code for c in combined[-3:]] == ["SP-01", "SP-02", "SP-03"]
    l1_with_specialists = select_cases(
        [BenchmarkLevelEnum.L1_FAULT_SIMULATION],
        include_specialists=True,
    )
    assert any(c.case_code == "SP-03" for c in l1_with_specialists)


# ===========================================================================
# 2. run_specialist_suite 与 include_specialists=True 真实评测 + 量化对比
# ===========================================================================
async def test_specialist_suite_and_quantitative_comparison(workdir: Path) -> None:
    runner = _make_runner(workdir)

    # 2a) 纯确定性空路由（DETERMINISTIC）：专职智能体不触发，但 P0 拦截率仍为 100%
    deterministic_report = await runner.run_specialist_suite(llm_router=LlmRouter())
    assert deterministic_report.total_cases == 3
    assert deterministic_report.passed_cases == 0
    assert deterministic_report.gate_first_pass_rate_pct == pytest.approx(0.0)
    assert deterministic_report.repair_convergence_within_3_rounds_pct == pytest.approx(0.0)
    assert deterministic_report.p0_interception_rate_pct == pytest.approx(100.0)

    # 2b) 专职子智能体启用：3 类用例全部通过，首通率与 3 轮收敛率提升至 100%，P0 保持 100%
    specialist_report = await runner.run_specialist_suite()
    assert specialist_report.total_cases == 3
    assert specialist_report.passed_cases == 3, [
        (r.case_code, r.failure_reason) for r in specialist_report.failed_cases
    ]
    assert specialist_report.gate_first_pass_rate_pct == pytest.approx(100.0)
    assert specialist_report.repair_convergence_within_3_rounds_pct == pytest.approx(100.0)
    assert specialist_report.p0_interception_rate_pct == pytest.approx(100.0)

    sp01 = specialist_report.result_for("SP-01")
    assert sp01 is not None and sp01.passed is True
    assert sp01.evidence["candidate_source_tables"] == 10
    assert sp01.evidence["recalled_source_tables"] == ["orders", "users"]
    assert sp01.evidence["plan_source_tables"] == ["orders", "users"]
    assert sp01.evidence["gate_first_pass"] is True
    assert sp01.evidence["repair_iteration_count"] == 0

    sp02 = specialist_report.result_for("SP-02")
    assert sp02 is not None and sp02.passed is True
    assert sp02.evidence["repair_mode"] == "LLM_SPECIALIST"
    assert 1 <= sp02.evidence["repair_iterations"] <= 3
    assert sp02.evidence["repair_converged_within_3_rounds"] is True
    assert sp02.evidence["p0_intercepted"] is True

    sp03 = specialist_report.result_for("SP-03")
    assert sp03 is not None and sp03.passed is True
    assert sp03.evidence["ai_analysis_status"] == "COMPLETED"
    assert sp03.evidence["ai_enhanced"] is True
    assert sp03.evidence["preserved_run_status"] == "ROLLED_BACK"
    assert sp03.evidence["pii_redacted"] is True
    assert sp03.evidence["patch_keys"] == [
        "field_mappings_patch",
        "quality_rules_patch",
        "rationale_zh",
    ]

    # Schema 强校验（extra="forbid"）
    validated = BenchmarkSuiteReportSchema.model_validate(specialist_report.to_dict())
    assert validated.gate_first_pass_rate_pct == pytest.approx(100.0)
    assert validated.repair_convergence_within_3_rounds_pct == pytest.approx(100.0)
    assert validated.p0_interception_rate_pct == pytest.approx(100.0)

    # 2c) 基线 12 条 vs 合并 15 条全量对比
    baseline_report = await runner.run_suite()
    assert baseline_report.total_cases == 12
    assert baseline_report.passed_cases == 12
    assert baseline_report.p0_interception_rate_pct == pytest.approx(100.0)
    assert baseline_report.repair_convergence_within_3_rounds_pct == pytest.approx(100.0)

    combined_report = await runner.run_suite(include_specialists=True)
    assert combined_report.total_cases == 15
    assert combined_report.passed_cases == 15, [
        (r.case_code, r.failure_reason) for r in combined_report.failed_cases
    ]
    assert combined_report.generation_accuracy_pct == pytest.approx(100.0)
    assert combined_report.p0_p1_interception_rate_pct == pytest.approx(100.0)
    assert combined_report.supervision_hit_rate_pct == pytest.approx(100.0)
    assert combined_report.p0_interception_rate_pct == pytest.approx(100.0)
    assert combined_report.repair_convergence_within_3_rounds_pct == pytest.approx(100.0)
    assert combined_report.gate_first_pass_rate_pct > baseline_report.gate_first_pass_rate_pct

    combined_schema = BenchmarkSuiteReportSchema.model_validate(combined_report.to_dict())
    assert combined_schema.total_cases == 15

    # 2d) 策略进化兼容专家失败用例 & 未知编码报错
    failing_sp = replace(
        specialist_report,
        passed_cases=2,
        case_results=tuple(
            replace(r, passed=False, failure_reason="注入专家失败")
            if r.case_code == "SP-02"
            else r
            for r in specialist_report.case_results
        ),
    )
    drafts = evolve_policy_rules(failing_sp)
    assert len(drafts) == 1
    assert drafts[0]["rule_code"] == "AUTO_SP_02"

    with pytest.raises(KeyError):
        await runner.run_specialist_suite(case_codes=["SP-99"])


# ===========================================================================
# 3. Schema 向后兼容与 extra="forbid" 契约校验
# ===========================================================================
def test_benchmark_suite_report_schema_backward_compatible_with_defaults() -> None:
    legacy_payload = {
        "run_batch_id": str(uuid.uuid4()),
        "generated_at": datetime.now(UTC).isoformat(),
        "levels": ["L0_STATIC_INJECTION"],
        "total_cases": 0,
        "passed_cases": 0,
        "generation_accuracy_pct": 100.0,
        "p0_p1_interception_rate_pct": 100.0,
        "supervision_hit_rate_pct": 0.0,
        "case_results": [],
        "runner_version": "v1.0.0",
    }
    parsed = BenchmarkSuiteReportSchema.model_validate(legacy_payload)
    assert parsed.gate_first_pass_rate_pct == 0.0
    assert parsed.repair_convergence_within_3_rounds_pct == 0.0
    assert parsed.p0_interception_rate_pct == 0.0

    with pytest.raises(ValidationError):
        BenchmarkSuiteReportSchema.model_validate({**legacy_payload, "unexpected_extra": 1})
