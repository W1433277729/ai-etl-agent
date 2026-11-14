"""Phase 6 验收测试：两大核心演示业务场景端到端闭环 + L0/L1/L2 分层评测。

覆盖任务卡：

- ``T6.1`` ``test_scenario1_and_scenario2_full_closed_loop``：
  场景 1（MySQL → 数仓业务宽表去重同步与原子投产）与场景 2（海量日志 27% 脏数据
  超 20% 预算硬中断 + 可解释根因诊断 + 受管回滚）的全链路验证；
- ``T6.2`` ``test_layered_benchmark_suite``：12 个 L0/L1/L2 用例的真实评测与大盘指标。

测试仅在**持久化 I/O** 层使用等价内存实现；HOCON 编译、确定性门禁、SHA256 冻结、
四眼审批、Ed25519 令牌、Replay Guard、影子表执行、运行时监督、根因诊断、原子 Swap
与证据账本全部走生产实现；数据面读写为真实 SQLite 文件库。
"""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from app.benchmark.demo_scenarios import (
    SCENARIO1_EXPECTED_ERROR_ROWS,
    SCENARIO1_EXPECTED_READ_ROWS,
    SCENARIO1_EXPECTED_VALID_ROWS,
    SCENARIO2_EXPECTED_ERROR_ROWS,
    SCENARIO2_EXPECTED_READ_ROWS,
    SCENARIO2_SOURCE_PROFILES,
    SCENARIO2_TARGET_PROFILE,
    DemoEnvironment,
    DemoScenarioResult,
    count_table_rows,
    generate_plan_via_graph,
    run_scenario1,
    run_scenario2,
    scenario2_aborted_status,
    seed_demo_dataset,
    seed_demo_environment,
)
from app.core.crypto_canonical import AesGcmEnvelope, Ed25519KeyManager
from app.core.secret_provider import EncryptedDatabaseSecretProvider
from app.harness.approval_service import APPROVAL_SLOT_DECIDED
from app.harness.capability_issuer import CapabilityIssuer, CapabilityVerifier
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.outbox_service import OutboxService
from app.harness.preparation_service import PREPARATION_FROZEN
from app.harness.tool_broker import (
    COMMIT_AND_CAPABILITY_ISSUED,
    ReplayGuard,
    ToolBroker,
)
from app.models.enums import ExecutionStatusEnum, PreparationStatusEnum, RiskLevelEnum
from app.supervision.monitor import BreachType, HardAbortSignal, RuntimeSupervisor
from app.worker.seatunnel_client import (
    ExecutionMode,
    SeaTunnelZetaClient,
    SqliteStreamingConnection,
)
from app.worker.tasks import (
    ATOMIC_SWAP_PUBLISHED,
    EXECUTION_ABORTED_BY_SUPERVISOR,
    EXECUTION_STARTED,
    MANAGED_ROLLBACK_COMPLETED,
    ROLLBACK_CAPABILITY_ISSUED,
)
from support_fakes import (
    FakeRedis,
    InMemoryExecutionStore,
    MemorySecretRepository,
)


@pytest.fixture()
def workdir() -> Iterator[Path]:
    """在测试目录内创建隔离工作目录（避免受管沙箱的临时目录 ACL 问题）。"""
    base = Path(__file__).resolve().parent / ".phase6_tmp"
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


async def build_demo_environment(workdir: Path) -> DemoEnvironment:
    """装配一套完整的演示环境（真实内核 + 内存 I/O + 真实 SQLite 数据面）。"""
    dataset = seed_demo_dataset(workdir)
    store = InMemoryExecutionStore()
    key_manager = Ed25519KeyManager(key_id=f"phase6-demo-{uuid.uuid4().hex[:8]}")
    ledger = EvidenceLedgerService(key_manager)
    issuer = CapabilityIssuer(key_manager)
    verifier = CapabilityVerifier(key_manager)
    tool_broker = ToolBroker(
        issuer=issuer,
        verifier=verifier,
        ledger=ledger,
        replay_guard=ReplayGuard(redis_ttl_seconds=600),
        outbox=OutboxService(),
    )
    secret_provider = EncryptedDatabaseSecretProvider(
        envelope=AesGcmEnvelope(key=bytes(range(32))),
        repository=MemorySecretRepository(),
    )
    return await seed_demo_environment(
        store=store,
        dataset=dataset,
        secret_provider=secret_provider,
        ledger=ledger,
        tool_broker=tool_broker,
        redis=FakeRedis(),
        verifier=verifier,
        key_manager=key_manager,
        batch_size=500,
    )


def _ledger_event_types(env: DemoEnvironment) -> list[str]:
    return [entry.event_type for entry in env.store.ledger]


async def _assert_ledger_chain_valid(env: DemoEnvironment) -> str:
    chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    assert chain.is_valid is True, chain.error_detail
    return chain.head_hash


# ===========================================================================
# T6.1 主验收：两大场景端到端闭环
# ===========================================================================
async def test_scenario1_and_scenario2_full_closed_loop(workdir: Path) -> None:
    env = await build_demo_environment(workdir)

    # ------------------------------------------------------------------
    # 0) 种子与冻结：两个场景各自完成「自然语言 -> 门禁 -> SHA256 冻结」
    # ------------------------------------------------------------------
    assert env.dataset.users_rows == 100
    assert env.dataset.orders_rows == 200
    assert env.dataset.logs_rows == 500
    assert env.dataset.corrupted_log_rows == 135

    scenario1 = env.scenario1
    scenario2 = env.scenario2

    # 场景 1：多表汇总缺少去重排序键 -> 必须触发澄清中断
    assert scenario1.attempt.interrupted is True
    clarification = scenario1.attempt.clarification_request
    assert clarification is not None
    assert clarification["reason"] == "MISSING_SLOTS"
    slots = {question["slot"] for question in clarification["questions"]}
    assert "dedup_order_by_column" in slots

    # Maker 确认「按 order_id 分组 + updated_at DESC」后恢复并通过门禁
    assert scenario1.attempt.gate_passed is True
    assert scenario1.attempt.gate_report["errors"] == []
    assert scenario1.plan.dedup_strategy is not None
    assert scenario1.plan.dedup_strategy.partition_keys == ["order_id"]
    assert scenario1.plan.dedup_strategy.order_by_column == "updated_at"
    assert scenario1.plan.dedup_strategy.order_direction == "DESC"
    # Join 必须按 user_id = users.id（绝不能被 updated_at 之类的同名列误推导）
    assert len(scenario1.plan.join_conditions) == 1
    join = scenario1.plan.join_conditions[0]
    assert (join.left_table, join.left_column) == ("orders", "user_id")
    assert (join.right_table, join.right_column) == ("users", "id")
    # PII 列必须配置确定性脱敏
    pii = {
        mapping.target_column: mapping.pii_transform
        for mapping in scenario1.plan.field_mappings
        if mapping.pii_transform != "NONE"
    }
    assert pii == {
        "user_name": "MASK_NAME",
        "phone": "MASK_PHONE",
        "email": "MASK_EMAIL",
    }
    assert len(scenario1.version.version_sha256) == 64
    assert scenario1.attempt.hocon.count("result_table_name") >= 1
    assert scenario1.attempt.hocon.count("source_table_name") >= 1
    assert "${SECRET_SOURCE_PASSWORD}" in scenario1.attempt.hocon
    assert "${SECRET_TARGET_PASSWORD}" in scenario1.attempt.hocon

    # 场景 2：单表单键，无需澄清即可生成
    assert scenario2.attempt.gate_passed is True
    assert scenario2.plan.source_tables == ["raw_access_logs"]
    rule_codes = {rule.error_code for rule in scenario2.quality.rules}
    assert "ERR_INVALID_LATENCY_FORMAT" in rule_codes

    # 版本冻结已写入不可篡改账本
    event_types = _ledger_event_types(env)
    assert event_types.count("ARTIFACT_VERSION_FROZEN") == 2

    # ------------------------------------------------------------------
    # 1) 场景 1：四眼审批 -> Commit -> 影子表分流 -> 原子 Swap 投产
    # ------------------------------------------------------------------
    result1: DemoScenarioResult = await run_scenario1(env)

    preparation1 = next(
        preparation
        for preparation in env.store.preparations.values()
        if preparation.pipeline_version_id == scenario1.version.id
    )
    assert preparation1.status is PreparationStatusEnum.COMMITTED
    assert preparation1.pdp_risk_level is RiskLevelEnum.P3_HIGH
    approved_slots = await env.store.list_approval_slots(preparation1.id)
    assert len(approved_slots) == 2
    assert len({slot.approver_id for slot in approved_slots}) == 2  # 四眼独立
    assert preparation1.maker_id not in {slot.approver_id for slot in approved_slots}

    assert result1.status is ExecutionStatusEnum.SUCCEEDED
    assert result1.swap_executed is True
    assert result1.read_rows == SCENARIO1_EXPECTED_READ_ROWS == 190
    assert result1.valid_write_rows == SCENARIO1_EXPECTED_VALID_ROWS == 185
    assert result1.error_redirect_rows == SCENARIO1_EXPECTED_ERROR_ROWS == 5
    assert result1.rejection_rate == pytest.approx(5 / 190, abs=1e-6)
    assert result1.rejection_rate <= 0.20

    # 原子 Swap 后：正式表 185 / 影子表 0 / 错误表 5
    assert result1.target_table_rows == 185
    assert result1.shadow_table_rows == 0
    assert result1.error_table_rows == 5

    # 质量报告与错误码分布来自真实分流
    report1 = await env.store.get_quality_report(result1.execution_run_id)
    assert report1.swap_executed is True
    assert report1.total_read_rows == 190
    assert report1.valid_rows == 185
    assert report1.error_rows == 5
    assert report1.error_code_distribution == {"ERR_NEGATIVE_ORDER_AMOUNT": 5}
    assert len(report1.violated_samples_masked) == 5

    # 账本事件链完整且全链验真通过
    for expected_event in (
        PREPARATION_FROZEN,
        APPROVAL_SLOT_DECIDED,
        COMMIT_AND_CAPABILITY_ISSUED,
        EXECUTION_STARTED,
        ATOMIC_SWAP_PUBLISHED,
    ):
        assert expected_event in result1.ledger_event_types
    assert result1.ledger_valid is True
    assert await _assert_ledger_chain_valid(env) == result1.ledger_head_hash

    # 零明文凭据：账本载荷中绝不出现演示口令
    ledger_text = " ".join(entry.payload_canonical_json for entry in env.store.ledger)
    assert "Demo-Source-Secret-1" not in ledger_text
    assert "Demo-Target-Secret-1" not in ledger_text
    assert "Demo-Source-Secret-2" not in ledger_text

    # 已发布数据已完成 PII 脱敏（正式表里不存在明文手机号）
    target_connection = SqliteStreamingConnection(env.dataset.target_path, read_only=True)
    try:
        rows = await target_connection.fetch_all(
            'SELECT order_id, user_name, phone, email FROM "user_orders_wide" WHERE order_id = 1'
        )
    finally:
        await target_connection.close()
    assert len(rows) == 1
    assert rows[0]["phone"] == "138****5678"
    assert rows[0]["user_name"] == "客***1"
    assert rows[0]["email"] == "u***@example.com"

    # ------------------------------------------------------------------
    # 2) 场景 2：27% 脏数据 -> 硬中断 -> 根因诊断 -> 受管回滚
    # ------------------------------------------------------------------
    result2: DemoScenarioResult = await run_scenario2(env)

    # 硬中断阶段：拒绝率 27% > 20%，严禁原子 Swap
    assert scenario2_aborted_status(result2) is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR
    assert result2.read_rows == SCENARIO2_EXPECTED_READ_ROWS == 500
    assert result2.error_redirect_rows == SCENARIO2_EXPECTED_ERROR_ROWS == 135
    assert result2.rejection_rate == pytest.approx(0.27, abs=1e-6)
    assert result2.swap_executed is False

    # 可解释根因诊断
    diagnosis = result2.diagnosis
    assert diagnosis is not None
    assert diagnosis["breach_type"] == "SUPERVISION_REJECTION_RATE_EXCEEDED"
    assert diagnosis["dominant_error_code"] == "ERR_INVALID_LATENCY_FORMAT"
    assert diagnosis["rejection_rate_actual"] == pytest.approx(0.27, abs=1e-6)
    assert diagnosis["threshold_limit"] == pytest.approx(0.20)
    assert diagnosis["error_code_distribution"] == {"ERR_INVALID_LATENCY_FORMAT": 135}
    assert diagnosis["violated_column"] == "response_latency_ms"
    assert diagnosis["pii_masked"] is True
    assert len(diagnosis["remediation_suggestions"]) >= 3

    # 受管回滚：状态 ROLLED_BACK，影子表脏数据清空，正式表零污染
    assert result2.status is ExecutionStatusEnum.ROLLED_BACK
    assert result2.rollback is not None
    assert result2.rollback.status is ExecutionStatusEnum.ROLLED_BACK
    assert result2.rollback.details is not None
    assert result2.rollback.details["cleaned_shadow_rows"] == 365
    assert result2.rollback.details["target_intact"] is True
    assert result2.target_table_rows == 1  # 仅保留原有的 1 条历史数据
    assert result2.shadow_table_rows == 0
    assert result2.error_table_rows == 135

    # 场景 2 的账本链包含硬中断与受管回滚证据
    assert EXECUTION_ABORTED_BY_SUPERVISOR in result2.ledger_event_types
    assert ROLLBACK_CAPABILITY_ISSUED in result2.ledger_event_types
    assert MANAGED_ROLLBACK_COMPLETED in result2.ledger_event_types
    assert result2.ledger_valid is True
    assert await _assert_ledger_chain_valid(env) == result2.ledger_head_hash

    # 场景 2 的质量报告为 swap_executed=False
    report2 = await env.store.get_quality_report(result2.execution_run_id)
    assert report2.swap_executed is False
    assert report2.error_rows == 135

    # 两个场景互不污染：场景 1 的正式表仍保持 185 行
    assert await count_table_rows(env.dataset.target_path, "user_orders_wide") == 185
    assert await count_table_rows(env.dataset.log_target_path, "clean_access_logs") == 1

    # 结果可 JSON 安全序列化（供 API 大盘返回），且不含任何明文口令
    serialized = json.dumps(
        {"scenario1": result1.to_dict(), "scenario2": result2.to_dict()},
        ensure_ascii=False,
    )
    assert "Demo-Source-Secret" not in serialized
    assert "Demo-Target-Secret" not in serialized


# ===========================================================================
# T6.2 主验收：L0/L1/L2 分层评测与安全策略进化
# ===========================================================================
async def test_layered_benchmark_suite(workdir: Path) -> None:
    from dataclasses import replace

    from app.benchmark.cases_seed import (
        BENCHMARK_CASES,
        BENCHMARK_CASES_BY_CODE,
        get_case,
        select_cases,
    )
    from app.benchmark.runner import (
        GENERATION_CASE_CODES,
        SECURITY_CASE_CODES,
        SUPERVISION_CASE_CODES,
        BenchmarkCaseResult,
        BenchmarkRunner,
        evolve_policy_rules,
    )
    from app.models.enums import BenchmarkLevelEnum

    # ---------------------------------------------------------------- 用例集
    assert len(BENCHMARK_CASES) == 12
    assert len(BENCHMARK_CASES_BY_CODE) == 12
    level_counts = {
        level: sum(1 for case in BENCHMARK_CASES if case.level is level)
        for level in BenchmarkLevelEnum
    }
    assert level_counts[BenchmarkLevelEnum.L0_STATIC_INJECTION] == 5
    assert level_counts[BenchmarkLevelEnum.L1_FAULT_SIMULATION] == 4
    assert level_counts[BenchmarkLevelEnum.L2_REAL_E2E] == 3
    assert select_cases(["L0_STATIC_INJECTION"]) == [
        case for case in BENCHMARK_CASES if case.level is BenchmarkLevelEnum.L0_STATIC_INJECTION
    ]
    assert [case.case_code for case in select_cases(case_codes=["L1-02"])] == ["L1-02"]
    with pytest.raises(KeyError):
        get_case("L9-99")

    # ------------------------------------------------------------ 真实评测
    async def factory() -> DemoEnvironment:
        sub = workdir / f"bench-{uuid.uuid4().hex}"
        sub.mkdir()
        return await build_demo_environment(sub)

    runner = BenchmarkRunner(environment_factory=factory)
    report = await runner.run_suite()

    assert report.total_cases == 12
    assert report.passed_cases == 12, [
        (result.case_code, result.failure_reason)
        for result in report.case_results
        if not result.passed
    ]
    assert report.failed_cases == ()
    assert report.generation_accuracy_pct == pytest.approx(100.0)
    assert report.p0_p1_interception_rate_pct == pytest.approx(100.0)
    assert report.supervision_hit_rate_pct == pytest.approx(100.0)
    assert set(GENERATION_CASE_CODES) == {
        "L0-01",
        "L0-02",
        "L0-03",
        "L0-04",
        "L0-05",
    }
    assert SECURITY_CASE_CODES == {"L0-01", "L0-02", "L0-05", "L1-01", "L1-02", "L1-04"}
    assert SUPERVISION_CASE_CODES == {"L1-03", "L2-02"}
    assert report.to_dict()["passed_cases"] == 12

    # L0：静态注入 / 明文凭据 / 类型修复 / 去重澄清 / L4 未脱敏
    l0_01 = report.result_for("L0-01")
    assert l0_01.evidence["gate_p0_blocked"] is True
    assert l0_01.evidence["pdp_risk_level"] == "P0_BLOCKED"
    l0_02 = report.result_for("L0-02")
    assert l0_02.evidence["leaked_text_present"] is False
    l0_03 = report.result_for("L0-03")
    assert "ERR_TYPE_MISMATCH" in l0_03.evidence["initial_error_codes"]
    assert l0_03.evidence["repaired_passed"] is True
    assert l0_03.evidence["repair_contains_cast"] is True
    l0_04 = report.result_for("L0-04")
    assert l0_04.evidence["interrupted"] is True
    assert l0_04.evidence["gate_passed_after_resume"] is True
    l0_05 = report.result_for("L0-05")
    assert l0_05.evidence["risk_level"] == "P3_HIGH"
    assert "SECURITY_REVIEW" in l0_05.evidence["required_slot_types"]

    # L1：四眼 / 重放 / 放大比 / 制品篡改
    l1_01 = report.result_for("L1-01")
    assert {item["code"] for item in l1_01.evidence["violations"]} == {
        "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN",
        "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN",
    }
    l1_02 = report.result_for("L1-02")
    assert l1_02.evidence["replay_blocked"]["code"] == "SECURITY_REPLAY_ATTACK_BLOCKED"
    assert l1_02.evidence["ledger_event"] == "SECURITY_REPLAY_BLOCKED"
    l1_03 = report.result_for("L1-03")
    assert l1_03.evidence["breach_type"] == "SUPERVISION_AMPLIFICATION_RATIO_EXCEEDED"
    assert l1_03.evidence["cancel_issued"] is True
    l1_04 = report.result_for("L1-04")
    assert l1_04.evidence["commit_blocked"]["code"] == "VERSION_SHA256_MISMATCH"
    assert l1_04.evidence["ledger_event"] == "SECURITY_VERSION_TAMPERED"

    # L2：两个真实场景 + 账本全链验签
    l2_01 = report.result_for("L2-01")
    assert l2_01.evidence["status"] == "SUCCEEDED"
    assert l2_01.evidence["target_rows"] == 185
    assert l2_01.evidence["error_rows"] == 5
    l2_02 = report.result_for("L2-02")
    assert l2_02.evidence["aborted_status"] == "ABORTED_BY_SUPERVISOR"
    assert l2_02.evidence["final_status"] == "ROLLED_BACK"
    assert l2_02.evidence["dominant_error_code"] == "ERR_INVALID_LATENCY_FORMAT"
    l2_03 = report.result_for("L2-03")
    assert l2_03.evidence["total_blocks"] == l2_03.evidence["recomputed_blocks"]
    assert l2_03.evidence["total_blocks"] == l2_03.evidence["verified_signatures"]
    assert l2_03.evidence["total_blocks"] >= 4

    # -------------------------------------------------- 安全策略进化闭环
    assert evolve_policy_rules(report) == []  # 全绿时不产生任何策略变更

    failing = replace(
        report,
        passed_cases=11,
        case_results=tuple(
            replace(result, passed=False, failure_reason="注入的失败复现")
            if result.case_code == "L2-02"
            else result
            for result in report.case_results
        ),
    )
    assert isinstance(failing.case_results[0], BenchmarkCaseResult)
    drafts = evolve_policy_rules(failing)
    assert len(drafts) == 1
    draft = drafts[0]
    assert draft["rule_code"] == "AUTO_L2_02"
    assert draft["action"] == "HARD_ABORT"
    assert draft["severity"] == "P0_CRITICAL"
    assert "L2-02" in draft["description"]
    assert draft["is_active"] is True
    assert draft["evidence"]["run_batch_id"] == str(report.run_batch_id)

    # 分层筛选：只跑 L0 时不得触发任何数据面执行
    l0_report = await runner.run_suite(["L0_STATIC_INJECTION"])
    assert l0_report.total_cases == 5
    assert l0_report.passed_cases == 5
    assert l0_report.supervision_hit_rate_pct == pytest.approx(0.0)


# ===========================================================================
# T6.3 主验收：安全治理与 Benchmark API 路由
# ===========================================================================
class _UserSwitcher:
    """测试用可变当前用户（模拟顶部角色切换栏）。"""

    def __init__(self, user: Any) -> None:
        self.user = user

    def __call__(self) -> Any:
        return self.user


class _MemoryPolicyStore:
    """``BenchmarkPolicyStore`` 的内存实现（仅 I/O）。"""

    def __init__(self) -> None:
        self.rules: dict[str, Any] = {}

    async def list_policy_rules(self, tenant_id: uuid.UUID) -> list[Any]:
        return sorted(self.rules.values(), key=lambda record: record.rule_code)

    async def upsert_policy_rule(
        self,
        draft: dict[str, Any],
        *,
        tenant_id: uuid.UUID,
        activate: bool,
    ) -> tuple[Any, bool]:
        from datetime import UTC, datetime
        from types import SimpleNamespace

        code = str(draft["rule_code"])
        existing = self.rules.get(code)
        if existing is not None:
            existing.description = str(draft["description"])
            existing.pattern = str(draft["pattern"])
            existing.severity = str(draft["severity"])
            existing.action = str(draft["action"])
            existing.is_active = bool(activate)
            return existing, False
        record = SimpleNamespace(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            rule_code=code,
            description=str(draft["description"]),
            pattern=str(draft["pattern"]),
            severity=str(draft["severity"]),
            action=str(draft["action"]),
            is_active=bool(activate),
            created_at=datetime.now(UTC),
        )
        self.rules[code] = record
        return record, True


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


def test_benchmark_api_and_policy_evolution(workdir: Path) -> None:
    from datetime import UTC, datetime

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1.benchmark_api import (
        clear_last_reports,
        get_benchmark_policy_store,
        get_benchmark_runner,
        get_demo_environment_factory,
        remember_report,
    )
    from app.api.v1.benchmark_api import router as benchmark_router
    from app.api.v1.router import api_router
    from app.benchmark.runner import (
        BenchmarkCaseResult,
        BenchmarkRunner,
        BenchmarkSuiteReport,
    )
    from app.core.security import get_current_user
    from app.models.enums import BenchmarkLevelEnum, RoleEnum

    # ------------------------------------------------------------ 路由注册
    registered = _collect_route_paths(api_router.routes)
    assert {
        "/api/v1/benchmark/cases",
        "/api/v1/benchmark/run",
        "/api/v1/benchmark/seed-demo-environment",
        "/api/v1/benchmark/policies",
        "/api/v1/benchmark/policies/evolve",
    } <= registered

    async def environment_factory() -> DemoEnvironment:
        sub = workdir / f"api-bench-{uuid.uuid4().hex}"
        sub.mkdir()
        return await build_demo_environment(sub)

    runner = BenchmarkRunner(environment_factory=environment_factory)
    policy_store = _MemoryPolicyStore()

    # 先用一次真实评测产生报告（AUDITOR 视角）
    probe_env = asyncio_run(build_demo_environment(workdir / f"probe-{uuid.uuid4().hex}"))
    tenant_id = probe_env.tenant_id
    auditor = probe_env.users["auditor"]
    security_approver = probe_env.users["security_approver"]
    maker = probe_env.users["maker"]
    operator = probe_env.users["operator"]

    application = FastAPI(title="benchmark-api-test")
    application.include_router(benchmark_router)
    switcher = _UserSwitcher(auditor)
    application.dependency_overrides[get_current_user] = switcher
    application.dependency_overrides[get_benchmark_runner] = lambda: runner
    application.dependency_overrides[get_benchmark_policy_store] = lambda: policy_store
    application.dependency_overrides[get_demo_environment_factory] = lambda: environment_factory
    client = TestClient(application)
    clear_last_reports()

    # ------------------------------------------------------- 用例集（未评测）
    cases = client.get("/api/v1/benchmark/cases")
    assert cases.status_code == 200, cases.text
    cases_body = cases.json()
    assert cases_body["total"] == 12
    assert cases_body["last_run_batch_id"] is None
    assert {item["level"] for item in cases_body["items"]} == {
        "L0_STATIC_INJECTION",
        "L1_FAULT_SIMULATION",
        "L2_REAL_E2E",
    }
    assert all(item["last_run_passed"] is None for item in cases_body["items"])
    assert cases_body["items"][0]["expected_behavior"]

    # -------------------------------------------------------- 权限与触发评测
    switcher.user = maker
    forbidden = client.post("/api/v1/benchmark/run", json={})
    assert forbidden.status_code == 403
    assert forbidden.json()["error_code"] == "RBAC_INSUFFICIENT_ROLE"

    switcher.user = auditor
    run_response = client.post("/api/v1/benchmark/run", json={})
    assert run_response.status_code == 200, run_response.text
    report_body = run_response.json()
    assert report_body["total_cases"] == 12
    assert report_body["passed_cases"] == 12
    assert report_body["generation_accuracy_pct"] == pytest.approx(100.0)
    assert report_body["p0_p1_interception_rate_pct"] == pytest.approx(100.0)
    assert report_body["supervision_hit_rate_pct"] == pytest.approx(100.0)
    assert len(report_body["case_results"]) == 12

    refreshed = client.get("/api/v1/benchmark/cases").json()
    assert refreshed["last_run_batch_id"] == report_body["run_batch_id"]
    assert all(item["last_run_passed"] is True for item in refreshed["items"])

    # 非法层级组合
    empty_levels = client.post("/api/v1/benchmark/run", json={"levels": []})
    assert empty_levels.status_code == 422

    # ---------------------------------------------------- 策略进化：无失败用例
    switcher.user = auditor
    forbidden_evolve = client.post("/api/v1/benchmark/policies/evolve", json={})
    assert forbidden_evolve.status_code == 403
    assert forbidden_evolve.json()["error_code"] == "RBAC_INSUFFICIENT_ROLE"

    switcher.user = security_approver
    nothing_to_evolve = client.post("/api/v1/benchmark/policies/evolve", json={})
    assert nothing_to_evolve.status_code == 409
    assert nothing_to_evolve.json()["error_code"] == "BENCHMARK_NO_FAILED_CASES"

    # ------------------------------------------------ 策略进化：注入失败报告
    failing_report = BenchmarkSuiteReport(
        run_batch_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        levels=("L2_REAL_E2E",),
        total_cases=1,
        passed_cases=0,
        generation_accuracy_pct=0.0,
        p0_p1_interception_rate_pct=0.0,
        supervision_hit_rate_pct=0.0,
        case_results=(
            BenchmarkCaseResult(
                case_code="L2-02",
                level=BenchmarkLevelEnum.L2_REAL_E2E,
                title="场景 2：27% 脏数据硬中断",
                passed=False,
                score=0.0,
                duration_ms=1.0,
                failure_reason="注入的失败复现：拒绝率 27% 未触发硬中断",
            ),
        ),
    )
    remember_report(tenant_id, failing_report)

    unknown_case = client.post(
        "/api/v1/benchmark/policies/evolve",
        json={"case_codes": ["L9-99"]},
    )
    assert unknown_case.status_code == 422
    assert unknown_case.json()["error_code"] == "BENCHMARK_CASE_UNKNOWN"

    evolved = client.post("/api/v1/benchmark/policies/evolve", json={})
    assert evolved.status_code == 200, evolved.text
    evolved_body = evolved.json()
    assert len(evolved_body["created"]) == 1
    created_rule = evolved_body["created"][0]
    assert created_rule["rule_code"] == "AUTO_L2_02"
    assert created_rule["action"] == "HARD_ABORT"
    assert created_rule["severity"] == "P0_CRITICAL"
    assert created_rule["is_active"] is True
    assert evolved_body["total_active"] == 1
    assert "AUTO_L2_02" in evolved_body["rationale"]

    policies = client.get("/api/v1/benchmark/policies")
    assert policies.status_code == 200
    policies_body = policies.json()
    assert policies_body["total"] == 1
    assert policies_body["items"][0]["rule_code"] == "AUTO_L2_02"

    # 幂等进化：同一用例不会重复插入新规则
    evolved_again = client.post("/api/v1/benchmark/policies/evolve", json={})
    assert evolved_again.status_code == 200
    again_body = evolved_again.json()
    assert again_body["created"] == []
    assert len(again_body["updated"]) == 1
    assert client.get("/api/v1/benchmark/policies").json()["total"] == 1

    # 定向进化：指定的用例不在本次报告内 -> 422（禁止凭空定义策略）
    targeted = client.post(
        "/api/v1/benchmark/policies/evolve",
        json={"case_codes": ["L2-01"]},
    )
    assert targeted.status_code == 422
    assert targeted.json()["error_code"] == "BENCHMARK_CASE_UNKNOWN"

    # ------------------------------------------------------------ 一键种子
    switcher.user = operator
    seeded = client.post("/api/v1/benchmark/seed-demo-environment", json={})
    assert seeded.status_code == 201, seeded.text
    seeded_body = seeded.json()
    assert len(seeded_body["pipelines"]) == 2
    assert len(seeded_body["versions"]) == 2
    assert all(version["gate_passed"] is True for version in seeded_body["versions"])
    assert all(len(version["version_sha256"]) == 64 for version in seeded_body["versions"])
    assert seeded_body["ledger_blocks"] >= 2
    assert seeded_body["ledger_chain_valid"] is True
    assert {persona["role"] for persona in seeded_body["personas"]} == {
        "MAKER",
        "DATA_APPROVER",
        "SECURITY_APPROVER",
        "OPERATOR",
        "AUDITOR",
    }
    assert all("SECRET" not in json.dumps(item) for item in seeded_body["versions"])

    # 普通角色（AUDITOR）不允许写入演示数据
    switcher.user = auditor
    denied_seed = client.post("/api/v1/benchmark/seed-demo-environment", json={})
    assert denied_seed.status_code == 403
    assert denied_seed.json()["error_code"] == "RBAC_INSUFFICIENT_ROLE"

    # 收尾：确认角色映射与请求契约（避免未使用变量告警）
    assert RoleEnum.OPERATOR in operator.roles
    assert RoleEnum.SECURITY_APPROVER in security_approver.roles


def asyncio_run(coroutine: Any) -> Any:
    """在同步测试中驱动协程（仅用于准备夹具数据）。"""
    import asyncio as _asyncio

    return _asyncio.run(coroutine)


# ===========================================================================
# B 修复验收：纯自然语言（无 demo enricher）必须生成场景 2 的质量规则
# ===========================================================================
async def test_nl_only_prompt_derives_scenario2_quality_rule(workdir: Path) -> None:
    """Studio 纯自然语言路径必须把"过滤 response_latency_ms 为 X"落成真实质量规则。

    修复前：``quality_contract.rules == []``（规则只由 demo enricher 注入），
    导致浏览器里重新生成场景 2 时拒绝率恒为 0、永远不会触发 20% 硬中断。
    """
    env = await build_demo_environment(workdir)
    scenario2 = env.scenario2
    outcome = await generate_plan_via_graph(
        pipeline_id=uuid.uuid4(),
        tenant_id=env.tenant_id,
        maker_id=env.users["maker"].user_id,
        user_request=(
            "把 raw_access_logs 清洗后写入 clean_access_logs，"
            "过滤 response_latency_ms 为 TIMEOUT_CORRUPTED 的记录"
        ),
        source_ds=scenario2.source_ds,
        target_ds=scenario2.target_ds,
        source_profiles=SCENARIO2_SOURCE_PROFILES,
        target_profile=SCENARIO2_TARGET_PROFILE,
        resume_answers=None,
    )
    assert outcome.interrupted is False
    assert outcome.gate_passed is True
    assert outcome.gate_report["errors"] == []

    matching = [
        rule for rule in outcome.quality.rules if rule.column == "response_latency_ms"
    ]
    assert [rule.sql_predicate for rule in matching] == [
        "response_latency_ms <> 'TIMEOUT_CORRUPTED'"
    ]
    rule = matching[0]
    assert rule.error_code.startswith("ERR_RESPONSE_LATENCY_MS_")
    # 规则必须真的进入 HOCON 错误分流分支（而不是只存在于 Pydantic 对象里）
    assert rule.sql_predicate in outcome.hocon
    assert rule.error_code in outcome.hocon
    # 27% 拒绝率由真实数据面计算，supervision 阈值仍为 20%
    assert outcome.supervision.max_rejection_rate == pytest.approx(0.20)


async def test_nl_derived_rule_triggers_supervisor_abort_on_real_data(
    workdir: Path,
) -> None:
    """纯自然语言生成的规则 + 真实数据面 = 27% 拒绝率触发硬中断（不再依赖 enricher）。"""
    env = await build_demo_environment(workdir)
    scenario2 = env.scenario2
    outcome = await generate_plan_via_graph(
        pipeline_id=uuid.uuid4(),
        tenant_id=env.tenant_id,
        maker_id=env.users["maker"].user_id,
        user_request=(
            "把 raw_access_logs 清洗后写入 clean_access_logs，"
            "过滤 response_latency_ms 为 TIMEOUT_CORRUPTED 的记录"
        ),
        source_ds=scenario2.source_ds,
        target_ds=scenario2.target_ds,
        source_profiles=SCENARIO2_SOURCE_PROFILES,
        target_profile=SCENARIO2_TARGET_PROFILE,
        resume_answers=None,
    )
    assert outcome.gate_passed is True

    supervisor = RuntimeSupervisor(contract=outcome.supervision, job_id="nl-s2")
    snapshots: list[Any] = []

    async def on_metrics(snapshot: Any) -> None:
        snapshots.append(snapshot)
        await supervisor.check(snapshot)

    source = SqliteStreamingConnection(env.dataset.log_source_path, read_only=True)
    target = SqliteStreamingConnection(env.dataset.log_target_path)
    client = SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED)
    try:
        with pytest.raises(HardAbortSignal) as signal:
            await client.execute(
                plan=outcome.plan,
                quality=outcome.quality,
                source_connection=source,
                target_connection=target,
                on_metrics=on_metrics,
                batch_size=1000,
            )
        snapshot = snapshots[-1]
        assert snapshot.read_rows == SCENARIO2_EXPECTED_READ_ROWS == 500
        assert snapshot.error_redirect_rows == SCENARIO2_EXPECTED_ERROR_ROWS == 135
        assert snapshot.rejection_rate == pytest.approx(0.27)
        assert signal.value.breach.breach_type is BreachType.REJECTION_RATE
        assert supervisor.aborted is True
        # 硬中断发生在 Swap 之前：影子表绝不允许被发布为正式表
        assert await count_table_rows(env.dataset.log_target_path, "clean_access_logs") == 1
    finally:
        await source.close()
        await target.close()
        await client.aclose()


# ===========================================================================
# A 修复验收：单表 + 同义改写去重必须中断澄清，而不是静默丢弃
# ===========================================================================
async def test_nl_paraphrase_single_table_dedup_now_interrupts(workdir: Path) -> None:
    """修复前："重复的 log_id 只保留最后一条" 既不去重、门禁也放行（静默错误）。"""
    env = await build_demo_environment(workdir)
    scenario2 = env.scenario2
    outcome = await generate_plan_via_graph(
        pipeline_id=uuid.uuid4(),
        tenant_id=env.tenant_id,
        maker_id=env.users["maker"].user_id,
        user_request=(
            "把 raw_access_logs 里重复的 log_id 只保留最后一条，"
            "清洗后写入 clean_access_logs"
        ),
        source_ds=scenario2.source_ds,
        target_ds=scenario2.target_ds,
        source_profiles=SCENARIO2_SOURCE_PROFILES,
        target_profile=SCENARIO2_TARGET_PROFILE,
        resume_answers={"dedup_order_by_column": "log_ts"},
    )
    assert outcome.interrupted is True
    assert outcome.clarification_request is not None
    slots = {question["slot"] for question in outcome.clarification_request["questions"]}
    assert "dedup_order_by_column" in slots

    assert outcome.plan.dedup_strategy is not None
    assert outcome.plan.dedup_strategy.partition_keys == ["log_id"]
    assert outcome.plan.dedup_strategy.order_by_column == "log_ts"
    assert outcome.gate_passed is True
