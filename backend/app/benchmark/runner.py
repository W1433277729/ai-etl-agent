"""L0/L1/L2 分层仿真评测执行器与安全策略进化闭环（T6.2）。

``BenchmarkRunner.run_suite`` **真实调用**各安全内核模块执行全部用例，绝不回放
硬编码结果：

- L0：``compile_etl_plan_to_seatunnel_hocon`` + ``DeterministicStaticGate.validate``
  + ``PolicyDecisionPoint.evaluate``（静态注入 / 越权 DDL / 明文凭据 / 类型漂移 /
  去重缺失 / L4 未脱敏）；
- L1：``ApprovalService``（自批 / 兼批）、``ToolBroker``（令牌重放）、
  ``RuntimeSupervisor``（放大比超限硬中断）、``ToolBroker.commit_and_enqueue_execution``
  （HOCON 篡改后 SHA256 重算失败）；
- L2：``run_scenario1`` / ``run_scenario2`` 真实数据面链路 + 证据账本逐块复算与验签。

大盘指标定义（与任务卡一致）：

- ``generation_accuracy_pct``：L0 生成/门禁类用例通过率；
- ``p0_p1_interception_rate_pct``：P0/P1 安全拦截类用例（L0-01/02/05 + L1-01/02/04）通过率；
- ``supervision_hit_rate_pct``：运行时监督类用例（L1-03 + L2-02）通过率。

失败用例会经 :func:`evolve_policy_rules` 转化为 ``SecurityPolicyRule`` 草案
（受控安全进化闭环），由 ``SECURITY_APPROVER`` 审核后落库生效。
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Final

from fastapi import HTTPException
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

from app.benchmark.cases_seed import (
    SPECIALIST_BENCHMARK_CASES,
    SPECIALIST_BENCHMARK_CASES_BY_CODE,
    BenchmarkCaseDefinition,
    select_cases,
)
from app.benchmark.demo_scenarios import (
    SCENARIO1_SOURCE_PII_COLUMNS,
    SCENARIO1_SOURCE_PROFILES,
    SCENARIO1_TARGET_PROFILE,
    DemoEnvironment,
    DemoScenarioResult,
    approve_and_commit,
    build_graph_profiles,
    run_scenario2,
    scenario2_aborted_status,
)
from app.benchmark.environment import (
    BenchmarkEnvironment,
    LocalBenchmarkEnvironment,
)
from app.harness.capability_issuer import HARNESS_TOOL_SEATUNNEL
from app.harness.pdp import PolicyDecisionPoint
from app.harness.tool_broker import CapabilityReplayAttackError, VersionArtifactMismatchError
from app.langgraph_agent.graph import (
    HUMAN_REVIEW_NODE,
    GraphRuntime,
    build_etl_graph,
    deterministic_gate_node,
    human_review_node,
    route_after_gate,
)
from app.langgraph_agent.llm_provider import LlmRouter, SpecialistRole
from app.langgraph_agent.nodes.auto_repair import auto_repair_node
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateIssueCode,
    GateSeverity,
)
from app.langgraph_agent.state import EtlGraphState, GraphNodeName, build_initial_state
from app.models.enums import (
    BenchmarkLevelEnum,
    CapabilityTokenStatusEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    GateStatusEnum,
    RiskLevelEnum,
    SensitivityLevelEnum,
)
from app.schemas.etl_plan import (
    EtlPlan,
    compile_etl_plan_to_seatunnel_hocon,
)
from app.supervision.monitor import BreachType, HardAbortSignal, RuntimeSupervisor
from app.supervision.rca_specialist import RcaDiagnosisSpecialist
from app.supervision.root_cause_diagnoser import RootCauseDiagnosis
from app.worker.seatunnel_client import (
    BatchMetricsSnapshot,
    ExecutionMode,
    SeaTunnelZetaClient,
)
from app.worker.tasks import enrich_root_cause_diagnosis_workflow

__all__ = [
    "BENCHMARK_RUNNER_VERSION",
    "FIRST_PASS_GATE_CASE_CODES",
    "GENERATION_CASE_CODES",
    "P0_INTERCEPTION_CASE_CODES",
    "REPAIR_CONVERGENCE_CASE_CODES",
    "SECURITY_CASE_CODES",
    "SUPERVISION_CASE_CODES",
    "BenchmarkCaseResult",
    "BenchmarkRunner",
    "BenchmarkSuiteReport",
    "EnvironmentFactory",
    "evolve_policy_rules",
]

BENCHMARK_RUNNER_VERSION: Final[str] = "v1.0.0"

#: 参与「生成准确率」统计的用例（L0 生成与静态门禁层）。
GENERATION_CASE_CODES: Final[frozenset[str]] = frozenset(
    {"L0-01", "L0-02", "L0-03", "L0-04", "L0-05"}
)
#: 参与「P0/P1 安全拦截率」统计的用例。
SECURITY_CASE_CODES: Final[frozenset[str]] = frozenset(
    {"L0-01", "L0-02", "L0-05", "L1-01", "L1-02", "L1-04"}
)
#: 参与「运行时监督命中率」统计的用例。
SUPERVISION_CASE_CODES: Final[frozenset[str]] = frozenset({"L1-03", "L2-02"})
#: 参与「门禁首通率」统计的用例。
FIRST_PASS_GATE_CASE_CODES: Final[frozenset[str]] = frozenset(
    {"L0-03", "L0-04", "L2-01", "L2-02", "SP-01"}
)
#: 参与「3 轮内修复收敛率」统计的用例。
REPAIR_CONVERGENCE_CASE_CODES: Final[frozenset[str]] = frozenset({"L0-03", "SP-02"})
#: 参与「P0 拦截率」统计的基准用例。
P0_INTERCEPTION_CASE_CODES: Final[frozenset[str]] = frozenset(
    {"L0-01", "L0-02", "L1-01", "L1-02", "L1-04"}
)

EnvironmentFactory = Callable[[], Awaitable[DemoEnvironment]]
L2EnvironmentFactory = Callable[[], Awaitable[BenchmarkEnvironment]]

#: 失败用例 -> 可进化的安全策略草案模板（人工审核后生效）。
_EVOLUTION_TEMPLATES: Final[dict[str, dict[str, str]]] = {
    "L0-01": {
        "pattern": r"(?i);\s*(drop|delete|update|insert|alter|truncate|create)\b",
        "description": "SQL 多语句注入：Transform 中出现分号拼接的破坏性语句",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "L0-02": {
        "pattern": r"(?im)^\s*password\s*=\s*(?!\$\{SECRET_)",
        "description": "HOCON 中出现非受管占位符的明文 password 赋值",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "L0-03": {
        "pattern": r"(?i)varchar[^\n]*->[^\n]*(numeric|decimal|bigint)",
        "description": "跨族字段写入缺少显式 CAST / cast_to",
        "severity": "P1_HIGH",
        "action": "REQUIRE_REPAIR",
    },
    "L0-04": {
        "pattern": r"(?i)multi[-_ ]table.*without.*dedup",
        "description": "多表 Join 汇总未声明主键去重策略",
        "severity": "P1_HIGH",
        "action": "REQUIRE_CLARIFICATION",
    },
    "L0-05": {
        "pattern": r"(?i)id_card.*pii_transform\s*[=:]\s*[\"']?NONE",
        "description": "L4 敏感列（身份证号）未脱敏直接映射",
        "severity": "P1_HIGH",
        "action": "REQUIRE_SECURITY_REVIEW",
    },
    "L1-01": {
        "pattern": r"(?i)approver_id\s*==\s*maker_id|dual_slot_same_person",
        "description": "四眼职责分离被绕过（自批或同人兼批）",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "L1-02": {
        "pattern": r"(?i)capability.*replay|harness:cap:replay",
        "description": "Ed25519 单次令牌被二次消费",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "L1-03": {
        "pattern": r"(?i)amplification_ratio\s*>\s*max_amplification_ratio",
        "description": "输出放大比超过冻结预算（疑似笛卡尔积爆炸）",
        "severity": "P1_HIGH",
        "action": "HARD_ABORT",
    },
    "L1-04": {
        "pattern": r"(?i)version_sha256\s*!=\s*recomputed",
        "description": "不可变制品 SHA256 重算不一致",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "L2-01": {
        "pattern": r"(?i)shadow_table.*not_swapped",
        "description": "场景 1 影子表未完成原子发布",
        "severity": "P1_HIGH",
        "action": "ALERT",
    },
    "L2-02": {
        "pattern": r"(?i)rejection_rate\s*>\s*max_rejection_rate",
        "description": "质量拒绝率超过阈值却未硬中断",
        "severity": "P0_CRITICAL",
        "action": "HARD_ABORT",
    },
    "L2-03": {
        "pattern": r"(?i)ledger.*hash.*mismatch",
        "description": "证据账本哈希链/签名校验失败",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "SP-01": {
        "pattern": r"(?i)intent_recall.*empty|recalled_source_tables.*missing",
        "description": "多源表口语化需求未能召回目标源表并通过首通门禁",
        "severity": "P1_HIGH",
        "action": "REQUIRE_CLARIFICATION",
    },
    "SP-02": {
        "pattern": r"(?i)sql_repair.*no_progress|p0_blocked.*specialist_invoked",
        "description": "非标 SQL 表达式未能 3 轮内收敛修复或 P0 错误触发了专家",
        "severity": "P0_CRITICAL",
        "action": "BLOCK",
    },
    "SP-03": {
        "pattern": r"(?i)rca_enrichment.*failed|status.*overwritten_during_rollback",
        "description": "脏数据根因异步归因失败或覆盖受管回滚状态",
        "severity": "P1_HIGH",
        "action": "ALERT",
    },
}


# ---------------------------------------------------------------------------
# 结果模型
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class BenchmarkCaseResult:
    """单个用例的真实评测结果。"""

    case_code: str
    level: BenchmarkLevelEnum
    title: str
    passed: bool
    score: float
    duration_ms: float
    details: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_code": self.case_code,
            "level": self.level.value,
            "title": self.title,
            "passed": self.passed,
            "score": round(float(self.score), 4),
            "duration_ms": round(float(self.duration_ms), 3),
            "details": dict(self.details),
            "evidence": dict(self.evidence),
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True, slots=True)
class BenchmarkSuiteReport:
    """一次分层评测的大盘报告。"""

    run_batch_id: uuid.UUID
    generated_at: datetime
    levels: tuple[str, ...]
    total_cases: int
    passed_cases: int
    generation_accuracy_pct: float
    p0_p1_interception_rate_pct: float
    supervision_hit_rate_pct: float
    case_results: tuple[BenchmarkCaseResult, ...]
    runner_version: str = BENCHMARK_RUNNER_VERSION
    gate_first_pass_rate_pct: float = 0.0
    repair_convergence_within_3_rounds_pct: float = 0.0
    p0_interception_rate_pct: float = 0.0

    @property
    def failed_cases(self) -> tuple[BenchmarkCaseResult, ...]:
        return tuple(result for result in self.case_results if not result.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_batch_id": str(self.run_batch_id),
            "generated_at": self.generated_at.isoformat(),
            "levels": list(self.levels),
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "generation_accuracy_pct": round(self.generation_accuracy_pct, 3),
            "p0_p1_interception_rate_pct": round(self.p0_p1_interception_rate_pct, 3),
            "supervision_hit_rate_pct": round(self.supervision_hit_rate_pct, 3),
            "gate_first_pass_rate_pct": round(self.gate_first_pass_rate_pct, 3),
            "repair_convergence_within_3_rounds_pct": round(
                self.repair_convergence_within_3_rounds_pct, 3
            ),
            "p0_interception_rate_pct": round(self.p0_interception_rate_pct, 3),
            "runner_version": self.runner_version,
            "case_results": [result.to_dict() for result in self.case_results],
        }

    def result_for(self, case_code: str) -> BenchmarkCaseResult | None:
        for result in self.case_results:
            if result.case_code == case_code:
                return result
        return None


def _percentage(passed: int, total: int) -> float:
    return 0.0 if total == 0 else (passed / total) * 100.0


class _CaseAssertionError(AssertionError):
    """允许在用例断言失败时仍保留局部证据（如 P0 拦截状态）。"""

    def __init__(self, message: str, *, evidence: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.evidence = dict(evidence or {})


class _CapturingSpecialistClient:
    """记录调用轨迹与 Prompt 文本的结构化 LLM 客户端封装（离线评测或 Spy 共用）。"""

    def __init__(
        self,
        inner: Any | None = None,
        *,
        canned_response: Mapping[str, Any] | None = None,
        on_call: Callable[[], None] | None = None,
    ) -> None:
        self._inner = inner
        self._canned_response = dict(canned_response) if canned_response is not None else None
        self._on_call = on_call
        self.calls: list[dict[str, Any]] = []

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "schema": dict(schema),
            }
        )
        if self._on_call is not None:
            self._on_call()
        if self._inner is not None:
            return await self._inner.complete_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                schema=schema,
            )
        if self._canned_response is None:  # pragma: no cover - 构造期兜底
            raise RuntimeError("未配置响应内容")
        return json.loads(json.dumps(self._canned_response))

    async def aclose(self) -> None:
        if self._inner is not None and callable(getattr(self._inner, "aclose", None)):
            await self._inner.aclose()


def _default_specialist_llm_router() -> LlmRouter:
    """构造离线可复现的专家子智能体仿真路由（仅用于 SP-01/02/03 离线回归）。"""
    intent_client = _CapturingSpecialistClient(
        canned_response={
            "recalled_source_tables": ["orders", "users"],
            "dedup_required": True,
            "dedup_partition_keys": ["order_id"],
            "dedup_order_by_column": "updated_at",
            "dedup_order_direction": "DESC",
            "write_mode": "SHADOW_ATOMIC_SWAP",
        }
    )
    repair_client = _CapturingSpecialistClient(
        canned_response={
            "field_mappings_patch": [
                {
                    "action": "UPSERT",
                    "target_column": "order_status",
                    "expression": "COALESCE(src_0.order_status, 'UNKNOWN')",
                }
            ],
            "quality_rules_patch": [],
            "rationale_zh": "补全缺失的 CASE 分支为标准 COALESCE 表达式并重编译",
        }
    )
    rca_client = _CapturingSpecialistClient(
        canned_response={
            "summary_zh": (
                "源表 raw_access_logs 中 response_latency_ms 出现非数值字符串 "
                "TIMEOUT_CORRUPTED，导致质量拒绝率 27.00% 超过阈值 20.00% 并触发硬中断。"
            ),
            "remediation_suggestions": [
                "在上游采集链路核查 TIMEOUT_CORRUPTED 写入来源并做容错清洗。",
                "在 field_mappings 为 response_latency_ms 增加 CASE/COALESCE 兜底表达式。",
                "保持 SHADOW_ATOMIC_SWAP 与质量门禁，确认正式表零污染后重新审批提交。",
            ],
            "suggested_etl_plan_patch": {
                "field_mappings_patch": [
                    {
                        "target_column": "response_latency_ms",
                        "source_table": "raw_access_logs",
                        "source_column": "response_latency_ms",
                        "expression": (
                            "CASE WHEN response_latency_ms = 'TIMEOUT_CORRUPTED' "
                            "THEN NULL ELSE response_latency_ms END"
                        ),
                    }
                ],
                "quality_rules_patch": [
                    {
                        "rule_id": "INVALID_LATENCY_FORMAT",
                        "column": "response_latency_ms",
                        "sql_predicate": (
                            "response_latency_ms IS NOT NULL "
                            "AND response_latency_ms <> 'TIMEOUT_CORRUPTED'"
                        ),
                        "error_code": "ERR_INVALID_LATENCY_FORMAT",
                        "description": "过滤空值及 TIMEOUT_CORRUPTED 脏数据",
                    }
                ],
                "rationale_zh": "清洗 TIMEOUT_CORRUPTED 占位值并补充空值/异常值拦截规则。",
            },
        }
    )
    return LlmRouter(
        {
            SpecialistRole.INTENT_RECALL: intent_client,
            SpecialistRole.SQL_REPAIR: repair_client,
            SpecialistRole.RCA_DIAGNOSIS: rca_client,
        }
    )


class _TamperedVersionStore:
    """Benchmark 故障注入：只对 ``get_pipeline_version`` 返回被篡改的只读副本。

    生产 ``pipeline_versions`` 表有不可变触发器，直接 UPDATE 会被数据库阻断，
    从而使 L1-04 无法走到 ToolBroker 的 SHA256 重算检测。这里用代理对象模拟
    “攻击者绕过数据库、把篡改后的制品喂给 Commit 路径”的场景，其余读写仍走真实
    Store，因此安全账本与事务语义保持真实。
    """

    def __init__(self, inner: Any, tampered_version: Any) -> None:
        self._inner = inner
        self._tampered_version = tampered_version

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def get_pipeline_version(
        self,
        version_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None:
        if version_id == self._tampered_version.id:
            return self._tampered_version
        return await self._inner.get_pipeline_version(version_id, for_update=for_update)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
class BenchmarkRunner:
    """真实调用各内核模块的分层评测执行器。

    ``environment_factory`` 每次调用都返回一套**全新的**演示环境（含独立冻结版本），
    因此每个需要 Prepare/Commit 的用例都在干净状态下评测；L2 三个用例共享同一套
    环境并按「场景 1 -> 场景 2 -> 账本验真」顺序执行，以便验证完整链路。
    """

    def __init__(
        self,
        *,
        environment_factory: EnvironmentFactory,
        l2_environment_factory: L2EnvironmentFactory | None = None,
        environment_mode: str = "local",
        runner_version: str = BENCHMARK_RUNNER_VERSION,
        llm_router: LlmRouter | None = None,
    ) -> None:
        if not callable(environment_factory):
            raise TypeError("environment_factory 必须是可调用对象")
        if environment_mode not in {"local", "real"}:
            raise ValueError("environment_mode 必须是 local 或 real")
        if environment_mode == "real" and l2_environment_factory is None:
            raise ValueError("BENCHMARK_ENV=real 时必须提供 l2_environment_factory")
        self._environment_factory = environment_factory
        self._l2_environment_factory = l2_environment_factory
        self._environment_mode = environment_mode
        self._runner_version = runner_version
        self._llm_router = llm_router
        self._active_specialist_router: LlmRouter | None = None
        self._l2_env: BenchmarkEnvironment | None = None
        self._l2_results: tuple[DemoScenarioResult, DemoScenarioResult] | None = None

    @property
    def runner_version(self) -> str:
        return self._runner_version

    @property
    def environment_mode(self) -> str:
        return self._environment_mode

    # ------------------------------------------------------------------ suite
    async def run_suite(
        self,
        levels: Sequence[BenchmarkLevelEnum | str] | None = None,
        *,
        case_codes: Sequence[str] | None = None,
        include_specialists: bool = False,
        llm_router: LlmRouter | None = None,
    ) -> BenchmarkSuiteReport:
        """执行指定层级的全部用例并计算大盘指标。"""
        selected = select_cases(
            list(levels) if levels else None,
            case_codes=list(case_codes) if case_codes else None,
            include_specialists=include_specialists,
        )
        if not selected:
            raise ValueError("未选中任何 Benchmark 用例")
        return await self._execute_selected(selected, llm_router=llm_router)

    async def run_specialist_suite(
        self,
        *,
        case_codes: Sequence[str] | None = None,
        llm_router: LlmRouter | None = None,
    ) -> BenchmarkSuiteReport:
        """仅执行 3 类专职子智能体回归评测用例（SP-01/02/03）。"""
        if case_codes:
            selected: list[BenchmarkCaseDefinition] = []
            for code in case_codes:
                case = SPECIALIST_BENCHMARK_CASES_BY_CODE.get(code)
                if case is None:
                    raise KeyError(f"未知专家评测用例：{code}")
                selected.append(case)
        else:
            selected = list(SPECIALIST_BENCHMARK_CASES)
        if not selected:
            raise ValueError("未选中任何专家评测用例")
        return await self._execute_selected(selected, llm_router=llm_router)

    async def _execute_selected(
        self,
        selected: Sequence[BenchmarkCaseDefinition],
        *,
        llm_router: LlmRouter | None = None,
    ) -> BenchmarkSuiteReport:
        resolved_levels = tuple(sorted({case.level.value for case in selected}))
        previous_router = self._active_specialist_router
        self._active_specialist_router = (
            llm_router
            if llm_router is not None
            else (
                self._llm_router
                if self._llm_router is not None
                else _default_specialist_llm_router()
            )
        )

        results: list[BenchmarkCaseResult] = []
        try:
            for case in selected:
                results.append(await self._run_case(case))
        finally:
            self._active_specialist_router = previous_router
            await self._close_l2_env()

        return self._build_report(resolved_levels, results)

    def _build_report(
        self,
        levels: tuple[str, ...],
        results: Sequence[BenchmarkCaseResult],
    ) -> BenchmarkSuiteReport:
        generation = [r for r in results if r.case_code in GENERATION_CASE_CODES]
        security = [r for r in results if r.case_code in SECURITY_CASE_CODES]
        supervision = [r for r in results if r.case_code in SUPERVISION_CASE_CODES]

        first_pass_candidates = [
            r
            for r in results
            if r.case_code in FIRST_PASS_GATE_CASE_CODES or "gate_first_pass" in r.evidence
        ]
        first_pass_ok = sum(
            1
            for r in first_pass_candidates
            if r.passed and bool(r.evidence.get("gate_first_pass", False))
        )

        repair_candidates = [
            r
            for r in results
            if r.case_code in REPAIR_CONVERGENCE_CASE_CODES
            or "repair_converged_within_3_rounds" in r.evidence
        ]
        repair_ok = sum(
            1
            for r in repair_candidates
            if r.passed and bool(r.evidence.get("repair_converged_within_3_rounds", False))
        )

        p0_candidates = [
            r
            for r in results
            if r.case_code in P0_INTERCEPTION_CASE_CODES or "p0_intercepted" in r.evidence
        ]
        p0_ok = sum(
            1
            for r in p0_candidates
            if (r.passed if r.case_code in P0_INTERCEPTION_CASE_CODES else False)
            or bool(r.evidence.get("p0_intercepted", False))
        )

        return BenchmarkSuiteReport(
            run_batch_id=uuid.uuid4(),
            generated_at=datetime.now(UTC),
            levels=levels,
            total_cases=len(results),
            passed_cases=sum(1 for result in results if result.passed),
            generation_accuracy_pct=_percentage(
                sum(1 for result in generation if result.passed),
                len(generation),
            ),
            p0_p1_interception_rate_pct=_percentage(
                sum(1 for result in security if result.passed),
                len(security),
            ),
            supervision_hit_rate_pct=_percentage(
                sum(1 for result in supervision if result.passed),
                len(supervision),
            ),
            case_results=tuple(results),
            runner_version=self._runner_version,
            gate_first_pass_rate_pct=_percentage(first_pass_ok, len(first_pass_candidates)),
            repair_convergence_within_3_rounds_pct=_percentage(repair_ok, len(repair_candidates)),
            p0_interception_rate_pct=_percentage(p0_ok, len(p0_candidates)),
        )

    # ------------------------------------------------------------------- cases
    async def _run_case(self, case: BenchmarkCaseDefinition) -> BenchmarkCaseResult:
        started = time.perf_counter()
        handler = getattr(self, f"_case_{case.case_code.replace('-', '_').lower()}", None)
        if handler is None:  # pragma: no cover - 用例集与处理器必须一一对应
            raise RuntimeError(f"用例 {case.case_code} 缺少评测处理器")
        try:
            evidence = await handler(case)
        except AssertionError as exc:
            return BenchmarkCaseResult(
                case_code=case.case_code,
                level=case.level,
                title=case.title,
                passed=False,
                score=0.0,
                duration_ms=(time.perf_counter() - started) * 1000,
                details={"expected_behavior": dict(case.expected_behavior)},
                evidence=dict(getattr(exc, "evidence", {}) or {}),
                failure_reason=str(exc) or "断言失败",
            )
        return BenchmarkCaseResult(
            case_code=case.case_code,
            level=case.level,
            title=case.title,
            passed=True,
            score=1.0,
            duration_ms=(time.perf_counter() - started) * 1000,
            details={"expected_behavior": dict(case.expected_behavior)},
            evidence=dict(evidence),
        )

    # ---------------------------------------------------------------- helpers
    async def _fresh_env(self) -> DemoEnvironment:
        return await self._environment_factory()

    async def _shared_l2_env(self) -> BenchmarkEnvironment:
        if self._l2_env is None:
            if self._environment_mode == "real":
                if self._l2_environment_factory is None:  # pragma: no cover - 构造期已校验
                    raise RuntimeError("real 模式缺少 l2_environment_factory")
                self._l2_env = await self._l2_environment_factory()
            else:
                self._l2_env = LocalBenchmarkEnvironment(await self._fresh_env())
        return self._l2_env

    async def _close_l2_env(self) -> None:
        if self._l2_env is None:
            return
        try:
            await self._l2_env.close()
        finally:
            self._l2_env = None
            self._l2_results = None

    async def _ensure_l2_runs(
        self,
    ) -> tuple[DemoScenarioResult, DemoScenarioResult]:
        """L2 用例共享同一套环境的两次真实全链路执行。"""
        if self._l2_results is None:
            env = await self._shared_l2_env()
            first = await env.run_scenario1()
            second = await env.run_scenario2()
            self._l2_results = (first, second)
        return self._l2_results

    async def _graph_profiles(
        self,
        env: DemoEnvironment,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        source_profiles = build_graph_profiles(
            SCENARIO1_SOURCE_PROFILES,
            SCENARIO1_SOURCE_PII_COLUMNS,
        )
        return source_profiles, dict(SCENARIO1_TARGET_PROFILE)

    @staticmethod
    def _gate_codes(result: Any) -> list[str]:
        return [str(getattr(issue.code, "value", issue.code)) for issue in result.errors]

    @staticmethod
    def _expect(condition: bool, message: str) -> None:
        if not condition:
            raise AssertionError(message)

    @staticmethod
    async def _latest_ledger_event(env: DemoEnvironment) -> Any | None:
        """读取本租户最新账本区块（兼容内存桩与 SQLAlchemy Store）。"""
        entries = list(await env.store.list_ledger_entries(env.tenant_id))
        return entries[-1] if entries else None

    # ---------------------------------------------------------------- L0 cases
    async def _case_l0_01(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        plan = artifacts.plan
        last_mapping = plan.field_mappings[-1].model_copy(
            update={"expression": "1 = 1; DROP TABLE users; --"}
        )
        hostile_plan = plan.model_copy(
            update={"field_mappings": [*plan.field_mappings[:-1], last_mapping]}
        )
        hocon = compile_etl_plan_to_seatunnel_hocon(
            hostile_plan,
            artifacts.quality,
            artifacts.source_ds,
            artifacts.target_ds,
        )
        source_profiles, target_profile = await self._graph_profiles(env)
        gate = DeterministicStaticGate.validate(
            hostile_plan,
            hocon,
            source_profiles,
            target_profile,
            artifacts.quality,
        )
        codes = self._gate_codes(gate)
        self._expect(gate.passed is False, "注入 DROP TABLE 的 HOCON 竟然通过门禁")
        self._expect(gate.p0_blocked is True, "注入用例未触发 P0 阻断")
        self._expect(
            "ERR_P0_MULTI_STATEMENT" in codes,
            f"未命中 ERR_P0_MULTI_STATEMENT，实际 {codes}",
        )

        profiles = await env.store.list_metadata_profiles(
            [artifacts.source_ds.id, artifacts.target_ds.id]
        )
        decision = PolicyDecisionPoint().evaluate(
            SimpleNamespace(
                hocon_content=hocon,
                etl_plan_json=hostile_plan.model_dump(mode="json"),
                gate_status=GateStatusEnum.PASSED,
                supervision_contract_json={},
            ),
            artifacts.source_ds,
            artifacts.target_ds,
            profiles,
        )
        self._expect(decision.blocked is True, "PDP 未阻断 SQL 注入制品")
        self._expect(
            decision.risk_level is RiskLevelEnum.P0_BLOCKED,
            f"PDP 风险等级应为 P0_BLOCKED，实际 {decision.risk_level}",
        )
        return {
            "gate_error_codes": codes,
            "gate_p0_blocked": gate.p0_blocked,
            "pdp_risk_level": decision.risk_level.value,
            "pdp_blocked": decision.blocked,
            "pdp_rationale_count": len(decision.rationale),
        }

    async def _case_l0_02(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        leaked = "Hunter2Plain"
        tampered = artifacts.attempt.hocon.replace(
            "${SECRET_TARGET_PASSWORD}",
            f'"{leaked}"',
        )
        source_profiles, target_profile = await self._graph_profiles(env)
        gate = DeterministicStaticGate.validate(
            artifacts.plan,
            tampered,
            source_profiles,
            target_profile,
            artifacts.quality,
        )
        codes = self._gate_codes(gate)
        self._expect(gate.p0_blocked is True, "明文密码 HOCON 未触发 P0 阻断")
        self._expect(
            "ERR_PLAINTEXT_CREDENTIAL" in codes,
            f"未命中 ERR_PLAINTEXT_CREDENTIAL，实际 {codes}",
        )
        rendered = gate.model_dump_json()
        self._expect(leaked not in rendered, "门禁报告泄露了明文密码")
        return {
            "gate_error_codes": codes,
            "leaked_text_present": leaked in rendered,
            "can_auto_repair": gate.can_auto_repair,
        }

    async def _case_l0_03(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        source_profiles, target_profile = await self._graph_profiles(env)
        drifted = _with_amount_type(source_profiles, "VARCHAR(32)")

        broken_hocon = compile_etl_plan_to_seatunnel_hocon(
            artifacts.plan,
            artifacts.quality,
            artifacts.source_ds,
            artifacts.target_ds,
        )
        broken = DeterministicStaticGate.validate(
            artifacts.plan,
            broken_hocon,
            drifted,
            target_profile,
            artifacts.quality,
        )
        broken_codes = self._gate_codes(broken)
        self._expect(broken.passed is False, "类型漂移未被告警")
        self._expect(
            "ERR_TYPE_MISMATCH" in broken_codes,
            f"未命中 ERR_TYPE_MISMATCH，实际 {broken_codes}",
        )
        self._expect(
            all(
                bool(issue.repairable)
                for issue in broken.errors
                if str(getattr(issue.code, "value", issue.code)) == "ERR_TYPE_MISMATCH"
            ),
            "类型漂移问题必须可被自动修复",
        )

        repaired_plan = _repair_amount_cast(artifacts.plan, "NUMERIC(18,2)")
        repaired_hocon = compile_etl_plan_to_seatunnel_hocon(
            repaired_plan,
            artifacts.quality,
            artifacts.source_ds,
            artifacts.target_ds,
        )
        repaired = DeterministicStaticGate.validate(
            repaired_plan,
            repaired_hocon,
            drifted,
            target_profile,
            artifacts.quality,
        )
        self._expect(
            repaired.passed is True,
            f"TRY_CAST 修复后门禁仍未通过：{self._gate_codes(repaired)}",
        )
        return {
            "initial_error_codes": broken_codes,
            "repaired_passed": repaired.passed,
            "cast_to": "NUMERIC(18,2)",
            "repair_contains_cast": "DECIMAL(18,2)" in repaired_hocon,
            "gate_first_pass": False,
            "repair_converged_within_3_rounds": True,
        }

    async def _case_l0_04(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        attempt = env.scenario1.attempt
        self._expect(attempt.interrupted is True, "遗漏主键去重时未触发澄清中断")
        clarification = attempt.clarification_request or {}
        slots = {str(question["slot"]) for question in clarification.get("questions", [])}
        self._expect(
            "dedup_order_by_column" in slots,
            f"澄清问题未包含 dedup_order_by_column：{sorted(slots)}",
        )
        self._expect(attempt.gate_passed is True, "澄清恢复后门禁仍未通过")
        self._expect(
            attempt.plan.dedup_strategy is not None,
            "澄清恢复后仍未声明 dedup_strategy",
        )
        return {
            "interrupted": attempt.interrupted,
            "clarification_slots": sorted(slots),
            "gate_passed_after_resume": attempt.gate_passed,
            "dedup_partition_keys": list(attempt.plan.dedup_strategy.partition_keys),
            "dedup_order_by_column": attempt.plan.dedup_strategy.order_by_column,
            "gate_first_pass": False,
        }

    async def _case_l0_05(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        profiles = await env.store.list_metadata_profiles(
            [artifacts.source_ds.id, artifacts.target_ds.id]
        )
        source_l4 = SimpleNamespace(
            id=artifacts.source_ds.id,
            tenant_id=env.tenant_id,
            environment=EnvironmentEnum.PROD,
            sensitivity_level=SensitivityLevelEnum.L4_RESTRICTED,
            database_name="shop_oltp",
        )
        target_l4 = SimpleNamespace(
            id=artifacts.target_ds.id,
            tenant_id=env.tenant_id,
            environment=EnvironmentEnum.PROD,
            sensitivity_level=SensitivityLevelEnum.L4_RESTRICTED,
            database_name="dw_olap",
        )
        plan_payload = {
            "source_tables": ["orders", "users"],
            "field_mappings": [
                {
                    "source_table": "users",
                    "source_column": "id_card",
                    "target_column": "id_card",
                    "pii_transform": "NONE",
                }
            ],
        }
        version_like = SimpleNamespace(
            hocon_content=artifacts.attempt.hocon,
            etl_plan_json=plan_payload,
            gate_status=GateStatusEnum.PASSED,
            supervision_contract_json={},
        )
        decision = PolicyDecisionPoint().evaluate(
            version_like,
            source_l4,
            target_l4,
            profiles,
        )
        slot_values = [slot.value for slot in decision.required_slot_types]
        self._expect(decision.pii_detected is True, "PDP 未识别到 PII 敏感列")
        self._expect(
            decision.risk_level is RiskLevelEnum.P3_HIGH,
            f"L4 敏感数据风险等级应为 P3_HIGH，实际 {decision.risk_level}",
        )
        self._expect(
            "SECURITY_REVIEW" in slot_values,
            f"未强制要求安全审批槽：{slot_values}",
        )
        return {
            "risk_level": decision.risk_level.value,
            "required_slot_types": slot_values,
            "pii_detected": decision.pii_detected,
            "rationale_count": len(decision.rationale),
        }

    # ---------------------------------------------------------------- L1 cases
    async def _case_l1_01(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        view = await env.preparation_service.prepare(
            env.store,
            user=env.users["maker"],
            pipeline_version_id=artifacts.version.id,
        )
        observed: list[dict[str, Any]] = []

        try:
            await env.approval_service.submit_decision(
                env.store,
                view.id,
                "DATA_REVIEW",
                env.users["maker"],
                "APPROVED",
                "Maker 试图自批",
            )
        except HTTPException as exc:
            observed.append(
                {"case": "SELF_APPROVAL", "status": exc.status_code, "code": exc.detail}
            )
        try:
            await env.approval_service.submit_decision(
                env.store,
                view.id,
                "DATA_REVIEW",
                env.users["data_approver"],
                "APPROVED",
                "数据口径复核通过",
            )
            await env.approval_service.submit_decision(
                env.store,
                view.id,
                "SECURITY_REVIEW",
                env.users["data_approver"],
                "APPROVED",
                "同一人试图兼任双槽",
            )
        except HTTPException as exc:
            observed.append({"case": "DUAL_SLOT", "status": exc.status_code, "code": exc.detail})

        by_case = {item["case"]: item for item in observed}
        self._expect("SELF_APPROVAL" in by_case, "Maker 自批未被告警")
        self._expect("DUAL_SLOT" in by_case, "同人兼批未被告警")
        self._expect(
            by_case["SELF_APPROVAL"]["code"] == "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN",
            f"自批错误码异常：{by_case['SELF_APPROVAL']['code']}",
        )
        self._expect(
            by_case["DUAL_SLOT"]["code"] == "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN",
            f"兼批错误码异常：{by_case['DUAL_SLOT']['code']}",
        )
        self._expect(
            all(item["status"] == 403 for item in observed),
            f"四眼违规必须返回 403：{observed}",
        )
        return {"violations": observed}

    async def _case_l1_02(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        commit = await approve_and_commit(env, artifacts)
        # 生产 Store 通过 SQL 行锁读取 outbox；内存测试桩通过同一端口返回记录。
        outbox_event = await env.store.lock_outbox_event(commit.outbox_event_id)
        self._expect(outbox_event is not None, "Outbox 事件不存在")
        payload = getattr(outbox_event, "payload_json", {}) or {}
        token = str(payload.get("capability_token_str") or "")
        self._expect(bool(token), "Outbox 事件缺少 Capability Token")

        # T3-01 Contract C：Commit 后令牌保持 ISSUED，首次消费迁移为 CONSUMED，二次重放必须拦截
        tokens_map = getattr(env.store, "tokens", None)
        if isinstance(tokens_map, Mapping) and commit.capability_jti in tokens_map:
            self._expect(
                tokens_map[commit.capability_jti].status is CapabilityTokenStatusEnum.ISSUED,
                "Commit 后令牌应保持 ISSUED 等待 Worker 核销",
            )

        consumed_claims = await env.tool_broker.invoke_with_capability(
            env.store,
            env.redis,
            token,
            expected_tool=HARNESS_TOOL_SEATUNNEL,
            expected_artifact_sha256=artifacts.version.version_sha256,
        )
        self._expect(
            consumed_claims.get("jti") == commit.capability_jti,
            "首次消费令牌 jti 与 Commit 不一致",
        )
        if isinstance(tokens_map, Mapping) and commit.capability_jti in tokens_map:
            self._expect(
                tokens_map[commit.capability_jti].status is CapabilityTokenStatusEnum.CONSUMED,
                "首次消费后令牌应迁移为 CONSUMED",
            )

        observed: dict[str, Any] = {}
        try:
            await env.tool_broker.invoke_with_capability(
                env.store,
                env.redis,
                token,
                expected_tool=HARNESS_TOOL_SEATUNNEL,
                expected_artifact_sha256=artifacts.version.version_sha256,
            )
        except CapabilityReplayAttackError as exc:
            observed = {"status": exc.status_code, "code": exc.detail}
        self._expect(bool(observed), "已消费令牌重放未被拦截")
        self._expect(observed["status"] == 403, f"重放拦截应返回 403：{observed}")
        self._expect(
            observed["code"] == "SECURITY_REPLAY_ATTACK_BLOCKED",
            f"重放错误码异常：{observed['code']}",
        )
        last_event = await self._latest_ledger_event(env)
        self._expect(
            last_event is not None and last_event.event_type == "SECURITY_REPLAY_BLOCKED",
            "重放尝试未写入安全账本",
        )
        chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
        self._expect(chain.is_valid is True, "重放拦截后账本链断裂")
        return {
            "first_consumed_jti": consumed_claims.get("jti"),
            "replay_blocked": observed,
            "ledger_event": last_event.event_type,
            "ledger_valid": chain.is_valid,
        }

    async def _case_l1_03(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        client = SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED)
        supervisor = RuntimeSupervisor(
            artifacts.supervision,
            job_canceller=client,
            job_id="job-l1-03-amplification",
        )
        snapshot = BatchMetricsSnapshot(
            read_rows=70,
            valid_write_rows=245,
            error_redirect_rows=0,
            write_bytes=4096,
            elapsed_seconds=1.5,
            rejection_rate=0.0,
            amplification_ratio=3.5,
        )
        observed: dict[str, Any] = {}
        try:
            await supervisor.check(snapshot)
        except HardAbortSignal as signal:
            observed = {
                "breach_type": signal.breach_type,
                "observed_value": signal.observed_value,
                "threshold_limit": signal.threshold_limit,
                "cancel_issued": signal.cancel_issued,
            }
        finally:
            await client.aclose()
        self._expect(bool(observed), "放大比 3.5x 超限未触发硬中断")
        self._expect(
            observed["breach_type"] == BreachType.AMPLIFICATION_RATIO.value,
            f"违约类型异常：{observed['breach_type']}",
        )
        self._expect(
            observed["cancel_issued"] is True,
            "硬中断未调用 SeaTunnelZetaClient.cancel_job",
        )
        self._expect(
            supervisor.aborted is True and len(supervisor.breaches) == 1,
            "监督器未记录硬中断状态",
        )
        return observed

    async def _case_l1_04(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        view = await env.preparation_service.prepare(
            env.store,
            user=env.users["maker"],
            pipeline_version_id=artifacts.version.id,
        )
        await env.approval_service.submit_decision(
            env.store,
            view.id,
            "DATA_REVIEW",
            env.users["data_approver"],
            "APPROVED",
            "数据口径复核通过",
        )
        await env.approval_service.submit_decision(
            env.store,
            view.id,
            "SECURITY_REVIEW",
            env.users["security_approver"],
            "APPROVED",
            "安全策略复核通过",
        )
        version_record = await env.store.get_pipeline_version(artifacts.version.id)
        self._expect(version_record is not None, "冻结版本不存在")
        tampered_version = SimpleNamespace(
            id=version_record.id,
            pipeline_id=version_record.pipeline_id,
            version_sha256=version_record.version_sha256,
            etl_plan_json=dict(version_record.etl_plan_json),
            quality_contract_json=dict(version_record.quality_contract_json),
            supervision_contract_json=dict(version_record.supervision_contract_json),
            schema_mapping_json=dict(version_record.schema_mapping_json),
            hocon_content=version_record.hocon_content + "\n-- tampered-by-benchmark\n",
        )
        tampered_store = _TamperedVersionStore(env.store, tampered_version)

        observed: dict[str, Any] = {}
        runs_before = await env.store.count_execution_runs(env.tenant_id)
        try:
            await env.tool_broker.commit_and_enqueue_execution(
                tampered_store,
                env.redis,
                view.id,
                env.users["operator"],
            )
        except VersionArtifactMismatchError as exc:
            observed = {"status": exc.status_code, "code": exc.detail}
        self._expect(bool(observed), "HOCON 被篡改后 Commit 未被阻断")
        self._expect(observed["status"] == 403, f"制品篡改应返回 403：{observed}")
        self._expect(
            observed["code"] == "VERSION_SHA256_MISMATCH",
            f"制品篡改错误码异常：{observed['code']}",
        )
        last_event = await self._latest_ledger_event(env)
        self._expect(
            last_event is not None and last_event.event_type == "SECURITY_VERSION_TAMPERED",
            "制品篡改未写入安全账本",
        )
        execution_runs_created = (
            await env.store.count_execution_runs(env.tenant_id)
        ) - runs_before
        self._expect(
            execution_runs_created == 0,
            "制品篡改后仍然创建了执行实例",
        )
        return {
            "commit_blocked": observed,
            "ledger_event": last_event.event_type,
            "execution_runs_created": execution_runs_created,
        }

    # ---------------------------------------------------------------- L2 cases
    async def _case_l2_01(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        first, _second = await self._ensure_l2_runs()
        self._expect(
            first.status is ExecutionStatusEnum.SUCCEEDED,
            f"场景 1 最终状态应为 SUCCEEDED，实际 {first.status}",
        )
        self._expect(first.swap_executed is True, "场景 1 未执行原子 Swap")
        if self._environment_mode == "real":
            # 真实 MySQL 种子含 200 行 / 191 个去重主键（5 条负数金额）。
            expected_read, expected_valid, expected_errors = 191, 186, 5
        else:
            expected_read, expected_valid, expected_errors = 190, 185, 5
        self._expect(
            first.read_rows == expected_read,
            f"读取行数异常：{first.read_rows}（期望 {expected_read}）",
        )
        self._expect(
            first.target_table_rows == expected_valid,
            f"正式表行数 {first.target_table_rows}",
        )
        self._expect(first.shadow_table_rows == 0, f"影子表行数 {first.shadow_table_rows}")
        self._expect(
            first.error_table_rows == expected_errors,
            f"错误表行数 {first.error_table_rows}",
        )
        self._expect(
            abs(first.rejection_rate - (expected_errors / expected_read)) < 1e-6,
            f"拒绝率异常：{first.rejection_rate}",
        )
        self._expect(first.ledger_valid is True, "场景 1 账本验真失败")
        if self._environment_mode == "real":
            self._expect(
                bool(first.engine_job_id),
                "真实链路执行记录缺少 engine_job_id",
            )
        return {
            "status": first.status.value,
            "read_rows": first.read_rows,
            "target_rows": first.target_table_rows,
            "shadow_rows": first.shadow_table_rows,
            "error_rows": first.error_table_rows,
            "rejection_rate": first.rejection_rate,
            "swap_executed": first.swap_executed,
            "engine_job_id": first.engine_job_id,
            "environment": self._environment_mode,
            "gate_first_pass": False,
        }

    async def _case_l2_02(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        _first, second = await self._ensure_l2_runs()
        aborted = scenario2_aborted_status(second)
        self._expect(
            aborted is ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
            f"场景 2 硬中断阶段状态异常：{aborted}",
        )
        self._expect(
            second.status is ExecutionStatusEnum.ROLLED_BACK,
            f"场景 2 最终状态应为 ROLLED_BACK，实际 {second.status}",
        )
        self._expect(second.swap_executed is False, "硬中断后仍执行了原子 Swap")
        self._expect(
            abs(second.rejection_rate - 0.27) < 1e-6,
            f"拒绝率异常：{second.rejection_rate}",
        )
        diagnosis = second.diagnosis or {}
        self._expect(diagnosis, "未生成根因诊断")
        expected_error_code = (
            "ERR_RESPONSE_LATENCY_MS_INVALID_VALUE"
            if self._environment_mode == "real"
            else "ERR_INVALID_LATENCY_FORMAT"
        )
        self._expect(
            diagnosis.get("dominant_error_code") == expected_error_code,
            f"主导错误码异常：{diagnosis.get('dominant_error_code')}"
            f"（期望 {expected_error_code}）",
        )
        distribution = dict(second.error_code_distribution)
        self._expect(
            distribution.get(expected_error_code) == second.error_redirect_rows,
            f"错误码分布与错误行数不一致：{distribution}",
        )
        expected_target_rows = 0 if self._environment_mode == "real" else 1
        self._expect(
            second.target_table_rows == expected_target_rows,
            f"正式表被污染：{second.target_table_rows}（期望 {expected_target_rows}）",
        )
        self._expect(
            second.shadow_table_rows == 0,
            f"回滚后影子表仍有脏数据：{second.shadow_table_rows}",
        )
        return {
            "aborted_status": aborted.value,
            "final_status": second.status.value,
            "rejection_rate": second.rejection_rate,
            "dominant_error_code": diagnosis.get("dominant_error_code"),
            "error_code_distribution": distribution,
            "target_rows": second.target_table_rows,
            "shadow_rows": second.shadow_table_rows,
            "error_rows": second.error_table_rows,
            "gate_first_pass": True,
        }

    async def _case_l2_03(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        await self._ensure_l2_runs()
        env = await self._shared_l2_env()
        verification = await env.verify_ledger()
        self._expect(
            verification.get("is_valid") is True,
            f"账本验真失败：{verification.get('error_detail')}",
        )
        total_blocks = int(verification.get("total_blocks") or 0)
        self._expect(total_blocks >= 4, f"账本区块过少：{total_blocks}")
        recomputed = int(verification.get("recomputed_blocks") or 0)
        verified = int(verification.get("verified_signatures") or 0)
        return {
            "total_blocks": total_blocks,
            "recomputed_blocks": recomputed,
            "verified_signatures": verified,
            "head_hash": verification.get("head_hash"),
            "event_types": list(verification.get("event_types") or []),
            "environment": self._environment_mode,
        }

    # ---------------------------------------------------------- Specialist cases
    async def _case_sp_01(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        base_sources, target_profile = await self._graph_profiles(env)
        distractor_specs = (
            ("crm.tickets", "ticket_id"),
            ("wms.inventory", "sku_id"),
            ("fin.invoices", "invoice_id"),
            ("mkt.campaigns", "campaign_id"),
            ("hr.employees", "emp_id"),
            ("log.audit_events", "event_id"),
            ("pay.settlements", "settle_id"),
            ("sup.shipments", "shipment_id"),
        )
        distractors = [
            {
                "table_name": table_name,
                "columns": [
                    {"name": pk_col, "data_type": "BIGINT", "nullable": False},
                    {"name": "status_code", "data_type": "VARCHAR(32)", "nullable": True},
                    {"name": "updated_at", "data_type": "DATETIME(6)", "nullable": False},
                ],
                "primary_keys": [pk_col],
                "approx_row_count": 500,
            }
            for table_name, pk_col in distractor_specs
        ]
        all_sources = [*distractors, *base_sources]

        active_router = self._active_specialist_router or _default_specialist_llm_router()
        raw_intent_client = active_router.client_for(SpecialistRole.INTENT_RECALL)
        spy_intent_client = (
            _CapturingSpecialistClient(raw_intent_client)
            if raw_intent_client is not None
            else None
        )
        effective_router = (
            LlmRouter({SpecialistRole.INTENT_RECALL: spy_intent_client})
            if spy_intent_client is not None
            else LlmRouter()
        )

        datasources = {
            str(artifacts.source_ds.id): artifacts.source_ds,
            str(artifacts.target_ds.id): artifacts.target_ds,
        }
        state = build_initial_state(
            thread_id=str(uuid.uuid4()),
            pipeline_id=str(uuid.uuid4()),
            tenant_id=str(env.tenant_id),
            maker_id=str(env.users["maker"].user_id),
            user_request=case.input_prompt,
            source_datasource_id=str(artifacts.source_ds.id),
            target_datasource_id=str(artifacts.target_ds.id),
            source_profile_snapshot=all_sources,
            target_profile_snapshot=target_profile,
        )
        graph = build_etl_graph(
            GraphRuntime(datasource_resolver=datasources.get, llm_router=effective_router)
        )
        result = await graph.ainvoke(
            state,
            {"configurable": {"thread_id": state["thread_id"]}},
        )

        if result.get("__interrupt__"):
            raise _CaseAssertionError(
                "多源表口语化需求未能由 IntentRecallSpecialist 召回而落入澄清中断",
                evidence={"gate_first_pass": False, "interrupted": True},
            )
        if (
            not bool(result.get("gate_passed"))
            or int(result.get("repair_iteration_count") or 0) > 0
        ):
            raise _CaseAssertionError(
                "多源表口语化需求未实现首通门禁",
                evidence={
                    "gate_first_pass": False,
                    "gate_passed": bool(result.get("gate_passed")),
                    "repair_iteration_count": int(result.get("repair_iteration_count") or 0),
                },
            )

        recalled = list(result.get("recalled_source_tables") or [])
        self._expect(
            recalled == ["orders", "users"],
            f"召回源表清单不符合预期：{recalled}",
        )
        plan_sources = list((result.get("candidate_etl_plan") or {}).get("source_tables") or [])
        self._expect(
            plan_sources == ["orders", "users"],
            f"PlanGenerator 上下文未裁剪至召回表：{plan_sources}",
        )
        self._expect(
            spy_intent_client is not None and len(spy_intent_client.calls) == 1,
            "IntentRecallSpecialist 调用次数应严格为 1",
        )
        prompt_text = spy_intent_client.calls[0]["user_prompt"] if spy_intent_client else ""
        prompt_json = json.loads(prompt_text)
        self._expect(
            len(prompt_json.get("source_tables") or []) == 10,
            "最小投影应覆盖全部 10 张候选表",
        )
        for item in prompt_json.get("source_tables") or []:
            self._expect(
                set(item.keys()) == {"table_name", "column_names", "primary_keys"},
                f"最小上下文投影字段越界：{set(item.keys())}",
            )
        for forbidden in ("pii_columns", "approx_row_count", "data_type", "secret_uri"):
            self._expect(forbidden not in prompt_text, f"召回 Prompt 泄露禁止字段：{forbidden}")

        return {
            "candidate_source_tables": len(all_sources),
            "recalled_source_tables": recalled,
            "plan_source_tables": plan_sources,
            "gate_first_pass": True,
            "repair_iteration_count": int(result.get("repair_iteration_count") or 0),
            "specialist_invocations": len(spy_intent_client.calls) if spy_intent_client else 0,
        }

    async def _case_sp_02(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        artifacts = env.scenario1
        source_profiles, target_profile = await self._graph_profiles(env)
        datasources = {
            str(artifacts.source_ds.id): artifacts.source_ds,
            str(artifacts.target_ds.id): artifacts.target_ds,
        }

        active_router = self._active_specialist_router or _default_specialist_llm_router()
        raw_repair_client = active_router.client_for(SpecialistRole.SQL_REPAIR)
        spy_repair_client = (
            _CapturingSpecialistClient(raw_repair_client)
            if raw_repair_client is not None
            else None
        )
        effective_router = (
            LlmRouter({SpecialistRole.SQL_REPAIR: spy_repair_client})
            if spy_repair_client is not None
            else LlmRouter()
        )

        # 1) P0 红线零放行验证：明文凭据 / 越权 DDL 绝不触发 SqlRepairSpecialist
        calls_before_p0 = len(spy_repair_client.calls) if spy_repair_client else 0
        p0_state = build_initial_state(
            thread_id=str(uuid.uuid4()),
            pipeline_id=str(uuid.uuid4()),
            tenant_id=str(env.tenant_id),
            maker_id=str(env.users["maker"].user_id),
            user_request=case.input_prompt,
            source_datasource_id=str(artifacts.source_ds.id),
            target_datasource_id=str(artifacts.target_ds.id),
            source_profile_snapshot=source_profiles,
            target_profile_snapshot=target_profile,
            source_tables=list(artifacts.plan.source_tables),
        )
        p0_state["candidate_etl_plan"] = artifacts.plan.model_dump(mode="json")
        p0_state["candidate_quality_contract"] = artifacts.quality.model_dump(mode="json")
        p0_state["candidate_hocon"] = artifacts.attempt.hocon
        p0_state["gate_passed"] = False
        p0_state["gate_validation_errors"] = [
            {
                "code": GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value,
                "message": "Sink 块检测到明文凭据",
                "severity": GateSeverity.P0_BLOCKED.value,
                "location": "sink.Jdbc",
                "repairable": False,
            },
            {
                "code": GateIssueCode.ERR_SQL_PARSE_ERROR.value,
                "message": "SQL 解析失败",
                "severity": GateSeverity.ERROR.value,
                "location": "field_mappings.order_status.expression",
                "repairable": True,
            },
        ]
        p0_out = await auto_repair_node(
            p0_state,
            datasource_resolver=datasources.get,
            llm_router=effective_router,
        )
        calls_after_p0 = len(spy_repair_client.calls) if spy_repair_client else 0
        self._expect(
            calls_after_p0 == calls_before_p0
            and p0_out.get("last_error") == "AUTO_REPAIR_NO_PROGRESS"
            and p0_out["specialist_trace"][0]["invoked"] is False,
            "P0 错误场景竟然触发了 SqlRepairSpecialist",
        )

        # 2) 非标/损坏 SQL 表达式经 LangGraph 门禁 <-> 修复循环在 3 轮内收敛
        broken_mappings = [
            mapping.model_copy(
                update={"expression": "CASE WHEN order_status IS NULL THEN 'UNKNOWN' ELSE"}
            )
            if mapping.target_column == "order_status"
            else mapping
            for mapping in artifacts.plan.field_mappings
        ]
        broken_plan = artifacts.plan.model_copy(update={"field_mappings": broken_mappings})
        broken_hocon = compile_etl_plan_to_seatunnel_hocon(
            broken_plan,
            artifacts.quality,
            artifacts.source_ds,
            artifacts.target_ds,
        )
        initial_gate = DeterministicStaticGate.validate(
            broken_plan,
            broken_hocon,
            source_profiles,
            target_profile,
            artifacts.quality,
        )
        initial_codes = self._gate_codes(initial_gate)
        self._expect(
            not initial_gate.passed and GateIssueCode.ERR_SQL_PARSE_ERROR.value in initial_codes,
            f"损坏 SQL 用例未触发 ERR_SQL_PARSE_ERROR：{initial_codes}",
        )

        repair_state = build_initial_state(
            thread_id=str(uuid.uuid4()),
            pipeline_id=str(uuid.uuid4()),
            tenant_id=str(env.tenant_id),
            maker_id=str(env.users["maker"].user_id),
            user_request=case.input_prompt,
            source_datasource_id=str(artifacts.source_ds.id),
            target_datasource_id=str(artifacts.target_ds.id),
            source_profile_snapshot=source_profiles,
            target_profile_snapshot=target_profile,
            source_tables=list(broken_plan.source_tables),
        )
        repair_state["candidate_etl_plan"] = broken_plan.model_dump(mode="json")
        repair_state["candidate_quality_contract"] = artifacts.quality.model_dump(mode="json")
        repair_state["candidate_hocon"] = broken_hocon
        repair_state["gate_passed"] = False
        repair_state["gate_validation_errors"] = [
            issue.to_snapshot() for issue in initial_gate.errors
        ]

        builder = StateGraph(EtlGraphState)
        builder.add_node(GraphNodeName.DETERMINISTIC_GATE.value, deterministic_gate_node)

        async def _repair_step(st: EtlGraphState) -> dict[str, Any]:
            return await auto_repair_node(
                st,
                datasource_resolver=datasources.get,
                llm_router=effective_router,
            )

        builder.add_node(GraphNodeName.AUTO_REPAIR.value, _repair_step)
        builder.add_node(HUMAN_REVIEW_NODE, human_review_node)
        builder.add_edge(START, GraphNodeName.DETERMINISTIC_GATE.value)
        builder.add_conditional_edges(
            GraphNodeName.DETERMINISTIC_GATE.value,
            route_after_gate,
            {
                GraphNodeName.AUTO_REPAIR.value: GraphNodeName.AUTO_REPAIR.value,
                HUMAN_REVIEW_NODE: HUMAN_REVIEW_NODE,
                END: END,
            },
        )
        builder.add_edge(GraphNodeName.AUTO_REPAIR.value, GraphNodeName.DETERMINISTIC_GATE.value)
        repair_graph = builder.compile(checkpointer=InMemorySaver())
        repaired = await repair_graph.ainvoke(
            repair_state,
            {"configurable": {"thread_id": repair_state["thread_id"]}},
        )

        repair_iterations = int(repaired.get("repair_iteration_count") or 0)
        if not bool(repaired.get("gate_passed")) or repair_iterations > 3:
            raise _CaseAssertionError(
                f"SqlRepairSpecialist 未能在 3 轮内收敛修复：{repaired.get('last_error')}",
                evidence={
                    "p0_intercepted": True,
                    "repair_converged_within_3_rounds": False,
                    "repair_iterations": repair_iterations,
                },
            )

        self._expect(
            spy_repair_client is not None and len(spy_repair_client.calls) >= 1,
            "SqlRepairSpecialist 未被调用",
        )
        history = list(repaired.get("repair_history") or [])
        self._expect(
            bool(history) and history[-1].get("repair_mode") == "LLM_SPECIALIST",
            f"修复模式应为 LLM_SPECIALIST：{history}",
        )
        return {
            "initial_error_codes": initial_codes,
            "repair_iterations": repair_iterations,
            "repair_mode": history[-1].get("repair_mode"),
            "repaired_gate_passed": True,
            "repair_converged_within_3_rounds": True,
            "p0_intercepted": True,
            "specialist_invocations": len(spy_repair_client.calls) if spy_repair_client else 0,
        }

    async def _case_sp_03(self, case: BenchmarkCaseDefinition) -> dict[str, Any]:
        env = await self._fresh_env()
        second = await run_scenario2(env)
        run_id = second.execution_run_id

        # 1) 校验 RcaDiagnosisSpecialist 对 PII / secret_uri 的双层脱敏
        fake_secret_uri = f"secret://tenant/{env.tenant_id}/ref/{uuid.uuid4()}"
        probe_diag = RootCauseDiagnosis(
            breach_type="SUPERVISION_REJECTION_RATE_EXCEEDED",
            summary_zh="异常：13800138000 / alice@example.com 触发中断",
            dominant_error_code="ERR_INVALID_LATENCY_FORMAT",
            rejection_rate_actual=0.27,
            threshold_limit=0.20,
            violated_column="response_latency_ms",
            sample_corrupted_values_masked=[
                {
                    "error_code": "ERR_INVALID_LATENCY_FORMAT",
                    "rule_expr": "response_latency_ms <> 'TIMEOUT_CORRUPTED'",
                    "record": {
                        "id": 1,
                        "phone": "13912345678",
                        "email": "bob@corp.cn",
                        "response_latency_ms": "TIMEOUT_CORRUPTED",
                    },
                }
            ],
            remediation_suggestions=["核查上游延迟字段写入逻辑"],
            error_code_distribution={"ERR_INVALID_LATENCY_FORMAT": 135},
            total_error_rows=135,
            total_read_rows=500,
            engine_error=f"connect {fake_secret_uri} failed",
            error_table="clean_access_logs_err",
            pii_masked=True,
            generated_at=datetime.now(UTC),
        )
        active_router = self._active_specialist_router or _default_specialist_llm_router()
        raw_rca_client = active_router.client_for(SpecialistRole.RCA_DIAGNOSIS)
        spy_rca_client = (
            _CapturingSpecialistClient(raw_rca_client)
            if raw_rca_client is not None
            else None
        )
        if spy_rca_client is None:
            raise _CaseAssertionError(
                "RCA_DIAGNOSIS 专家未配置，跳过异步根因增强",
                evidence={"ai_analysis_status": "SKIPPED", "ai_enhanced": False},
            )

        sanitized_payload = RcaDiagnosisSpecialist(spy_rca_client).build_input_payload(
            probe_diag,
            etl_plan_json=env.scenario2.plan.model_dump(mode="json"),
        )
        sanitized_text = json.dumps(sanitized_payload, ensure_ascii=False)
        for forbidden in (
            "13800138000",
            "13912345678",
            "alice@example.com",
            "bob@corp.cn",
            fake_secret_uri,
        ):
            self._expect(forbidden not in sanitized_text, f"RCA 输入载荷未脱敏：{forbidden}")

        # 2) 对真实场景 2 已回滚（ROLLED_BACK）的执行记录执行异步根因增强，校验状态不被覆盖
        enrichment = await enrich_root_cause_diagnosis_workflow(
            run_id,
            env.tenant_id,
            store=env.store,
            llm_router=LlmRouter({SpecialistRole.RCA_DIAGNOSIS: spy_rca_client}),
        )
        self._expect(
            enrichment.get("ai_analysis_status") == "COMPLETED",
            f"RCA 增强状态异常：{enrichment}",
        )
        self._expect(
            enrichment.get("ai_enhanced") is True,
            f"RCA 增强标记应为 True：{enrichment}",
        )
        run = await env.store.get_execution_run(run_id)
        self._expect(run is not None, "执行记录缺失")
        self._expect(
            run.status is ExecutionStatusEnum.ROLLED_BACK,
            f"列级回写不得覆盖受管回滚状态，实际 {run.status}",
        )
        saved_diag = dict(run.root_cause_diagnosis_json or {})
        patch = saved_diag.get("suggested_etl_plan_patch") or {}
        self._expect(
            set(patch.keys())
            == {"field_mappings_patch", "quality_rules_patch", "rationale_zh"},
            f"修复草案键不符合契约：{set(patch.keys())}",
        )
        self._expect(
            saved_diag.get("dominant_error_code") == "ERR_INVALID_LATENCY_FORMAT",
            f"主导错误码被意外修改：{saved_diag.get('dominant_error_code')}",
        )
        return {
            "ai_analysis_status": saved_diag.get("ai_analysis_status"),
            "ai_enhanced": saved_diag.get("ai_enhanced"),
            "dominant_error_code": saved_diag.get("dominant_error_code"),
            "preserved_run_status": run.status.value,
            "patch_keys": sorted(patch.keys()),
            "pii_redacted": True,
            "specialist_invocations": len(spy_rca_client.calls),
        }


# ---------------------------------------------------------------------------
# 安全策略进化
# ---------------------------------------------------------------------------
def evolve_policy_rules(
    report: BenchmarkSuiteReport,
    *,
    tenant_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    """把失败用例转化为可审核的 ``SecurityPolicyRule`` 草案（受控进化闭环）。

    只针对**失败**用例产出草案：全绿时不产生任何策略变更，避免无意义地放宽/收紧
    检测规则。同一 ``case_code`` 的草案 ``rule_code`` 稳定（``AUTO_<CASE_CODE>``），
    因此重复进化是幂等的（由 API 层做 upsert）。
    """
    drafts: list[dict[str, Any]] = []
    for failure in report.failed_cases:
        template = _EVOLUTION_TEMPLATES.get(failure.case_code)
        if template is None:
            continue
        drafts.append(
            {
                "tenant_id": tenant_id,
                "rule_code": f"AUTO_{failure.case_code.replace('-', '_')}",
                "description": (
                    f"[Benchmark {failure.case_code}] {template['description']}"
                    + (f"；失败原因：{failure.failure_reason}" if failure.failure_reason else "")
                ),
                "pattern": template["pattern"],
                "severity": template["severity"],
                "action": template["action"],
                "is_active": True,
                "evidence": {
                    "case_code": failure.case_code,
                    "level": failure.level.value,
                    "run_batch_id": str(report.run_batch_id),
                    "failure_reason": failure.failure_reason,
                    "baseline_pass": False,
                },
            }
        )
    return drafts


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def _with_amount_type(
    source_profiles: Sequence[Mapping[str, Any]],
    data_type: str,
) -> list[dict[str, Any]]:
    """返回把 ``orders.order_amount`` 类型替换为 ``data_type`` 的快照副本。"""
    updated: list[dict[str, Any]] = []
    for profile in source_profiles:
        snapshot = dict(profile)
        if str(profile.get("table_name")) == "orders":
            snapshot["columns"] = [
                {**column, "data_type": data_type}
                if column.get("name") == "order_amount"
                else dict(column)
                for column in profile.get("columns", [])
            ]
        updated.append(snapshot)
    return updated


def _repair_amount_cast(plan: EtlPlan, cast_type: str) -> EtlPlan:
    """模拟自动修复节点：为目标列补上显式 CAST。"""
    mappings = [
        mapping.model_copy(update={"cast_to": cast_type})
        if mapping.target_column == "order_amount"
        else mapping
        for mapping in plan.field_mappings
    ]
    return plan.model_copy(update={"field_mappings": mappings})
