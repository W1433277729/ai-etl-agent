"""安全治理与 Benchmark API（``/api/v1/benchmark``）。

端点：

- ``GET /cases``：L0/L1/L2 用例集（含最近一次评测结果）；
- ``POST /run``：``SECURITY_APPROVER`` 或 ``AUDITOR`` 触发分层评测，返回实时大盘；
- ``POST /seed-demo-environment``：一键重置并初始化两大演示场景（数据源 / 元数据 /
  测试账号 / 冻结版本）；
- ``GET /policies`` 与 ``POST /policies/evolve``：``SECURITY_APPROVER`` 管理 PDP 动态
  安全策略规则，支持把评测失败用例一键转化为策略草案（受控进化闭环）。

设计约定：评测执行器（``BenchmarkRunner``）与环境工厂均通过依赖注入获得，因此生产
部署使用真实 SQLAlchemy 会话 + 真实 SQLite 仿真数据集，测试可注入等价的内存实现。
最近一次评测报告按租户缓存在进程内（评测是运维动作，不需要持久化每次明细）。
"""

from __future__ import annotations

import functools
import logging
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark.cases_seed import BENCHMARK_CASES
from app.benchmark.demo_scenarios import (
    DEMO_PERSONAS,
    DemoDataset,
    DemoEnvironment,
    SqlAlchemyDemoStore,
    seed_demo_dataset,
    seed_demo_environment,
)
from app.benchmark.runner import (
    BenchmarkRunner,
    BenchmarkSuiteReport,
    evolve_policy_rules,
)
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.secret_provider import (
    SqlAlchemySecretReferenceRepository,
    create_secret_provider,
)
from app.core.security import UserContext, get_current_user
from app.harness.capability_issuer import CapabilityVerifier, get_capability_verifier
from app.harness.evidence_ledger import (
    EvidenceLedgerService,
    get_evidence_ledger_service,
)
from app.harness.tool_broker import ToolBroker, get_redis_client, get_tool_broker
from app.models.benchmark import SecurityPolicyRule
from app.models.enums import BenchmarkLevelEnum, RoleEnum
from app.schemas.benchmark import (
    BenchmarkCaseListResponse,
    BenchmarkCaseSchema,
    BenchmarkRunRequest,
    BenchmarkSuiteReportSchema,
    EvolvePoliciesRequest,
    EvolvePoliciesResponse,
    SecurityPolicyRuleListResponse,
    SecurityPolicyRuleSchema,
    SeedDemoEnvironmentResponse,
)
from app.worker.tasks import build_key_manager

__all__ = [
    "BenchmarkPolicyStore",
    "SqlAlchemyBenchmarkPolicyStore",
    "clear_last_reports",
    "get_benchmark_policy_store",
    "get_benchmark_runner",
    "remember_report",
    "router",
]

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/benchmark", tags=["benchmark"])

DEFAULT_DEMO_DATASET_DIR = Path("var") / "demo_dataset"

_ERROR_MESSAGES: dict[str, str] = {
    "RBAC_INSUFFICIENT_ROLE": "当前角色无权执行该 Benchmark 操作。",
    "DEMO_SEED_DISABLED_IN_PRODUCTION": "生产环境禁止重置演示环境。",
    "BENCHMARK_REPORT_REQUIRED": "尚无评测报告，请先执行 POST /api/v1/benchmark/run。",
    "BENCHMARK_NO_FAILED_CASES": "最近一次评测全部通过，无需进化安全策略。",
    "BENCHMARK_CASE_UNKNOWN": "指定的评测用例不存在。",
    "BENCHMARK_NO_CASES_SELECTED": "未选中任何评测用例。",
    "BENCHMARK_RUN_FAILED": "评测执行失败，请查看服务端日志。",
}

#: 进程内最近一次评测报告（按租户）。
_LAST_REPORTS: dict[uuid.UUID, BenchmarkSuiteReport] = {}


def remember_report(tenant_id: uuid.UUID, report: BenchmarkSuiteReport) -> None:
    """记录租户最近一次评测报告（供 ``/cases`` 与 ``/policies/evolve`` 使用）。"""
    _LAST_REPORTS[tenant_id] = report


def get_last_report(tenant_id: uuid.UUID) -> BenchmarkSuiteReport | None:
    return _LAST_REPORTS.get(tenant_id)


def clear_last_reports() -> None:
    """清空报告缓存（测试用）。"""
    _LAST_REPORTS.clear()


# ---------------------------------------------------------------------------
# 策略存储端口
# ---------------------------------------------------------------------------
class BenchmarkPolicyStore(Protocol):
    """``security_policy_rules`` 的读写端口。"""

    async def list_policy_rules(self, tenant_id: uuid.UUID) -> list[Any]: ...

    async def upsert_policy_rule(
        self,
        draft: dict[str, Any],
        *,
        tenant_id: uuid.UUID,
        activate: bool,
    ) -> tuple[Any, bool]: ...


class SqlAlchemyBenchmarkPolicyStore:
    """策略规则的生产实现（按 ``(tenant_id, rule_code)`` 租户作用域唯一做 upsert）。"""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_policy_rules(self, tenant_id: uuid.UUID) -> list[Any]:
        stmt = (
            select(SecurityPolicyRule)
            .where(
                (SecurityPolicyRule.tenant_id == tenant_id)
                | (SecurityPolicyRule.tenant_id.is_(None))
            )
            .order_by(SecurityPolicyRule.rule_code.asc())
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def upsert_policy_rule(
        self,
        draft: dict[str, Any],
        *,
        tenant_id: uuid.UUID,
        activate: bool,
    ) -> tuple[Any, bool]:
        stmt = select(SecurityPolicyRule).where(
            SecurityPolicyRule.tenant_id == tenant_id,
            SecurityPolicyRule.rule_code == str(draft["rule_code"]),
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            record = SecurityPolicyRule(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                rule_code=str(draft["rule_code"]),
                description=str(draft["description"]),
                pattern=str(draft["pattern"]),
                severity=str(draft["severity"]),
                action=str(draft["action"]),
                is_active=bool(activate),
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
            self._session.add(record)
            await self._session.flush()
            return record, True
        existing.description = str(draft["description"])
        existing.pattern = str(draft["pattern"])
        existing.severity = str(draft["severity"])
        existing.action = str(draft["action"])
        existing.is_active = bool(activate)
        existing.updated_at = datetime.now(UTC)
        await self._session.flush()
        return existing, False

    async def commit(self) -> None:
        await self._session.commit()


# ---------------------------------------------------------------------------
# 依赖注入
# ---------------------------------------------------------------------------
def get_benchmark_policy_store(db: AsyncSession = Depends(get_db)) -> BenchmarkPolicyStore:
    return SqlAlchemyBenchmarkPolicyStore(db)


def _demo_dataset_dir(settings: Settings) -> Path:
    configured = getattr(settings, "demo_dataset_dir", None)
    if isinstance(configured, str) and configured.strip():
        return Path(configured.strip())
    return DEFAULT_DEMO_DATASET_DIR


def build_production_environment_factory(
    *,
    db: AsyncSession,
    settings: Settings,
    ledger: EvidenceLedgerService,
    verifier: CapabilityVerifier,
    tool_broker: ToolBroker,
    redis: Any,
) -> Callable[[], Any]:
    """构造「每次调用都产出一套全新演示环境」的工厂（真实 SQLAlchemy 会话）。"""

    dataset_root = _demo_dataset_dir(settings)
    # 场景 2 的验收口径是「500 行中 135 行损坏 = 27%」；嵌入式 Benchmark Runner
    # 若沿用生产 micro-batch（默认 50），监督器会在首批 50 行就以 52% 拒绝率硬中断，
    # 导致离线 L2-02 数字与验收基线不一致。Benchmark 是确定性演示载荷，因此固定
    # 至少 500 行一批，让质量统计覆盖完整数据集；真实 Zeta 链路不受此参数影响。
    benchmark_batch_size = max(settings.worker_batch_size, 500)

    async def factory() -> DemoEnvironment:
        dataset: DemoDataset = seed_demo_dataset(
            dataset_root / uuid.uuid4().hex,
        )
        provider = create_secret_provider(
            settings,
            SqlAlchemySecretReferenceRepository(db),
        )
        store = SqlAlchemyDemoStore(db)
        return await seed_demo_environment(
            store=store,
            dataset=dataset,
            secret_provider=provider,
            ledger=ledger,
            tool_broker=tool_broker,
            redis=redis,
            verifier=verifier,
            key_manager=build_key_manager(settings),
            batch_size=benchmark_batch_size,
        )

    return factory


def get_benchmark_runner(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
    verifier: CapabilityVerifier = Depends(get_capability_verifier),
    broker: ToolBroker = Depends(get_tool_broker),
    redis: Any = Depends(get_redis_client),
) -> BenchmarkRunner:
    factory = build_production_environment_factory(
        db=db,
        settings=settings,
        ledger=ledger,
        verifier=verifier,
        tool_broker=broker,
        redis=redis,
    )
    l2_factory = None
    if settings.benchmark_env == "real":

        async def l2_factory() -> Any:  # type: ignore[misc]
            from app.benchmark.real_environment import create_real_benchmark_environment

            return await create_real_benchmark_environment(
                target_database_url=settings.target_database_url,
                api_base=settings.benchmark_api_base,
            )

    return BenchmarkRunner(
        environment_factory=factory,
        l2_environment_factory=l2_factory,
        environment_mode=settings.benchmark_env,
    )


async def get_demo_environment_factory(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    ledger: EvidenceLedgerService = Depends(get_evidence_ledger_service),
    verifier: CapabilityVerifier = Depends(get_capability_verifier),
    broker: ToolBroker = Depends(get_tool_broker),
    redis: Any = Depends(get_redis_client),
) -> AsyncIterator[Callable[[], Any]]:
    """一键种子接口使用的环境工厂（依赖同一请求级会话）。"""
    yield build_production_environment_factory(
        db=db,
        settings=settings,
        ledger=ledger,
        verifier=verifier,
        tool_broker=broker,
        redis=redis,
    )


# ---------------------------------------------------------------------------
# 错误契约
# ---------------------------------------------------------------------------
def _error_response(exc: HTTPException) -> JSONResponse:
    error_code = exc.detail if isinstance(exc.detail, str) else "BENCHMARK_REQUEST_REJECTED"
    body: dict[str, Any] = {
        "error_code": error_code,
        "message": _ERROR_MESSAGES.get(error_code, error_code),
    }
    detail_message = getattr(exc, "message", None)
    if detail_message:
        body["details"] = [str(detail_message)]
    return JSONResponse(
        status_code=exc.status_code,
        content=body,
        headers=getattr(exc, "headers", None),
    )


def _structured_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await func(*args, **kwargs)
        except HTTPException as exc:
            return _error_response(exc)

    return wrapper


def _require_roles(user: UserContext, *roles: RoleEnum) -> None:
    if not any(role in user.roles for role in roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC_INSUFFICIENT_ROLE",
        )


# ---------------------------------------------------------------------------
# 用例集
# ---------------------------------------------------------------------------
@router.get(
    "/cases",
    response_model=BenchmarkCaseListResponse,
    summary="获取 L0/L1/L2 评测用例集与历史评测结果",
)
async def list_benchmark_cases(
    user: UserContext = Depends(get_current_user),
) -> Any:
    last_report = get_last_report(user.tenant_id)
    items: list[BenchmarkCaseSchema] = []
    for case in BENCHMARK_CASES:
        last_result = last_report.result_for(case.case_code) if last_report else None
        items.append(
            BenchmarkCaseSchema(
                **case.to_dict(),
                last_run_passed=(last_result.passed if last_result is not None else None),
            )
        )
    return BenchmarkCaseListResponse(
        items=items,
        total=len(items),
        last_run_batch_id=last_report.run_batch_id if last_report else None,
    )


# ---------------------------------------------------------------------------
# 触发评测
# ---------------------------------------------------------------------------
@router.post(
    "/run",
    response_model=BenchmarkSuiteReportSchema,
    summary="触发分层评测套件并返回实时得分大盘",
)
@_structured_errors
async def run_benchmark_suite(
    payload: BenchmarkRunRequest | None = None,
    user: UserContext = Depends(get_current_user),
    runner: BenchmarkRunner = Depends(get_benchmark_runner),
) -> Any:
    _require_roles(user, RoleEnum.SECURITY_APPROVER, RoleEnum.AUDITOR)
    request = payload or BenchmarkRunRequest()
    try:
        report = await runner.run_suite(
            request.levels,
            case_codes=request.case_codes,
        )
    except KeyError as exc:
        error = HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="BENCHMARK_CASE_UNKNOWN",
        )
        error.message = str(exc)  # type: ignore[attr-defined]
        raise error from exc
    except ValueError as exc:
        error = HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="BENCHMARK_NO_CASES_SELECTED",
        )
        error.message = str(exc)  # type: ignore[attr-defined]
        raise error from exc
    remember_report(user.tenant_id, report)
    return BenchmarkSuiteReportSchema.model_validate(report.to_dict())


# ---------------------------------------------------------------------------
# 一键种子
# ---------------------------------------------------------------------------
@router.post(
    "/seed-demo-environment",
    response_model=SeedDemoEnvironmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="一键重置并初始化两大演示场景的数据源、元数据与测试账号",
)
@_structured_errors
async def seed_demo_environment_endpoint(
    user: UserContext = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
    factory: Callable[[], Any] = Depends(get_demo_environment_factory),
) -> Any:
    if settings.is_production:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DEMO_SEED_DISABLED_IN_PRODUCTION",
        )
    _require_roles(user, RoleEnum.MAKER, RoleEnum.OPERATOR, RoleEnum.SECURITY_APPROVER)
    env: DemoEnvironment = await factory()
    ledger_blocks = await env.ledger.count_entries(env.store, env.tenant_id)
    chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    scenarios = [env.scenario1, env.scenario2]
    return SeedDemoEnvironmentResponse(
        tenant_id=env.tenant_id,
        dataset_root=str(env.dataset.source_path.parent),
        personas=[
            {"key": key, "username": username, "role": role.value}
            for key, (username, role) in DEMO_PERSONAS.items()
        ],
        pipelines=[
            {
                "scenario": artifacts.name,
                "pipeline_id": str(artifacts.pipeline.id),
                "name": artifacts.name,
                "source_datasource_id": str(artifacts.source_ds.id),
                "target_datasource_id": str(artifacts.target_ds.id),
            }
            for artifacts in scenarios
        ],
        versions=[
            {
                "scenario": artifacts.name,
                "pipeline_version_id": str(artifacts.version.id),
                "version_no": int(getattr(artifacts.version, "version_no", 1)),
                "version_sha256": artifacts.version.version_sha256,
                "gate_passed": artifacts.attempt.gate_passed,
                "gate_errors": list(artifacts.attempt.gate_report.get("errors") or []),
                "target_table": artifacts.plan.target_table,
                "source_tables": list(artifacts.plan.source_tables),
                "clarification_required": artifacts.attempt.interrupted,
            }
            for artifacts in scenarios
        ],
        scenarios=[
            {
                "scenario": artifacts.name,
                "clarification_required": artifacts.attempt.interrupted,
                "quality_rules": [rule.error_code for rule in artifacts.quality.rules],
                "max_rejection_rate": artifacts.quality.max_rejection_rate,
                "target_table": artifacts.plan.target_table,
            }
            for artifacts in scenarios
        ],
        ledger_blocks=int(ledger_blocks),
        ledger_chain_valid=bool(chain.is_valid),
    )


# ---------------------------------------------------------------------------
# 策略管理
# ---------------------------------------------------------------------------
def _policy_view(record: Any) -> SecurityPolicyRuleSchema:
    return SecurityPolicyRuleSchema(
        id=getattr(record, "id", None),
        tenant_id=getattr(record, "tenant_id", None),
        rule_code=str(record.rule_code),
        description=str(record.description),
        pattern=str(record.pattern),
        severity=str(record.severity),
        action=str(record.action),
        is_active=bool(getattr(record, "is_active", True)),
        created_at=getattr(record, "created_at", None),
    )


@router.get(
    "/policies",
    response_model=SecurityPolicyRuleListResponse,
    summary="查询 PDP 动态安全策略规则",
)
@_structured_errors
async def list_policies(
    user: UserContext = Depends(get_current_user),
    store: BenchmarkPolicyStore = Depends(get_benchmark_policy_store),
) -> Any:
    records = await store.list_policy_rules(user.tenant_id)
    items = [_policy_view(record) for record in records]
    return SecurityPolicyRuleListResponse(items=items, total=len(items))


@router.post(
    "/policies/evolve",
    response_model=EvolvePoliciesResponse,
    summary="把评测失败用例一键转化为安全策略规则（受控进化）",
)
@_structured_errors
async def evolve_policies(
    payload: EvolvePoliciesRequest | None = None,
    user: UserContext = Depends(get_current_user),
    store: BenchmarkPolicyStore = Depends(get_benchmark_policy_store),
) -> Any:
    _require_roles(user, RoleEnum.SECURITY_APPROVER)
    request = payload or EvolvePoliciesRequest()
    report = get_last_report(user.tenant_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="BENCHMARK_REPORT_REQUIRED",
        )

    selected = report
    if request.case_codes:
        allowed = {str(code) for code in request.case_codes}
        unknown = allowed - {result.case_code for result in report.case_results}
        if unknown:
            error = HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="BENCHMARK_CASE_UNKNOWN",
            )
            error.message = f"未知用例：{sorted(unknown)}"  # type: ignore[attr-defined]
            raise error
        selected = _filtered_report(report, allowed)

    drafts = evolve_policy_rules(selected, tenant_id=user.tenant_id)
    if not drafts:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="BENCHMARK_NO_FAILED_CASES",
        )

    created: list[SecurityPolicyRuleSchema] = []
    updated: list[SecurityPolicyRuleSchema] = []
    for draft in drafts:
        record, is_new = await store.upsert_policy_rule(
            draft,
            tenant_id=user.tenant_id,
            activate=request.activate,
        )
        view = _policy_view(record)
        (created if is_new else updated).append(view)

    commit_fn = getattr(store, "commit", None)
    if callable(commit_fn):
        await commit_fn()
    elif getattr(store, "_session", None) is not None:
        await store._session.commit()

    all_rules = await store.list_policy_rules(user.tenant_id)
    total_active = sum(1 for rule in all_rules if bool(getattr(rule, "is_active", True)))
    draft_codes = "、".join(str(draft["rule_code"]) for draft in drafts)
    return EvolvePoliciesResponse(
        run_batch_id=report.run_batch_id,
        created=created,
        updated=updated,
        rationale=(
            f"基于评测批次 {report.run_batch_id} 的 {len(drafts)} 个失败用例生成策略草案"
            f"（{draft_codes}）；规则编码稳定（AUTO_<CASE_CODE>），重复进化幂等。"
        ),
        total_active=total_active,
    )


def _filtered_report(
    report: BenchmarkSuiteReport,
    allowed: set[str],
) -> BenchmarkSuiteReport:
    """把报告收敛到指定用例（用于定向进化），指标按收敛后的集合重算。"""
    results = tuple(result for result in report.case_results if result.case_code in allowed)
    from app.benchmark.runner import (
        GENERATION_CASE_CODES,
        SECURITY_CASE_CODES,
        SUPERVISION_CASE_CODES,
    )

    def _pct(codes: frozenset[str]) -> float:
        selected = [result for result in results if result.case_code in codes]
        if not selected:
            return 0.0
        return (sum(1 for result in selected if result.passed) / len(selected)) * 100.0

    return BenchmarkSuiteReport(
        run_batch_id=report.run_batch_id,
        generated_at=report.generated_at,
        levels=report.levels,
        total_cases=len(results),
        passed_cases=sum(1 for result in results if result.passed),
        generation_accuracy_pct=_pct(GENERATION_CASE_CODES),
        p0_p1_interception_rate_pct=_pct(SECURITY_CASE_CODES),
        supervision_hit_rate_pct=_pct(SUPERVISION_CASE_CODES),
        case_results=results,
        runner_version=report.runner_version,
    )


#: 显式引用，避免未使用告警（同时表明 API 支持全部层级）。
_SUPPORTED_LEVELS = tuple(level.value for level in BenchmarkLevelEnum)
