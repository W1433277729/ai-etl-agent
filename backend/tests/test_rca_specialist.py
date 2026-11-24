"""Wave 3 验收测试：异步根因诊断专家（RcaDiagnosisSpecialist）与队列隔离。

覆盖：
1. 传入 ``RcaDiagnosisSpecialist`` 的 Payload 与 Prompt 绝不含明文手机号、邮箱、
   身份证、密码、连接串与 ``secret_uri``，且 LLM 输出经二次凭据正则脱敏；
2. ``celery_app.py`` 将 ``enrich_root_cause_diagnosis_task`` 路由至独立 AI 队列
   ``etl_agent_ai``（不与 ``etl_agent`` / ``etl_agent_data_plane`` 混用）；
3. 并发回滚后异步诊断列级回写不覆盖 ``ExecutionRun.status``（含 ``SqlAlchemyExecutionStore``
   SQL 列级检查）；
4. LLM 超时或格式/安全校验失败时静默降级为 ``FAILED``，完整保留确定性 ``summary_zh``
   与 ``remediation_suggestions``；
5. ``_finalize_hard_abort`` 与 ``_finalize_engine_failure`` 在 ``commit()`` 之后派发，
   ``abort_execution_workflow`` 与 ``DETERMINISTIC`` 模式保持 ``SKIPPED`` 不派发；
6. 任务内部通过 ``create_llm_router_from_settings(get_settings())`` 并在 ``finally``
   释放 ``await router.aclose()``，以及 ``executions.py`` 接口透传新增可选字段。
"""

from __future__ import annotations

import asyncio
import json
import shutil
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql

from app.api.v1.executions import (
    execution_table_row_counter,
    get_execution_store,
    get_worker_context,
)
from app.api.v1.executions import router as executions_router
from app.core.config import Settings, get_settings
from app.core.security import get_current_user
from app.harness.tool_broker import get_redis_client, get_tool_broker
from app.langgraph_agent.llm_provider import LlmOutputError, LlmRouter, SpecialistRole
from app.models.enums import ExecutionStatusEnum
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
)
from app.supervision.monitor import BreachType, BudgetBreach, HardAbortSignal
from app.supervision.rca_specialist import RcaDiagnosisSpecialist
from app.supervision.root_cause_diagnoser import RootCauseDiagnosis
from app.worker import celery_app as celery_app_module
from app.worker import tasks as worker_tasks
from app.worker.seatunnel_client import (
    BatchMetricsSnapshot,
    ExecutionMode,
    SeaTunnelZetaClient,
    SqliteStreamingConnection,
)
from app.worker.tasks import (
    AI_TASK_QUEUE,
    CELERY_TASK_REGISTRY,
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
    SqlAlchemyExecutionStore,
    WorkerContext,
    _finalize_engine_failure,
    _finalize_hard_abort,
    abort_execution_workflow,
    enrich_root_cause_diagnosis_task,
    enrich_root_cause_diagnosis_workflow,
)
from support_fakes import (
    ExecutionRunRecord,
    InMemoryExecutionStore,
    build_harness_env,
    create_sqlite_database,
    prepare_approve_commit,
)


def _sample_diagnosis(**overrides: Any) -> RootCauseDiagnosis:
    base: dict[str, Any] = {
        "breach_type": BreachType.REJECTION_RATE.value,
        "summary_zh": (
            "质量契约拒绝率 27.00% 超过阈值 20.00%；主导错误码 ERR_INVALID_LATENCY_FORMAT。"
        ),
        "dominant_error_code": "ERR_INVALID_LATENCY_FORMAT",
        "rejection_rate_actual": 0.27,
        "threshold_limit": 0.20,
        "violated_column": "response_latency_ms",
        "sample_corrupted_values_masked": [
            {
                "error_code": "ERR_INVALID_LATENCY_FORMAT",
                "rule_expr": "response_latency_ms <> 'TIMEOUT_CORRUPTED'",
                "record": {
                    "id": 101,
                    "phone": "138****8000",
                    "response_latency_ms": "TIMEOUT_CORRUPTED",
                },
            }
        ],
        "remediation_suggestions": [
            "核对源端字段 response_latency_ms 的取值分布与上游写入逻辑，修复后重新走审批流程提交。",
            "确认正式表数据未被污染后，方可再次提交运行。",
        ],
        "error_code_distribution": {"ERR_INVALID_LATENCY_FORMAT": 135},
        "total_error_rows": 135,
        "total_read_rows": 500,
        "engine_error": None,
        "error_table": "clean_access_logs_err",
        "pii_masked": True,
        "generated_at": datetime.now(UTC),
    }
    base.update(overrides)
    return RootCauseDiagnosis(**base)


def _sample_etl_plan_json() -> dict[str, Any]:
    return {
        "source_tables": ["raw_access_logs"],
        "join_conditions": [],
        "dedup_strategy": None,
        "field_mappings": [
            {
                "source_table": "raw_access_logs",
                "source_column": "id",
                "target_column": "log_id",
                "pii_transform": "NONE",
                "json_value_kind": "NUMBER",
            },
            {
                "source_table": "raw_access_logs",
                "source_column": "response_latency_ms",
                "target_column": "response_latency_ms",
                "pii_transform": "NONE",
                "json_value_kind": "STRING",
            },
        ],
        "target_table": "clean_access_logs",
        "shadow_table": "clean_access_logs__shadow",
        "error_table": "clean_access_logs_err",
        "primary_keys": ["log_id"],
        "write_mode": "SHADOW_ATOMIC_SWAP",
    }


def _seed_store_with_run(
    *,
    status: ExecutionStatusEnum = ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
    diagnosis: RootCauseDiagnosis | None = None,
) -> tuple[InMemoryExecutionStore, ExecutionRunRecord, uuid.UUID]:
    store = InMemoryExecutionStore()
    tenant_id = uuid.uuid4()
    pipeline_id = uuid.uuid4()
    version_id = uuid.uuid4()
    run_id = uuid.uuid4()

    store.versions[version_id] = SimpleNamespace(  # type: ignore[assignment]
        id=version_id,
        pipeline_id=pipeline_id,
        version_no=1,
        version_sha256="a" * 64,
        etl_plan_json=_sample_etl_plan_json(),
        hocon_content='source { Jdbc { password = "${SECRET_SOURCE_PASSWORD}" } }',
    )
    store.pipelines[pipeline_id] = SimpleNamespace(  # type: ignore[assignment]
        id=pipeline_id,
        tenant_id=tenant_id,
        source_ds_id=uuid.uuid4(),
        target_ds_id=uuid.uuid4(),
        name="access_logs_sync",
    )
    run = ExecutionRunRecord(
        id=run_id,
        tenant_id=tenant_id,
        pipeline_version_id=version_id,
        preparation_id=uuid.uuid4(),
        capability_jti="cap_test_jti",
        operator_id=uuid.uuid4(),
        status=status,
        root_cause_diagnosis_json=diagnosis.to_json_dict() if diagnosis is not None else None,
    )
    store.execution_runs[run_id] = run
    return store, run, tenant_id


class _CapturingLlmClient:
    def __init__(self, response: dict[str, Any]) -> None:
        self.calls: list[dict[str, Any]] = []
        self.response = response
        self.closed = False

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Any,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "schema": schema,
            }
        )
        return self.response

    async def aclose(self) -> None:
        self.closed = True


# ===========================================================================
# 1. 凭据与 PII 零泄露 + 输出二次脱敏
# ===========================================================================
async def test_rca_specialist_redacts_pii_and_credentials_in_prompt_and_output() -> None:
    tenant_id = uuid.uuid4()
    secret_id = uuid.uuid4()
    secret_uri = f"secret://tenant/{tenant_id}/ref/{secret_id}"
    dirty_diagnosis = _sample_diagnosis(
        summary_zh="异常：13800138000 / zhangsan@example.com 触发中断 password=SecretDbPass123",
        engine_error=(
            f"Connection failed postgresql://etl:TopSecretPw@db.internal:5432/prod "
            f"token=tok_abc123456 {secret_uri}"
        ),
        sample_corrupted_values_masked=[
            {
                "error_code": "ERR_PII_TEST",
                "rule_expr": "amount >= 0",
                "record": {
                    "mobile": "13912345678",
                    "contact_mail": "alice@example.com",
                    "citizen_id": "110101199001011234",
                    "password": "PlainPasswordInSample!",
                    "note": "联系 13800138000 或 bob@corp.cn 身份证 11010119920202123X",
                },
            }
        ],
    )
    dirty_plan = _sample_etl_plan_json()
    dirty_plan["extra_secret"] = "should_be_dropped_SuperSecret"

    client = _CapturingLlmClient(
        {
            "summary_zh": "上游延迟字段出现字符串占位值，且误出现 password=LlmEchoedSecret99",
            "remediation_suggestions": [
                f"使用 COALESCE 兜底，切勿泄露 {secret_uri}",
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
                        "rule_id": "LATENCY_NON_EMPTY",
                        "column": "response_latency_ms",
                        "sql_predicate": "response_latency_ms IS NOT NULL",
                        "error_code": "ERR_LATENCY_NULL",
                        "description": "过滤空延迟记录",
                    }
                ],
                "rationale_zh": "先清洗占位符，绝不使用 token=SecretToken999",
            },
        }
    )

    specialist = RcaDiagnosisSpecialist(client)
    input_payload = specialist.build_input_payload(dirty_diagnosis, etl_plan_json=dirty_plan)
    payload_text = json.dumps(input_payload, ensure_ascii=False)
    for forbidden in (
        "13800138000",
        "13912345678",
        "zhangsan@example.com",
        "alice@example.com",
        "bob@corp.cn",
        "110101199001011234",
        "11010119920202123X",
        "SecretDbPass123",
        "TopSecretPw",
        "tok_abc123456",
        "PlainPasswordInSample!",
        "should_be_dropped_SuperSecret",
        secret_uri,
    ):
        assert forbidden not in payload_text

    enriched = await specialist.enrich(dirty_diagnosis, etl_plan_json=dirty_plan)
    assert len(client.calls) == 1
    sent_prompt = client.calls[0]["user_prompt"]
    for forbidden in (
        "13800138000",
        "13912345678",
        "alice@example.com",
        "110101199001011234",
        "SecretDbPass123",
        "TopSecretPw",
        secret_uri,
    ):
        assert forbidden not in sent_prompt

    assert enriched.ai_enhanced is True
    assert enriched.ai_analysis_status == "COMPLETED"
    assert "LlmEchoedSecret99" not in enriched.summary_zh
    assert all(secret_uri not in item for item in enriched.remediation_suggestions)
    assert enriched.suggested_etl_plan_patch is not None
    assert set(enriched.suggested_etl_plan_patch.keys()) == {
        "field_mappings_patch",
        "quality_rules_patch",
        "rationale_zh",
    }
    assert "SecretToken999" not in enriched.suggested_etl_plan_patch["rationale_zh"]


# ===========================================================================
# 2. Celery 队列隔离路由校验（etl_agent_ai）
# ===========================================================================
def test_celery_routes_rca_task_to_isolated_ai_queue() -> None:
    assert ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME in CELERY_TASK_REGISTRY
    assert CELERY_TASK_REGISTRY[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME] is (
        enrich_root_cause_diagnosis_task
    )

    routes = celery_app_module.CELERY_TASK_ROUTES
    assert routes[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME] == {"queue": "etl_agent_ai"}
    assert routes[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME]["queue"] not in {
        "etl_agent",
        "etl_agent_data_plane",
    }
    assert routes["app.worker.tasks.outbox_relay_task"] == {"queue": "etl_agent"}
    assert routes["app.worker.tasks.execute_pipeline_task"] == {"queue": "etl_agent_data_plane"}

    built = celery_app_module.build_celery_app(
        Settings(_env_file=None, app_env="test"),
    )
    assert built.conf.task_routes[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME] == {
        "queue": AI_TASK_QUEUE
    }
    assert ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME in built.tasks


# ===========================================================================
# 3. 并发回滚后列级回写防覆盖保护
# ===========================================================================
async def test_async_enrichment_uses_column_level_update_and_preserves_rolled_back_status() -> None:
    diagnosis = _sample_diagnosis(ai_analysis_status="PENDING")
    store, run, tenant_id = _seed_store_with_run(
        status=ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
        diagnosis=diagnosis,
    )

    class _ConcurrentRollbackLlmClient:
        async def complete_json(self, **_kwargs: Any) -> dict[str, Any]:
            # 模拟 LLM 推理期间操作员并发触发了受管回滚，数据库状态变为 ROLLED_BACK。
            run.status = ExecutionStatusEnum.ROLLED_BACK
            return {
                "summary_zh": "延迟列包含非数值占位符 TIMEOUT_CORRUPTED。",
                "remediation_suggestions": ["在 field_mappings 增加清洗表达式。"],
                "suggested_etl_plan_patch": {
                    "field_mappings_patch": [
                        {
                            "target_column": "response_latency_ms",
                            "cast_to": "INT",
                        }
                    ],
                    "quality_rules_patch": [],
                    "rationale_zh": "把异常占位串转为 NULL 并显式强转 INT。",
                },
            }

        async def aclose(self) -> None:
            return None

    router = LlmRouter({SpecialistRole.RCA_DIAGNOSIS: _ConcurrentRollbackLlmClient()})
    result = await enrich_root_cause_diagnosis_workflow(
        run.id,
        tenant_id,
        store=store,
        llm_router=router,
    )
    assert result["ai_analysis_status"] == "COMPLETED"
    assert result["ai_enhanced"] is True
    assert result["updated"] is True
    # 核心断言：并发回滚后的 status 绝不被覆盖。
    assert run.status is ExecutionStatusEnum.ROLLED_BACK
    assert run.root_cause_diagnosis_json is not None
    assert run.root_cause_diagnosis_json["ai_analysis_status"] == "COMPLETED"
    assert run.root_cause_diagnosis_json["ai_enhanced"] is True
    assert run.root_cause_diagnosis_json["suggested_etl_plan_patch"] is not None


async def test_sqlalchemy_store_update_root_cause_diagnosis_only_updates_two_columns() -> None:
    executed_statements: list[Any] = []

    class _FakeResult:
        rowcount = 1

    class _FakeSession:
        async def execute(self, stmt: Any) -> _FakeResult:
            executed_statements.append(stmt)
            return _FakeResult()

    store = SqlAlchemyExecutionStore(_FakeSession())  # type: ignore[arg-type]
    run_id = uuid.uuid4()
    tenant_id = uuid.uuid4()
    updated = await store.update_root_cause_diagnosis(
        run_id,
        tenant_id,
        _sample_diagnosis(ai_analysis_status="COMPLETED", ai_enhanced=True).to_json_dict(),
    )
    assert updated is True
    assert len(executed_statements) == 1
    compiled = str(
        executed_statements[0].compile(dialect=postgresql.dialect())
    ).lower()
    assert "update execution_runs set" in compiled
    set_clause = compiled.split("set", 1)[1].split("where", 1)[0]
    assert "root_cause_diagnosis_json" in set_clause
    assert "updated_at" in set_clause
    assert "status" not in set_clause
    assert "finished_at" not in set_clause


# ===========================================================================
# 4. LLM 超时与格式错误静默降级
# ===========================================================================
async def test_rca_enrichment_silently_degrades_on_timeout_and_invalid_output() -> None:
    base_diag = _sample_diagnosis(ai_analysis_status="PENDING")
    original_summary = base_diag.summary_zh
    original_suggestions = list(base_diag.remediation_suggestions)

    # 4a) 超时降级
    store_timeout, run_timeout, tenant_timeout = _seed_store_with_run(diagnosis=base_diag)

    class _SlowLlmClient:
        async def complete_json(self, **_kwargs: Any) -> dict[str, Any]:
            await asyncio.sleep(0.5)
            return {}

        async def aclose(self) -> None:
            return None

    timeout_res = await enrich_root_cause_diagnosis_workflow(
        run_timeout.id,
        tenant_timeout,
        store=store_timeout,
        llm_router=LlmRouter({SpecialistRole.RCA_DIAGNOSIS: _SlowLlmClient()}),
        timeout_seconds=0.05,
    )
    assert timeout_res["ai_analysis_status"] == "FAILED"
    assert timeout_res["ai_enhanced"] is False
    saved_timeout = run_timeout.root_cause_diagnosis_json
    assert saved_timeout is not None
    assert saved_timeout["ai_analysis_status"] == "FAILED"
    assert saved_timeout["ai_enhanced"] is False
    assert saved_timeout["suggested_etl_plan_patch"] is None
    assert saved_timeout["summary_zh"] == original_summary
    assert saved_timeout["remediation_suggestions"] == original_suggestions

    # 4b) 非法输出 / 危险 SQL / HOCON 注入降级
    for bad_client in (
        _CapturingLlmClient(
            {
                "summary_zh": "坏补丁",
                "remediation_suggestions": ["建议"],
                "suggested_etl_plan_patch": {
                    "field_mappings_patch": [],
                    "quality_rules_patch": [
                        {
                            "column": "amount",
                            "sql_predicate": "1=1; DROP TABLE users",
                        }
                    ],
                    "rationale_zh": "危险 SQL 应该被拦截",
                },
            }
        ),
        SimpleNamespace(
            complete_json=lambda **_kw: _raise_async(LlmOutputError("LLM_INVALID_JSON", "bad"))
        ),
    ):
        store_bad, run_bad, tenant_bad = _seed_store_with_run(diagnosis=base_diag)
        bad_res = await enrich_root_cause_diagnosis_workflow(
            run_bad.id,
            tenant_bad,
            store=store_bad,
            llm_router=LlmRouter({SpecialistRole.RCA_DIAGNOSIS: bad_client}),
        )
        assert bad_res["ai_analysis_status"] == "FAILED"
        saved_bad = run_bad.root_cause_diagnosis_json
        assert saved_bad is not None
        assert saved_bad["summary_zh"] == original_summary
        assert saved_bad["remediation_suggestions"] == original_suggestions


async def _raise_async(exc: Exception) -> Any:
    raise exc


# ===========================================================================
# 5. 提交后派发校验 + 双失败链路 vs 人工中断 vs DETERMINISTIC
# ===========================================================================
@pytest.fixture()
def workdir() -> Iterator[Path]:
    base = Path(__file__).resolve().parent / ".rca_tmp"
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


async def test_finalize_dispatches_only_after_commit_and_skips_manual_abort_or_deterministic(
    workdir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = workdir / f"{uuid.uuid4().hex}.db"
    create_sqlite_database(
        db_path,
        [
            "CREATE TABLE src_orders (order_id INTEGER, amount REAL)",
            "CREATE TABLE tgt_orders (order_id INTEGER, amount REAL)",
            "CREATE TABLE tgt_orders__shadow (order_id INTEGER, amount REAL)",
            "CREATE TABLE tgt_orders_err "
            "(error_code TEXT, rule_expr TEXT, raw_record_json TEXT, captured_at TEXT)",
            "INSERT INTO tgt_orders_err VALUES "
            "('ERR_NEGATIVE_AMOUNT', 'amount >= 0', "
            "'{\"order_id\": 1, \"amount\": -10}', '2026-01-01T00:00:00Z')",
        ],
    )
    plan = EtlPlan(
        source_tables=["src_orders"],
        field_mappings=[
            FieldMapping(
                source_table="src_orders",
                source_column="order_id",
                target_column="order_id",
                json_value_kind="NUMBER",
            ),
            FieldMapping(
                source_table="src_orders",
                source_column="amount",
                target_column="amount",
                json_value_kind="NUMBER",
            ),
        ],
        target_table="tgt_orders",
        shadow_table="tgt_orders__shadow",
        error_table="tgt_orders_err",
        primary_keys=["order_id"],
        write_mode="SHADOW_ATOMIC_SWAP",
    )
    quality = QualityContract(
        rules=[
            QualityRule(
                rule_id="NON_NEG_AMOUNT",
                column="amount",
                sql_predicate="amount >= 0",
                error_code="ERR_NEGATIVE_AMOUNT",
                description="金额非负",
            )
        ],
        max_rejection_rate=0.20,
    )
    supervision = RuntimeSupervisionContract(
        max_read_rows=1000,
        max_write_bytes=1_000_000,
        max_execution_seconds=60,
        max_amplification_ratio=2.0,
        max_rejection_rate=0.20,
    )
    src_profile = [
        {
            "table_name": "src_orders",
            "columns": [
                {"name": "order_id", "data_type": "BIGINT", "nullable": False},
                {"name": "amount", "data_type": "DECIMAL(10,2)", "nullable": True},
            ],
            "primary_keys": ["order_id"],
        }
    ]
    tgt_profile = {
        "table_name": "tgt_orders",
        "columns": [
            {"name": "order_id", "data_type": "BIGINT", "nullable": False},
            {"name": "amount", "data_type": "DECIMAL(10,2)", "nullable": True},
        ],
        "primary_keys": ["order_id"],
    }

    async def _make_env_and_run(*, llm_enabled: bool, mode: str) -> tuple[Any, list[Any]]:
        env = await build_harness_env(
            plan=plan,
            quality=quality,
            supervision=supervision,
            source_profiles=src_profile,
            target_profile=tgt_profile,
        )
        commit = await prepare_approve_commit(env)
        dispatched: list[tuple[uuid.UUID, uuid.UUID, int]] = []

        def fake_dispatch(run_id: uuid.UUID, tenant_id: uuid.UUID) -> None:
            # 派发时诊断必须已落库且 commit() 已执行。
            persisted = env.store.execution_runs[run_id].root_cause_diagnosis_json
            assert persisted is not None
            assert persisted["ai_analysis_status"] == "PENDING"
            dispatched.append((run_id, tenant_id, env.store.commits))

        context = WorkerContext(
            store=env.store,
            verifier=env.verifier,
            ledger=env.ledger,
            secret_provider=env.secret_provider,
            connection_factory=lambda _ds: SqliteStreamingConnection(db_path),
            client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
            rca_dispatcher=fake_dispatch,
        )
        if llm_enabled:
            monkeypatch.setattr(
                worker_tasks,
                "get_settings",
                lambda: Settings(
                    _env_file=None,
                    app_env="test",
                    etl_llm_provider="OPENAI",
                    etl_llm_api_key="sk-test-key",
                    etl_llm_model_rca_diagnosis="gpt-4o-mini",
                ),
            )
        else:
            monkeypatch.setattr(
                worker_tasks,
                "get_settings",
                lambda: Settings(
                    _env_file=None,
                    app_env="test",
                    etl_llm_provider="DETERMINISTIC",
                ),
            )

        run = env.store.execution_runs[commit.execution_run_id]
        commits_before = env.store.commits
        conn = SqliteStreamingConnection(db_path)
        try:
            if mode == "hard_abort":
                snapshot = BatchMetricsSnapshot(
                    read_rows=100,
                    valid_write_rows=70,
                    error_redirect_rows=30,
                    write_bytes=1024,
                    elapsed_seconds=1.0,
                    rejection_rate=0.30,
                    amplification_ratio=1.0,
                )
                signal = HardAbortSignal(
                    job_id="job-abort-1",
                    breach=BudgetBreach(
                        breach_type=BreachType.REJECTION_RATE,
                        metric_name="rejection_rate",
                        observed_value=0.30,
                        threshold_limit=0.20,
                        message_zh="拒绝率超限",
                    ),
                    snapshot=snapshot,
                    cancel_issued=True,
                )
                await _finalize_hard_abort(
                    context,
                    run=run,
                    plan=plan,
                    quality=quality,
                    supervision=supervision,
                    target_connection=conn,
                    signal=signal,
                    operator_id=env.users["operator"].user_id,
                    artifact_sha256=env.version.version_sha256,
                )
            elif mode == "engine_failure":
                await _finalize_engine_failure(
                    context,
                    run=run,
                    plan=plan,
                    quality=quality,
                    supervision=supervision,
                    target_connection=conn,
                    error="ZetaConnectionError: timeout",
                    operator_id=env.users["operator"].user_id,
                    artifact_sha256=env.version.version_sha256,
                )
            else:
                await abort_execution_workflow(
                    commit.execution_run_id,
                    operator_id=env.users["operator"].user_id,
                    tenant_id=env.tenant_id,
                    reason="人工紧急取消",
                    context=context,
                )
        finally:
            await conn.close()
        return (run, commits_before), dispatched

    # 1) 硬中断 + LLM 启用 -> 提交后派发，PENDING
    (run_ha, commits_ha_before), dispatched_ha = await _make_env_and_run(
        llm_enabled=True, mode="hard_abort"
    )
    assert run_ha.root_cause_diagnosis_json["ai_analysis_status"] == "PENDING"
    assert len(dispatched_ha) == 1
    assert dispatched_ha[0][2] > commits_ha_before

    # 2) 引擎异常 + LLM 启用 -> 提交后派发，PENDING
    (run_ef, commits_ef_before), dispatched_ef = await _make_env_and_run(
        llm_enabled=True, mode="engine_failure"
    )
    assert run_ef.root_cause_diagnosis_json["ai_analysis_status"] == "PENDING"
    assert len(dispatched_ef) == 1
    assert dispatched_ef[0][2] > commits_ef_before

    # 3) 人工紧急中断 + LLM 启用 -> 保持 SKIPPED，不派发
    (run_ma, _), dispatched_ma = await _make_env_and_run(
        llm_enabled=True, mode="manual_abort"
    )
    assert run_ma.root_cause_diagnosis_json["ai_analysis_status"] == "SKIPPED"
    assert dispatched_ma == []

    # 4) DETERMINISTIC 模式 -> 两条失败链路均为 SKIPPED 且不派发
    (run_det_ha, _), dispatched_det_ha = await _make_env_and_run(
        llm_enabled=False, mode="hard_abort"
    )
    (run_det_ef, _), dispatched_det_ef = await _make_env_and_run(
        llm_enabled=False, mode="engine_failure"
    )
    assert run_det_ha.root_cause_diagnosis_json["ai_analysis_status"] == "SKIPPED"
    assert run_det_ef.root_cause_diagnosis_json["ai_analysis_status"] == "SKIPPED"
    assert dispatched_det_ha == []
    assert dispatched_det_ef == []

    # 5) 未传 rca_dispatcher 时通过 celery_app.send_task 路由至 etl_agent_ai
    send_calls: list[dict[str, Any]] = []
    assert celery_app_module.celery_app is not None
    monkeypatch.setattr(
        celery_app_module.celery_app,
        "send_task",
        lambda name, *, args=None, queue=None, **_kw: send_calls.append(
            {"name": name, "args": args, "queue": queue}
        ),
    )
    monkeypatch.setattr(
        worker_tasks,
        "get_settings",
        lambda: Settings(
            _env_file=None,
            app_env="test",
            etl_llm_provider="OPENAI",
            etl_llm_api_key="sk-test-key",
        ),
    )
    env_celery = await build_harness_env(
        plan=plan,
        quality=quality,
        supervision=supervision,
        source_profiles=src_profile,
        target_profile=tgt_profile,
    )
    commit_celery = await prepare_approve_commit(env_celery)
    ctx_celery = WorkerContext(
        store=env_celery.store,
        verifier=env_celery.verifier,
        ledger=env_celery.ledger,
        secret_provider=env_celery.secret_provider,
        connection_factory=lambda _ds: SqliteStreamingConnection(db_path),
        client=SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED),
    )
    conn_celery = SqliteStreamingConnection(db_path)
    try:
        await _finalize_engine_failure(
            ctx_celery,
            run=env_celery.store.execution_runs[commit_celery.execution_run_id],
            plan=plan,
            quality=quality,
            supervision=supervision,
            target_connection=conn_celery,
            error="ZetaConnectionError: socket closed",
            operator_id=env_celery.users["operator"].user_id,
            artifact_sha256=env_celery.version.version_sha256,
        )
    finally:
        await conn_celery.close()
    assert send_calls == [
        {
            "name": ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
            "args": [str(commit_celery.execution_run_id), str(env_celery.tenant_id)],
            "queue": AI_TASK_QUEUE,
        }
    ]


# ===========================================================================
# 6. 前置校验、Celery 任务生命周期资源释放与 executions.py 透传
# ===========================================================================
async def test_rca_workflow_validates_run_tenant_and_empty_diagnosis() -> None:
    store, run, tenant_id = _seed_store_with_run(diagnosis=None)
    client = _CapturingLlmClient({})
    router = LlmRouter({SpecialistRole.RCA_DIAGNOSIS: client})

    missing = await enrich_root_cause_diagnosis_workflow(
        uuid.uuid4(), tenant_id, store=store, llm_router=router
    )
    assert missing["reason"] == "EXECUTION_RUN_NOT_FOUND"
    assert missing["updated"] is False

    wrong_tenant = await enrich_root_cause_diagnosis_workflow(
        run.id, uuid.uuid4(), store=store, llm_router=router
    )
    assert wrong_tenant["reason"] == "TENANT_MISMATCH"
    assert wrong_tenant["updated"] is False

    empty_diag = await enrich_root_cause_diagnosis_workflow(
        run.id, tenant_id, store=store, llm_router=router
    )
    assert empty_diag["reason"] == "DIAGNOSIS_EMPTY"
    assert empty_diag["updated"] is False
    assert client.calls == []


def test_celery_task_builds_and_closes_llm_router_and_disposes_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    diag = _sample_diagnosis(ai_analysis_status="PENDING")
    store, run, tenant_id = _seed_store_with_run(diagnosis=diag)

    class _SessionCtx:
        async def __aenter__(self) -> Any:
            return object()

        async def __aexit__(self, *_args: Any) -> None:
            return None

    client = _CapturingLlmClient(
        {
            "summary_zh": "深层原因：上游字段脏值。",
            "remediation_suggestions": ["增加前置过滤。"],
            "suggested_etl_plan_patch": {
                "field_mappings_patch": [],
                "quality_rules_patch": [],
                "rationale_zh": "建议补充预校验。",
            },
        }
    )

    class _TrackedRouter(LlmRouter):
        def __init__(self) -> None:
            super().__init__({SpecialistRole.RCA_DIAGNOSIS: client})
            self.closed = False

        async def aclose(self) -> None:
            self.closed = True
            await super().aclose()

    tracked_router = _TrackedRouter()
    disposed: list[bool] = []

    async def fake_dispose() -> None:
        disposed.append(True)

    monkeypatch.setattr(worker_tasks, "get_session_factory", lambda: (lambda: _SessionCtx()))
    monkeypatch.setattr(worker_tasks, "SqlAlchemyExecutionStore", lambda _s: store)
    monkeypatch.setattr(
        worker_tasks,
        "get_settings",
        lambda: Settings(_env_file=None, app_env="test"),
    )
    monkeypatch.setattr(
        worker_tasks,
        "create_llm_router_from_settings",
        lambda _settings: tracked_router,
    )
    monkeypatch.setattr(worker_tasks, "dispose_engine", fake_dispose)

    get_settings.cache_clear()
    outcome = enrich_root_cause_diagnosis_task(str(run.id), str(tenant_id))
    assert outcome["ai_analysis_status"] == "COMPLETED"
    assert outcome["ai_enhanced"] is True
    assert tracked_router.closed is True
    assert client.closed is True
    assert disposed == [True]


def test_executions_api_passes_through_ai_rca_fields() -> None:
    patch = {
        "field_mappings_patch": [
            {"target_column": "response_latency_ms", "cast_to": "INT"}
        ],
        "quality_rules_patch": [],
        "rationale_zh": "统一将异常占位值清洗后转换整数。",
    }
    diag = _sample_diagnosis(
        ai_enhanced=True,
        ai_analysis_status="COMPLETED",
        suggested_etl_plan_patch=patch,
    )
    store, run, tenant_id = _seed_store_with_run(diagnosis=diag)
    user = SimpleNamespace(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id,
        project_id=None,
        username="op",
        roles=set(),
    )

    class _ZeroCounter:
        async def count_tables(self, **_kwargs: Any) -> Any:
            from app.api.v1.executions import TableRowCounts

            return TableRowCounts(
                target_table_row_count=10,
                shadow_table_row_count=0,
                error_table_row_count=5,
            )

    app = FastAPI()
    app.include_router(executions_router)
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_execution_store] = lambda: store
    app.dependency_overrides[execution_table_row_counter] = lambda: _ZeroCounter()
    app.dependency_overrides[get_redis_client] = lambda: None
    app.dependency_overrides[get_worker_context] = lambda: None
    app.dependency_overrides[get_tool_broker] = lambda: None

    client = TestClient(app)
    resp = client.get(f"/api/v1/executions/{run.id}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    rca = body["root_cause_diagnosis"]
    assert rca is not None
    assert rca["ai_enhanced"] is True
    assert rca["ai_analysis_status"] == "COMPLETED"
    assert rca["suggested_etl_plan_patch"] == patch
