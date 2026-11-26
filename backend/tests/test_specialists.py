"""3 个专职子智能体、LlmRouter 路由与 DETERMINISTIC 降级及 Wave 0 auto_repair 回退测试。"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.langgraph_agent.llm_client import (
    AnthropicClient,
    LlmOutputError,
    LlmProviderConfig,
    LlmProviderError,
    LlmRouter,
    OpenAICompatibleClient,
    SpecialistRole,
    create_llm_router_from_settings,
)
from app.langgraph_agent.llm_provider import ProfileColumn, ProfileTable
from app.langgraph_agent.nodes.auto_repair import auto_repair_node
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateIssueCode,
    GateSeverity,
)
from app.langgraph_agent.nodes.intent_recall import intent_recall_node
from app.langgraph_agent.specialists.intent_specialist import (
    IntentRecallSpecialist,
    build_minimal_recall_context,
)
from app.langgraph_agent.specialists.repair_specialist import (
    FieldMappingPatchItem,
    SqlRepairError,
    SqlRepairPatch,
    SqlRepairSpecialist,
    apply_sql_repair_patch,
)
from app.langgraph_agent.state import build_initial_state
from app.models.datasource import DataSource
from app.models.enums import (
    DataSourceTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    GateStatusEnum,
    PipelineStatusEnum,
    SensitivityLevelEnum,
)
from app.models.execution import ExecutionRun
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    RuntimeSupervisionContract,
    compile_etl_plan_to_seatunnel_hocon,
)
from app.supervision.monitor import BreachType
from app.supervision.rca_specialist import (
    RcaDiagnosisSpecialist,
    RcaLlmOutput,
    redact_sensitive_text,
)
from app.supervision.root_cause_diagnoser import RootCauseDiagnosis
from app.worker.tasks import enrich_root_cause_diagnosis_workflow
from conftest import TEST_AES_KEY_B64, TEST_JWT_SECRET, FakeLlmClient


# ---------------------------------------------------------------------------
# 1. LlmRouter 分角色路由、HTTP 客户端契约与 DETERMINISTIC 降级
# ---------------------------------------------------------------------------
async def test_llm_router_role_routing_and_deterministic_fallback() -> None:
    # DETERMINISTIC 模式返回空路由，全部角色返回 None
    det_settings = Settings(
        _env_file=None,
        app_env="test",
        aes_gcm_master_key_b64=TEST_AES_KEY_B64,
        jwt_secret_key=TEST_JWT_SECRET,
        etl_llm_provider="DETERMINISTIC",
    )
    det_router = create_llm_router_from_settings(det_settings)
    for role in SpecialistRole:
        assert det_router.client_for(role) is None

    # 多角色模型覆盖与同模型实例复用
    routed_settings = Settings(
        _env_file=None,
        app_env="test",
        aes_gcm_master_key_b64=TEST_AES_KEY_B64,
        jwt_secret_key=TEST_JWT_SECRET,
        etl_llm_provider="OPENAI",
        etl_llm_api_key="sk-secret-never-log",
        etl_llm_base_url="https://llm.example.test/v1",
        etl_llm_model="gpt-main",
        etl_llm_model_intent_recall="gpt-mini",
        etl_llm_model_sql_repair="gpt-main",
        etl_llm_model_rca_diagnosis="gpt-rca",
    )
    router = create_llm_router_from_settings(routed_settings)
    try:
        c_plan = router.client_for(SpecialistRole.PLAN_SYNTHESIS)
        c_repair = router.client_for(SpecialistRole.SQL_REPAIR)
        c_recall = router.client_for(SpecialistRole.INTENT_RECALL)
        c_rca = router.client_for(SpecialistRole.RCA_DIAGNOSIS)
        assert c_plan is c_repair
        assert c_recall is not c_plan
        assert c_rca is not c_plan
        assert "sk-secret-never-log" not in repr(c_plan)
    finally:
        await router.aclose()


async def test_openai_and_anthropic_http_clients_with_mock_transport() -> None:
    def openai_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '```json\n{"ok": true}\n```'}}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(openai_handler)) as hc:
        client = OpenAICompatibleClient.from_config(
            LlmProviderConfig(
                provider="OPENAI",
                api_key="sk-test",
                base_url="https://api.example.test/v1",
                model="gpt-4o-mini",
            ),
            client=hc,
        )
        res = await client.complete_json(system_prompt="sys", user_prompt="usr", schema={})
        assert res == {"ok": True}

    def anthropic_bad_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": "not-json"}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(anthropic_bad_handler)) as hc:
        ant = AnthropicClient.from_config(
            LlmProviderConfig(
                provider="ANTHROPIC",
                api_key="sk-ant",
                base_url="https://api.anthropic.com",
                model="claude-3-5-sonnet-latest",
            ),
            client=hc,
        )
        with pytest.raises(LlmOutputError):
            await ant.complete_json(system_prompt="sys", user_prompt="usr", schema={})


# ---------------------------------------------------------------------------
# 2. IntentRecallSpecialist（Workflow-First 门控 + 白名单过滤 + 降级）
# ---------------------------------------------------------------------------
def _make_profiles(count: int) -> list[dict[str, Any]]:
    return [
        {
            "table_name": f"shop.tbl_{idx}",
            "columns": [
                {"name": "id", "data_type": "bigint", "is_primary_key": True},
                {"name": "updated_at", "data_type": "timestamp"},
            ],
            "primary_keys": ["id"],
            "detected_pii_columns": [{"column_name": "phone", "pii_type": "PHONE"}],
        }
        for idx in range(count)
    ]


async def test_intent_recall_workflow_first_gate_whitelist_and_fallback() -> None:
    # 1) 源表 <= 5 且无缺失槽位 -> 跳过 LLM
    fake_llm = FakeLlmClient(default_response={"recalled_source_tables": ["shop.tbl_0"]})
    router = LlmRouter({SpecialistRole.INTENT_RECALL: fake_llm})
    small_state = build_initial_state(
        thread_id="t-small",
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="同步 tbl_0 到 dw.tbl_0",
        source_datasource_id=str(uuid.uuid4()),
        target_datasource_id=str(uuid.uuid4()),
        source_profile_snapshot=_make_profiles(2),
        target_profile_snapshot=_make_profiles(1)[0],
    )
    out_small = await intent_recall_node(small_state, llm_router=router)
    assert len(fake_llm.calls) == 0
    assert out_small["specialist_trace"][0]["invoked"] is False

    # 2) >5 张源表 -> 触发 IntentRecallSpecialist，最小上下文不含 PII/样本，并过滤幻觉表名
    recall_llm = FakeLlmClient(
        responses=[
            {
                "recalled_source_tables": ["shop.tbl_1", "hallucinated.ghost_table"],
                "dedup_order_by_column": "updated_at",
                "write_mode": "SHADOW_ATOMIC_SWAP",
            }
        ]
    )
    big_router = LlmRouter({SpecialistRole.INTENT_RECALL: recall_llm})
    big_state = build_initial_state(
        thread_id="t-big",
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        maker_id=str(uuid.uuid4()),
        user_request="把最近更新的订单同步到目标表",
        source_datasource_id=str(uuid.uuid4()),
        target_datasource_id=str(uuid.uuid4()),
        source_profile_snapshot=_make_profiles(8),
        target_profile_snapshot=_make_profiles(1)[0],
    )
    out_big = await intent_recall_node(big_state, llm_router=big_router)
    assert len(recall_llm.calls) == 1
    assert "detected_pii_columns" not in recall_llm.calls[0]["user_prompt"]
    assert out_big["recalled_source_tables"] == ["shop.tbl_1"]
    assert out_big["recalled_slot_hints"]["dedup_order_by_column"] == "updated_at"

    # 3) 全部幻觉或超时/异常 -> 安全降级 DETERMINISTIC
    ctx_check = build_minimal_recall_context(
        user_request="test",
        source_profiles=[
            ProfileTable(
                table_name="orders",
                columns=(ProfileColumn(name="id", data_type="bigint", is_primary_key=True),),
                primary_keys=("id",),
                pii_columns={"phone": "PHONE"},
            )
        ],
    )
    assert "pii_columns" not in json.dumps(ctx_check)

    failing_client = FakeLlmClient(responses=[LlmProviderError("TIMEOUT", "boom")])
    res_fail = await IntentRecallSpecialist().recall(
        client=failing_client,
        user_request="test",
        source_profiles=[
            ProfileTable(
                table_name="orders",
                columns=(ProfileColumn(name="id", data_type="bigint", is_primary_key=True),),
                primary_keys=("id",),
                pii_columns={},
            )
        ],
    )
    assert res_fail.fallback_used is True
    assert res_fail.provider == "DETERMINISTIC"
    assert res_fail.recalled_source_tables == ()


# ---------------------------------------------------------------------------
# 3. SqlRepairSpecialist & Wave 0 auto_repair 回退修复
# ---------------------------------------------------------------------------
def _repair_fixture() -> tuple[Any, Any, dict[str, Any], dict[str, Any], EtlPlan, QualityContract]:
    tenant_id = uuid.uuid4()
    src = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=3306,
        database_name="shop_oltp",
        username="reader",
        extra_params={},
    )
    tgt = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=5433,
        database_name="dw_olap",
        username="dw_user",
        extra_params={},
    )
    src_prof = {
        "table_name": "orders",
        "columns": [
            {"name": "order_id", "data_type": "bigint", "is_primary_key": True},
            {"name": "amount", "data_type": "varchar(32)"},
            {"name": "phone", "data_type": "varchar(32)"},
        ],
        "primary_keys": ["order_id"],
        "detected_pii_columns": [{"column_name": "phone", "pii_type": "PHONE"}],
    }
    tgt_prof = {
        "table_name": "dw.orders_clean",
        "columns": [
            {"name": "order_id", "data_type": "bigint", "is_primary_key": True},
            {"name": "amount", "data_type": "decimal(10,2)"},
            {"name": "phone", "data_type": "varchar(64)"},
        ],
        "primary_keys": ["order_id"],
        "detected_pii_columns": [],
    }
    plan = EtlPlan(
        source_tables=["orders"],
        field_mappings=[
            FieldMapping(source_table="orders", source_column="order_id", target_column="order_id"),
            FieldMapping(source_table="orders", source_column="amount", target_column="amount"),
            FieldMapping(
                source_table="orders",
                source_column="phone",
                target_column="phone",
                pii_transform="MASK_PHONE",
            ),
        ],
        target_table="dw.orders_clean",
        shadow_table="dw.orders_clean__shadow",
        error_table="dw.orders_clean_err",
        primary_keys=["order_id"],
    )
    quality = QualityContract(rules=[])
    return src, tgt, src_prof, tgt_prof, plan, quality


async def test_sql_repair_specialist_safety_pii_preservation_and_repair() -> None:
    src, tgt, src_prof, tgt_prof, plan, quality = _repair_fixture()

    # 1) P0_BLOCKED 严禁传入 SqlRepairSpecialist
    specialist = SqlRepairSpecialist(FakeLlmClient())
    with pytest.raises(SqlRepairError) as p0_exc:
        await specialist.repair(
            plan_dict=plan.model_dump(mode="json"),
            quality_dict=quality.model_dump(mode="json"),
            errors=[
                {
                    "code": GateIssueCode.ERR_P0_DANGEROUS_SQL.value,
                    "severity": GateSeverity.P0_BLOCKED.value,
                }
            ],
            source_profiles_snapshot=[src_prof],
            target_profile_snapshot=tgt_prof,
        )
    assert p0_exc.value.code == "P0_BLOCKED_FORBIDDEN"

    # 2) SqlRepairPatch 拦截高危 DDL/多语句/凭据
    with pytest.raises(ValidationError):
        SqlRepairPatch(
            field_mappings_patch=[
                FieldMappingPatchItem(
                    target_column="amount",
                    expression="1; DROP TABLE dw.orders_clean",
                )
            ],
            rationale_zh="evil",
        )

    # 3) apply_sql_repair_patch 强制保留既有 pii_transform
    patch = SqlRepairPatch(
        field_mappings_patch=[FieldMappingPatchItem(target_column="phone", cast_to="STRING")],
        rationale_zh="显式转换 phone",
    )
    patched_plan, _q, _changes = apply_sql_repair_patch(
        plan.model_dump(mode="json"),
        quality.model_dump(mode="json"),
        patch,
    )
    phone_map = next(m for m in patched_plan["field_mappings"] if m["target_column"] == "phone")
    assert phone_map["pii_transform"] == "MASK_PHONE"

    # 4) 修复 ERR_SQL_PARSE_ERROR 并通过门禁
    broken_plan = plan.model_copy(
        update={
            "field_mappings": [
                plan.field_mappings[0],
                FieldMapping(
                    source_table="orders",
                    source_column="amount",
                    target_column="amount",
                    cast_to="decimal(10,2)",
                    expression="BROKEN((expr",
                ),
                plan.field_mappings[2],
            ]
        }
    )
    repair_llm = FakeLlmClient(
        responses=[
            {
                "field_mappings_patch": [
                    {
                        "action": "UPSERT",
                        "target_column": "amount",
                        "expression": "src_0.amount",
                        "cast_to": "decimal(10,2)",
                    }
                ],
                "quality_rules_patch": [],
                "rationale_zh": "修复无效 SQL 表达式",
            }
        ]
    )
    res = await SqlRepairSpecialist(repair_llm).repair(
        plan_dict=broken_plan.model_dump(mode="json"),
        quality_dict=quality.model_dump(mode="json"),
        errors=[
            {
                "code": GateIssueCode.ERR_SQL_PARSE_ERROR.value,
                "message": "parse failed",
                "location": "field_mappings.amount",
                "severity": "ERROR",
            }
        ],
        source_profiles_snapshot=[src_prof],
        target_profile_snapshot=tgt_prof,
    )
    assert res.changed is True
    fixed_plan = EtlPlan.model_validate(res.patched_plan_dict)
    hocon = compile_etl_plan_to_seatunnel_hocon(fixed_plan, quality, src, tgt)
    gate_res = DeterministicStaticGate.validate(fixed_plan, hocon, [src_prof], tgt_prof, quality)
    assert gate_res.passed is True


async def test_wave0_auto_repair_fallback_when_specialist_fails_compile() -> None:
    """Wave 0 回归：SqlRepairSpecialist 补丁编译失败时，auto_repair_node 回退到确定性修复。"""
    src, tgt, src_prof, tgt_prof, plan, quality = _repair_fixture()
    hocon_before = compile_etl_plan_to_seatunnel_hocon(plan, quality, src, tgt)

    # specialist 补丁校验失败时 -> 回退到确定性 _repair_field_types
    bad_patch_llm = FakeLlmClient(
        responses=[
            {
                "field_mappings_patch": [
                    # 删除主键 order_id 导致校验抛出 primary_keys 引用未映射列
                    {"action": "DELETE", "target_column": "order_id"}
                ],
                "quality_rules_patch": [],
                "rationale_zh": "错误删除主键映射",
            }
        ]
    )
    router = LlmRouter({SpecialistRole.SQL_REPAIR: bad_patch_llm})
    state = build_initial_state(
        thread_id="t-w0-fallback",
        pipeline_id=str(uuid.uuid4()),
        tenant_id=str(src.tenant_id),
        maker_id=str(uuid.uuid4()),
        user_request="同步 orders 到 dw.orders_clean",
        source_datasource_id=str(src.id),
        target_datasource_id=str(tgt.id),
        source_profile_snapshot=[src_prof],
        target_profile_snapshot=tgt_prof,
    )
    state["candidate_etl_plan"] = plan.model_dump(mode="json")
    state["candidate_quality_contract"] = quality.model_dump(mode="json")
    state["candidate_hocon"] = hocon_before
    # 同时存在确定性可修复的 ERR_TYPE_MISMATCH 与白名单内的 ERR_SQL_PARSE_ERROR
    state["gate_validation_errors"] = [
        {
            "code": GateIssueCode.ERR_TYPE_MISMATCH.value,
            "message": "amount type mismatch",
            "location": "field_mappings.amount",
            "severity": "ERROR",
            "repairable": True,
        },
        {
            "code": GateIssueCode.ERR_SQL_PARSE_ERROR.value,
            "message": "sql syntax warning",
            "location": "field_mappings.phone",
            "severity": "ERROR",
            "repairable": True,
        },
    ]

    result = await auto_repair_node(
        state,
        datasource_resolver=lambda ds_id: {str(src.id): src, str(tgt.id): tgt}.get(ds_id),
        llm_router=router,
    )
    assert len(bad_patch_llm.calls) == 1
    assert result["last_error"] is None
    assert result["specialist_trace"][0]["fallback_used"] is True
    # 确定性类型修复仍然生效并成功重编译 HOCON
    repaired_amount = next(
        m for m in result["candidate_etl_plan"]["field_mappings"] if m["target_column"] == "amount"
    )
    assert repaired_amount["cast_to"] == "decimal(10,2)"


# ---------------------------------------------------------------------------
# 4. RcaDiagnosisSpecialist（双层脱敏 + 异步 RCA 富化 + 超时静默降级）
# ---------------------------------------------------------------------------
def _sample_diagnosis() -> RootCauseDiagnosis:
    return RootCauseDiagnosis(
        breach_type=BreachType.REJECTION_RATE.value,
        summary_zh="拒绝率 30.00% 超过阈值 20.00%。",
        dominant_error_code="ERR_NEGATIVE_AMOUNT",
        rejection_rate_actual=0.30,
        threshold_limit=0.20,
        violated_column="amount",
        sample_corrupted_values_masked=[
            {
                "error_code": "ERR_NEGATIVE_AMOUNT",
                "rule_expr": "amount >= 0",
                "record": {
                    "order_id": 10,
                    "amount": -50,
                    "phone": "13812345678",
                    "email": "leak@example.com",
                    "password": "plain_password_leak",
                },
            }
        ],
        remediation_suggestions=["核对上游 amount 负数源头。"],
        error_code_distribution={"ERR_NEGATIVE_AMOUNT": 30},
        total_error_rows=30,
        total_read_rows=100,
        engine_error="postgresql://user:Secret999@db:5432/dw failed secret://tenant/a/ref/b",
        error_table="dw.orders_clean_err",
        generated_at=datetime.now(UTC),
    )


async def test_rca_specialist_redaction_enrichment_and_timeout_degradation(
    sqlite_db: object,
) -> None:
    diag = _sample_diagnosis()
    redacted = redact_sensitive_text(
        "secret://tenant/1/ref/2 postgresql://u:Pass123@h:5432/d phone=13812345678 email=a@b.com"
    )
    assert "Pass123" not in redacted
    assert "13812345678" not in redacted
    assert "a@b.com" not in redacted

    # build_input_payload 二次擦除样本中的 PII 与凭据
    payload = RcaDiagnosisSpecialist.build_input_payload(
        diag, etl_plan_json={"target_table": "dw.orders_clean"}
    )
    dumped = json.dumps(payload, ensure_ascii=False)
    assert "13812345678" not in dumped
    assert "leak@example.com" not in dumped
    assert "plain_password_leak" not in dumped
    assert "Secret999" not in dumped

    # RcaLlmOutput 禁止 HOCON / DDL/DML 补丁
    with pytest.raises(ValidationError):
        RcaLlmOutput(
            summary_zh="ok",
            remediation_suggestions=[],
            suggested_etl_plan_patch={
                "field_mappings_patch": [{"expression": "DROP TABLE orders"}],
                "quality_rules_patch": [],
                "rationale_zh": "bad",
            },
        )

    # 构造 DB 中的 ExecutionRun 验证 enrich_root_cause_diagnosis_workflow
    tenant_id = uuid.UUID("00000000-0000-0000-0000-000000000001")
    user_id = uuid.UUID("11111111-1111-4111-8111-111111111111")
    ds = DataSource(
        tenant_id=tenant_id,
        name="rca-ds",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=5433,
        database_name="dw",
        username="u",
        secret_ref_id=uuid.uuid4(),
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    from app.models.datasource import SecretReference
    from app.models.enums import SecretProviderTypeEnum

    sec = SecretReference(
        id=ds.secret_ref_id,
        tenant_id=tenant_id,
        secret_uri=f"secret://tenant/{tenant_id}/ref/{ds.secret_ref_id}",
        provider_type=SecretProviderTypeEnum.LOCAL_AES_GCM,
        ciphertext_blob=b"ct",
        nonce=b"123456789012",
    )
    sqlite_db.add_all([sec, ds])  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    pipe = Pipeline(
        tenant_id=tenant_id,
        name="rca-pipe",
        source_ds_id=ds.id,
        target_ds_id=ds.id,
        created_by=user_id,
        status=PipelineStatusEnum.DRAFT,
    )
    sqlite_db.add(pipe)  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    ver = PipelineVersion(
        pipeline_id=pipe.id,
        version_no=1,
        version_sha256="a" * 64,
        etl_plan_json={"target_table": "dw.orders_clean"},
        hocon_content="env {}",
        quality_contract_json={"rules": []},
        supervision_contract_json=RuntimeSupervisionContract(
            max_read_rows=100, max_write_bytes=1024, max_execution_seconds=60
        ).model_dump(mode="json"),
        schema_mapping_json={},
        gate_status=GateStatusEnum.PASSED,
        gate_report_json={},
        created_by=user_id,
    )
    sqlite_db.add(ver)  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    pending_diag = diag.model_copy(update={"ai_analysis_status": "PENDING"})
    run = ExecutionRun(
        tenant_id=tenant_id,
        pipeline_version_id=ver.id,
        operator_id=user_id,
        status=ExecutionStatusEnum.ABORTED_BY_SUPERVISOR,
        root_cause_diagnosis_json=pending_diag.to_json_dict(),
    )
    sqlite_db.add(run)  # type: ignore[attr-defined]
    await sqlite_db.commit()  # type: ignore[attr-defined]

    # 1) DETERMINISTIC 降级 -> SKIPPED
    det_res = await enrich_root_cause_diagnosis_workflow(
        run.id, tenant_id, db=sqlite_db, llm_router=LlmRouter()  # type: ignore[arg-type]
    )
    assert det_res["ai_analysis_status"] == "SKIPPED"
    assert det_res["ai_enhanced"] is False

    # 2) 超时异常 -> 静默降级为 FAILED，保留原 summary_zh
    async def _slow_llm(**_kwargs: Any) -> dict[str, Any]:
        await asyncio.sleep(0.2)
        return {}

    timeout_router = LlmRouter({SpecialistRole.RCA_DIAGNOSIS: FakeLlmClient(_slow_llm)})
    fail_res = await enrich_root_cause_diagnosis_workflow(
        run.id,
        tenant_id,
        db=sqlite_db,  # type: ignore[arg-type]
        llm_router=timeout_router,
        timeout_seconds=0.02,
    )
    assert fail_res["ai_analysis_status"] == "FAILED"
    await sqlite_db.refresh(run)  # type: ignore[attr-defined]
    assert "拒绝率 30.00% 超过阈值 20.00%" in run.root_cause_diagnosis_json["summary_zh"]

    # 3) 正常 AI 富化 -> COMPLETED
    rca_llm = FakeLlmClient(
        responses=[
            {
                "summary_zh": "上游测试订单写入负金额导致质量规则触发。",
                "remediation_suggestions": ["在源端过滤 amount < 0"],
                "suggested_etl_plan_patch": {
                    "field_mappings_patch": [],
                    "quality_rules_patch": [],
                    "rationale_zh": "建议补充源端校验",
                },
            }
        ]
    )
    ok_res = await enrich_root_cause_diagnosis_workflow(
        run.id,
        tenant_id,
        db=sqlite_db,  # type: ignore[arg-type]
        llm_router=LlmRouter({SpecialistRole.RCA_DIAGNOSIS: rca_llm}),
    )
    assert ok_res["ai_analysis_status"] == "COMPLETED"
    assert ok_res["ai_enhanced"] is True
