"""LLM Provider 接线验收（方案 A：app.state 单例 + lifespan 关闭 + 推荐安全策略）。

覆盖：
1. ``ETL_LLM_*`` → ``Settings`` → ``LlmProviderConfig.from_settings`` 的映射与默认值；
2. 非法配置（provider/base_url/超时/tokens/温度）与生产环境 fail fast；
3. 工厂：DETERMINISTIC 返回 None，OPENAI/ANTHROPIC 返回受管客户端；
4. 应用 lifespan：启用时创建客户端、关闭时释放；开发环境缺 Key 回退确定性；
5. ``get_graph_runner`` 从 ``app.state`` 注入客户端；
6. 密钥零泄露（SecretStr / repr）。
"""

from __future__ import annotations

import logging
from enum import Enum
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver
from pydantic import ValidationError

from app.api.v1.studio import LangGraphRunner, get_graph_runner
from app.core.config import Settings
from app.langgraph_agent.llm_provider import (
    AnthropicClient,
    LlmConfigurationError,
    LlmProviderConfig,
    LlmRouter,
    OpenAICompatibleClient,
    SpecialistRole,
    create_llm_client_from_settings,
    create_llm_router_from_settings,
)
from app.langgraph_agent.state import (
    GraphNodeName,
    build_initial_state,
    state_to_checkpoint_payload,
)
from app.main import create_app
from app.schemas.execution import RootCauseDiagnosisSchema
from app.schemas.studio import ChatResponse
from app.services.studio_events import service_stage_for_node
from app.supervision.root_cause_diagnoser import RootCauseDiagnosis

_DETERMINISTIC_SETTINGS: dict[str, Any] = {
    "_env_file": None,
    "app_env": "test",
}


def _openai_settings(**overrides: Any) -> Settings:
    payload: dict[str, Any] = {
        **_DETERMINISTIC_SETTINGS,
        "etl_llm_provider": "OPENAI",
        "etl_llm_api_key": "sk-test-never-log-this",
        "etl_llm_base_url": "https://llm.example.test/v1",
    }
    payload.update(overrides)
    return Settings(**payload)


# ===========================================================================
# 配置契约
# ===========================================================================
def test_llm_settings_defaults_keep_deterministic_engine() -> None:
    settings = Settings(**_DETERMINISTIC_SETTINGS)
    assert settings.etl_llm_provider == "DETERMINISTIC"
    assert settings.etl_llm_api_key is None
    assert settings.etl_llm_temperature == 0.0
    assert settings.etl_llm_timeout_seconds == 30.0
    assert settings.etl_llm_max_output_tokens == 4096

    config = LlmProviderConfig.from_settings(settings)
    assert config.provider == "DETERMINISTIC"
    assert config.api_key is None
    assert create_llm_client_from_settings(settings) is None


async def test_llm_settings_map_to_provider_config() -> None:
    settings = Settings(
        **_DETERMINISTIC_SETTINGS,
        etl_llm_provider="openai",
        etl_llm_api_key="sk-test-never-log-this",
        etl_llm_base_url="https://llm.example.test/v1/",
        etl_llm_model="gpt-test",
        etl_llm_timeout_seconds=12.5,
        etl_llm_max_output_tokens=2048,
        etl_llm_temperature=0.2,
    )
    config = LlmProviderConfig.from_settings(settings)
    assert config.provider == "OPENAI"
    assert config.api_key == "sk-test-never-log-this"
    assert config.base_url == "https://llm.example.test/v1"
    assert config.model == "gpt-test"
    assert config.timeout_seconds == pytest.approx(12.5)
    assert config.max_output_tokens == 2048
    assert config.temperature == pytest.approx(0.2)

    client = create_llm_client_from_settings(settings)
    assert isinstance(client, OpenAICompatibleClient)
    await client.aclose()

    anthropic = create_llm_client_from_settings(
        Settings(
            **_DETERMINISTIC_SETTINGS,
            etl_llm_provider="ANTHROPIC",
            etl_llm_api_key="sk-ant-test",
        )
    )
    assert isinstance(anthropic, AnthropicClient)
    await anthropic.aclose()


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"etl_llm_provider": "UNKNOWN"}, "etl_llm_provider"),
        ({"etl_llm_base_url": "ftp://llm.example.test/v1"}, "ETL_LLM_BASE_URL"),
        ({"etl_llm_base_url": "https://user:pass@llm.example.test/v1"}, "内嵌凭据"),
        ({"etl_llm_timeout_seconds": 0}, "etl_llm_timeout_seconds"),
        ({"etl_llm_max_output_tokens": 0}, "etl_llm_max_output_tokens"),
        ({"etl_llm_temperature": 1.5}, "etl_llm_temperature"),
    ],
)
def test_llm_settings_reject_invalid_values(
    overrides: dict[str, Any],
    expected: str,
) -> None:
    with pytest.raises(ValidationError) as exc:
        Settings(**_DETERMINISTIC_SETTINGS, **overrides)
    assert expected in str(exc.value)


def test_llm_production_requires_key_and_https() -> None:
    production: dict[str, Any] = {
        "_env_file": None,
        "app_env": "production",
        "ed25519_private_key_pem": "pem-private",
        "ed25519_public_key_pem": "pem-public",
        "aes_gcm_master_key_b64": "bWFzdGVyLWtleQ==",
        "jwt_secret_key": "x" * 32,
    }
    with pytest.raises(ValidationError) as missing_key:
        Settings(**production, etl_llm_provider="OPENAI")
    assert "ETL_LLM_API_KEY" in str(missing_key.value)

    with pytest.raises(ValidationError) as insecure_url:
        Settings(
            **production,
            etl_llm_provider="OPENAI",
            etl_llm_api_key="sk-prod",
            etl_llm_base_url="http://llm.example.test/v1",
        )
    assert "https" in str(insecure_url.value)

    ok = Settings(
        **production,
        etl_llm_provider="OPENAI",
        etl_llm_api_key="sk-prod",
        etl_llm_base_url="https://llm.example.test/v1",
    )
    assert ok.etl_llm_provider == "OPENAI"


def test_llm_provider_config_validates_direct_construction() -> None:
    with pytest.raises(LlmConfigurationError) as missing:
        LlmProviderConfig(provider="OPENAI", api_key="")
    assert missing.value.code == "LLM_API_KEY_MISSING"

    with pytest.raises(LlmConfigurationError) as bad_url:
        LlmProviderConfig(
            provider="OPENAI",
            api_key="sk-test",
            base_url="https://user:pass@llm.example.test/v1",
        )
    assert bad_url.value.code == "LLM_BASE_URL_INVALID"

    with pytest.raises(LlmConfigurationError) as bad_temperature:
        LlmProviderConfig(provider="OPENAI", api_key="sk-test", temperature=2.0)
    assert bad_temperature.value.code == "LLM_TEMPERATURE_INVALID"


def test_llm_api_key_is_secret_in_repr() -> None:
    settings = _openai_settings()
    config = LlmProviderConfig.from_settings(settings)
    secret = "sk-test-never-log-this"
    assert secret not in repr(settings)
    assert secret not in str(settings)
    assert secret not in repr(config)
    assert settings.etl_llm_api_key is not None
    assert settings.etl_llm_api_key.get_secret_value() == secret


def test_from_environment_supports_temperature(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ETL_LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("ETL_LLM_API_KEY", "sk-env")
    monkeypatch.setenv("ETL_LLM_TEMPERATURE", "0.3")
    config = LlmProviderConfig.from_environment()
    assert config.provider == "DEEPSEEK"
    assert config.base_url == "https://api.deepseek.com/v1"
    assert config.model == "deepseek-chat"
    assert config.temperature == pytest.approx(0.3)

    monkeypatch.setenv("ETL_LLM_TEMPERATURE", "not-a-number")
    with pytest.raises(LlmConfigurationError) as invalid:
        LlmProviderConfig.from_environment()
    assert invalid.value.code == "LLM_TEMPERATURE_INVALID"


# ===========================================================================
# 应用装配（方案 A）
# ===========================================================================
def test_lifespan_builds_and_closes_shared_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[str] = []
    original_aclose = OpenAICompatibleClient.aclose

    async def spy_aclose(self: OpenAICompatibleClient) -> None:
        closed.append(type(self).__name__)
        await original_aclose(self)

    monkeypatch.setattr(OpenAICompatibleClient, "aclose", spy_aclose)
    application = create_app(_openai_settings())

    with TestClient(application) as client:
        assert isinstance(application.state.llm_client, OpenAICompatibleClient)
        assert client.get("/healthz").status_code == 200

    assert closed == ["OpenAICompatibleClient"]
    assert application.state.llm_client is not None  # 引用保留，但连接已释放


def test_development_missing_key_falls_back_to_deterministic(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        **_DETERMINISTIC_SETTINGS,
        etl_llm_provider="OPENAI",
    )
    application = create_app(settings)
    with caplog.at_level(logging.ERROR, logger="app.main"):
        with TestClient(application) as client:
            assert application.state.llm_client is None
            assert client.get("/healthz").status_code == 200
    assert any(
        "llm_provider_config_invalid" in record.getMessage() for record in caplog.records
    )


def test_graph_runner_reads_client_from_app_state() -> None:
    fake_client = object()
    settings = Settings(**_DETERMINISTIC_SETTINGS)
    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(llm_client=fake_client),
        )
    )
    runner = get_graph_runner(request, settings=settings)  # type: ignore[arg-type]
    assert isinstance(runner, LangGraphRunner)
    assert runner._llm_client is fake_client


def test_graph_runner_without_client_stays_deterministic() -> None:
    runner = LangGraphRunner("postgresql://user:pass@localhost:5432/control_db")
    runtime = runner._runtime({})
    assert runtime.llm_client is None
    assert runtime.llm_router is not None
    assert runtime.llm_router.client_for(SpecialistRole.INTENT_RECALL) is None
    assert runtime.datasource_resolver("missing") is None


# ===========================================================================
# Wave 0：LlmRouter 分层路由、去重关闭、SSE/Schema 兼容与 msgpack 往返
# ===========================================================================
async def test_llm_router_role_overrides_and_instance_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deterministic_router = create_llm_router_from_settings(Settings(**_DETERMINISTIC_SETTINGS))
    for role in SpecialistRole:
        assert deterministic_router.client_for(role) is None
    await deterministic_router.aclose()

    with pytest.raises(LlmConfigurationError) as missing_key:
        create_llm_router_from_settings(
            Settings(**_DETERMINISTIC_SETTINGS, etl_llm_provider="OPENAI")
        )
    assert missing_key.value.code == "LLM_API_KEY_MISSING"

    settings = _openai_settings(
        etl_llm_model="gpt-4o-mini",
        etl_llm_model_intent_recall="",
        etl_llm_model_sql_repair="gpt-4o",
        etl_llm_model_rca_diagnosis="  gpt-4o-mini  ",
    )
    router = create_llm_router_from_settings(settings)

    plan_client = router.client_for(SpecialistRole.PLAN_SYNTHESIS)
    intent_client = router.client_for(SpecialistRole.INTENT_RECALL)
    rca_client = router.client_for(SpecialistRole.RCA_DIAGNOSIS)
    repair_client = router.client_for(SpecialistRole.SQL_REPAIR)

    assert isinstance(plan_client, OpenAICompatibleClient)
    assert isinstance(repair_client, OpenAICompatibleClient)
    assert intent_client is plan_client
    assert rca_client is plan_client
    assert repair_client is not plan_client
    assert plan_client._model == "gpt-4o-mini"
    assert repair_client._model == "gpt-4o"

    closed_models: list[str] = []
    original_aclose = OpenAICompatibleClient.aclose

    async def spy_aclose(self: OpenAICompatibleClient) -> None:
        closed_models.append(self._model)
        await original_aclose(self)

    monkeypatch.setattr(OpenAICompatibleClient, "aclose", spy_aclose)
    await router.aclose()
    assert sorted(closed_models) == ["gpt-4o", "gpt-4o-mini"]


async def test_llm_router_from_single_client_compat() -> None:
    empty = LlmRouter.from_single_client(None)
    assert empty.client_for(SpecialistRole.PLAN_SYNTHESIS) is None
    await empty.aclose()

    closed = 0

    class _FakeClient:
        async def complete_json(self, **kwargs: Any) -> dict[str, Any]:
            return {}

        async def aclose(self) -> None:
            nonlocal closed
            closed += 1

    fake = _FakeClient()
    single = LlmRouter.from_single_client(fake)
    for role in SpecialistRole:
        assert single.client_for(role) is fake
    await single.aclose()
    assert closed == 1


def test_lifespan_builds_and_closes_multi_model_router(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed_models: list[str] = []
    original_aclose = OpenAICompatibleClient.aclose

    async def spy_aclose(self: OpenAICompatibleClient) -> None:
        closed_models.append(self._model)
        await original_aclose(self)

    monkeypatch.setattr(OpenAICompatibleClient, "aclose", spy_aclose)
    settings = _openai_settings(
        etl_llm_model="gpt-4o-mini",
        etl_llm_model_intent_recall="gpt-4o-mini",
        etl_llm_model_sql_repair="gpt-4o",
        etl_llm_model_rca_diagnosis="gpt-4.1-mini",
    )
    application = create_app(settings)

    with TestClient(application) as client:
        router = application.state.llm_router
        assert isinstance(router, LlmRouter)
        assert application.state.llm_client is router.client_for(SpecialistRole.PLAN_SYNTHESIS)
        assert router.client_for(SpecialistRole.INTENT_RECALL) is application.state.llm_client
        assert router.client_for(SpecialistRole.SQL_REPAIR) is not application.state.llm_client
        assert router.client_for(SpecialistRole.RCA_DIAGNOSIS) is not application.state.llm_client
        assert client.get("/healthz").status_code == 200

    assert sorted(closed_models) == ["gpt-4.1-mini", "gpt-4o", "gpt-4o-mini"]


def test_get_graph_runner_prefers_app_state_llm_router() -> None:
    plan_client = object()
    recall_client = object()
    router = LlmRouter(
        {
            SpecialistRole.PLAN_SYNTHESIS: plan_client,  # type: ignore[dict-item]
            SpecialistRole.INTENT_RECALL: recall_client,  # type: ignore[dict-item]
        }
    )
    settings = Settings(**_DETERMINISTIC_SETTINGS)
    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(llm_router=router, llm_client=None),
        )
    )
    runner = get_graph_runner(request, settings=settings)  # type: ignore[arg-type]
    assert isinstance(runner, LangGraphRunner)
    assert runner._llm_router is router
    assert runner._llm_client is plan_client
    runtime = runner._runtime({})
    assert runtime.llm_router is router
    assert runtime.llm_client is plan_client


def _assert_no_enum_instances(value: Any) -> None:
    assert not isinstance(value, Enum), f"发现未转换的 Enum 实例: {value!r}"
    if isinstance(value, dict):
        for key, item in value.items():
            assert not isinstance(key, Enum), f"发现 Enum 字典键: {key!r}"
            _assert_no_enum_instances(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_enum_instances(item)


def test_graph_state_msgpack_json_roundtrip_and_compat_schemas() -> None:
    assert GraphNodeName.INTENT_RECALL.value == "intent_recall"
    assert service_stage_for_node("intent_recall") == "intent"
    assert service_stage_for_node("intent_recall_node") == "intent"

    state = build_initial_state(
        thread_id="thread-wave0",
        pipeline_id="pipe-wave0",
        tenant_id="tenant-wave0",
        maker_id="maker-wave0",
        user_request="同步订单表",
        source_datasource_id="src-1",
        target_datasource_id="tgt-1",
    )
    state["recalled_source_tables"] = ["shop.orders"]
    state["recalled_slot_hints"] = {"dedup_partition_keys": ["order_id"]}
    state["specialist_trace"] = [
        {
            "role": SpecialistRole.INTENT_RECALL.value,
            "invoked": False,
            "provider": "DETERMINISTIC",
            "fallback_used": True,
            "summary": "wave0 stub",
        }
    ]

    _assert_no_enum_instances(state)
    json_payload = state_to_checkpoint_payload(state)
    assert json_payload == state

    saver = InMemorySaver()
    dumped = saver.serde.dumps_typed(state)
    loaded = saver.serde.loads_typed(dumped)
    assert loaded == state
    _assert_no_enum_instances(loaded)

    import uuid
    from datetime import UTC, datetime

    chat = ChatResponse(
        status="RUNNING",
        pipeline_id=uuid.uuid4(),
        session_id=uuid.uuid4(),
        thread_id="thread-wave0",
        workflow_status="RUNNING",
    )
    assert chat.specialist_trace == []

    diagnosis = RootCauseDiagnosis(
        breach_type="ENGINE_ERROR",
        summary_zh="引擎异常",
        threshold_limit=0.1,
        error_table="dw.orders_err",
        generated_at=datetime.now(UTC),
    )
    assert diagnosis.ai_enhanced is False
    assert diagnosis.ai_analysis_status == "SKIPPED"
    assert diagnosis.suggested_etl_plan_patch is None
    schema_view = RootCauseDiagnosisSchema.model_validate(diagnosis.to_json_dict())
    assert schema_view.ai_enhanced is False
    assert schema_view.ai_analysis_status == "SKIPPED"
    assert schema_view.suggested_etl_plan_patch is None
