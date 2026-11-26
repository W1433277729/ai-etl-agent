"""按租户 LLM RPM 限流与每日 Token 预算降级单测。"""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.core.llm_guard import LlmBudgetExceededError, LlmRateLimitError, TenantLlmGuard
from app.core.observability import bind_observability_context
from app.langgraph_agent.llm_client import LlmTokenUsage, OpenAICompatibleClient
from app.langgraph_agent.nodes.plan_generator import plan_generator_node
from app.langgraph_agent.state import build_initial_state
from app.models.enums import DataSourceTypeEnum, EnvironmentEnum


class FakeAsyncRedis:
    def __init__(self, *, fail: bool = False) -> None:
        self._store: dict[str, int] = {}
        self.expiries: dict[str, int] = {}
        self._fail = fail

    async def incr(self, key: str) -> int:
        if self._fail:
            raise ConnectionError("redis down")
        self._store[key] = self._store.get(key, 0) + 1
        return self._store[key]

    async def incrby(self, key: str, amount: int) -> int:
        if self._fail:
            raise ConnectionError("redis down")
        self._store[key] = self._store.get(key, 0) + amount
        return self._store[key]

    async def get(self, key: str) -> str | None:
        if self._fail:
            raise ConnectionError("redis down")
        val = self._store.get(key)
        return str(val) if val is not None else None

    async def expire(self, key: str, seconds: int) -> bool:
        if self._fail:
            raise ConnectionError("redis down")
        self.expiries[key] = seconds
        return True


async def test_rpm_limit_triggers_rate_limit_error_and_deterministic_fallback() -> None:
    redis = FakeAsyncRedis()
    guard = TenantLlmGuard(
        redis_client=redis,
        enabled=True,
        rpm_limit=1,
        daily_token_limit=100_000,
    )

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"not_a_plan": true}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = OpenAICompatibleClient(
            api_key="sk-test-guard",
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
            max_retries=0,
            client=hc,
            guard=guard,
        )
        with bind_observability_context(tenant_id="tenant-rpm-1"):
            await guard.check_before_call("tenant-rpm-1", role="plan_synthesis")
            with pytest.raises(LlmRateLimitError):
                await guard.check_before_call("tenant-rpm-1", role="plan_synthesis")

            state = build_initial_state(
                thread_id="th-rpm",
                pipeline_id="pipe-1",
                tenant_id="tenant-rpm-1",
                maker_id="user-1",
                user_request="同步 orders 到 dw.orders_clean",
                source_datasource_id="src-1",
                target_datasource_id="tgt-1",
                source_profile_snapshot=[
                    {
                        "table_name": "orders",
                        "columns": [
                            {"name": "order_id", "data_type": "bigint", "nullable": False},
                            {"name": "amount", "data_type": "decimal(10,2)", "nullable": False},
                        ],
                        "primary_keys": ["order_id"],
                        "detected_pii_columns": [],
                    }
                ],
                target_profile_snapshot={
                    "table_name": "dw.orders_clean",
                    "columns": [
                        {"name": "order_id", "data_type": "bigint", "nullable": False},
                        {"name": "amount", "data_type": "decimal(10,2)", "nullable": False},
                    ],
                    "primary_keys": ["order_id"],
                    "detected_pii_columns": [],
                },
                source_tables=["orders"],
            )
            state["intent_slots"] = {
                "source_tables": ["orders"],
                "target_table": "dw.orders_clean",
                "write_mode": "SHADOW_ATOMIC_SWAP",
                "primary_keys": ["order_id"],
            }
            datasources = {
                "src-1": SimpleNamespace(
                    id="src-1",
                    ds_type=DataSourceTypeEnum.MYSQL,
                    environment=EnvironmentEnum.DEV,
                    host="127.0.0.1",
                    port=3306,
                    database_name="shop_oltp",
                    username="etl_reader",
                    extra_params={},
                ),
                "tgt-1": SimpleNamespace(
                    id="tgt-1",
                    ds_type=DataSourceTypeEnum.POSTGRESQL,
                    environment=EnvironmentEnum.DEV,
                    host="127.0.0.1",
                    port=5433,
                    database_name="dw_olap",
                    username="dw_user",
                    extra_params={},
                ),
            }
            out: dict[str, Any] = await plan_generator_node(
                state,
                datasource_resolver=datasources.get,
                llm_client=client,
            )

    assert out["candidate_etl_plan"] is not None
    assert out["candidate_hocon"]


async def test_daily_token_budget_warning_and_exceeded(
    caplog: pytest.LogCaptureFixture,
) -> None:
    redis = FakeAsyncRedis()
    guard = TenantLlmGuard(
        redis_client=redis,
        enabled=True,
        rpm_limit=100,
        daily_token_limit=1000,
        budget_warn_ratio=0.8,
    )
    caplog.set_level(logging.WARNING)

    await guard.check_before_call("tenant-budget-1", role="plan_synthesis")
    await guard.record_usage(
        "tenant-budget-1",
        LlmTokenUsage(prompt_tokens=600, completion_tokens=250, total_tokens=850),
        role="plan_synthesis",
    )
    assert "llm_tenant_budget_warning" in caplog.text
    assert "used_tokens=850" in caplog.text

    await guard.record_usage(
        "tenant-budget-1",
        LlmTokenUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150),
        role="plan_synthesis",
    )
    with pytest.raises(LlmBudgetExceededError):
        await guard.check_before_call("tenant-budget-1", role="plan_synthesis")


async def test_guard_fails_open_when_redis_missing_or_broken() -> None:
    missing_guard = TenantLlmGuard(redis_client=None, enabled=True)
    await missing_guard.check_before_call("tenant-open", role="plan_synthesis")
    await missing_guard.record_usage("tenant-open", LlmTokenUsage(total_tokens=100))

    broken_guard = TenantLlmGuard(redis_client=FakeAsyncRedis(fail=True), enabled=True)
    await broken_guard.check_before_call("tenant-open", role="plan_synthesis")
    await broken_guard.record_usage("tenant-open", LlmTokenUsage(total_tokens=100))
