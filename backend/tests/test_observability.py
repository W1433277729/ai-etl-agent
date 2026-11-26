"""轻量可观测性单测：X-Request-ID 透传、/metrics 端点与低基数指标打点。"""

from __future__ import annotations

import httpx

from app.core.config import Settings
from app.core.observability import bind_observability_context
from app.langgraph_agent.graph import deterministic_gate_node
from app.langgraph_agent.llm_client import OpenAICompatibleClient
from app.langgraph_agent.state import build_initial_state
from app.main import create_app


async def test_request_id_middleware_and_prometheus_metrics_endpoint() -> None:
    app = create_app(Settings(_env_file=None, app_env="test"))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res_auto = await client.get("/healthz")
        assert res_auto.status_code == 200
        assert res_auto.headers.get("X-Request-ID")

        res_echo = await client.get("/healthz", headers={"X-Request-ID": "req-demo-123"})
        assert res_echo.status_code == 200
        assert res_echo.headers.get("X-Request-ID") == "req-demo-123"

        # 触发一次 Mock LLM 调用与一次确定性门禁打点
        def llm_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"ok": true}'}}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(llm_handler)) as hc:
            llm_client = OpenAICompatibleClient(
                api_key="sk-metrics-secret",
                base_url="https://api.openai.com/v1",
                model="gpt-4o-mini",
                client=hc,
            )
            with bind_observability_context(tenant_id="secret-tenant-id-should-not-leak"):
                await llm_client.complete_json(
                    system_prompt="sys",
                    user_prompt="usr",
                    schema={"type": "object"},
                    role="intent_recall",
                )

        gate_state = build_initial_state(
            thread_id="th-metrics",
            pipeline_id="pipe-metrics",
            tenant_id="secret-tenant-id-should-not-leak",
            maker_id="u1",
            user_request="sync orders",
            source_datasource_id="s1",
            target_datasource_id="t1",
            source_profile_snapshot=[
                {
                    "table_name": "orders",
                    "columns": [
                        {"name": "order_id", "data_type": "bigint", "nullable": False},
                    ],
                    "primary_keys": ["order_id"],
                    "detected_pii_columns": [],
                }
            ],
            target_profile_snapshot={
                "table_name": "dw.orders",
                "columns": [
                    {"name": "order_id", "data_type": "bigint", "nullable": False},
                ],
                "primary_keys": ["order_id"],
                "detected_pii_columns": [],
            },
            source_tables=["orders"],
        )
        gate_state["candidate_etl_plan"] = {
            "source_tables": ["orders"],
            "target_table": "dw.orders",
            "shadow_table": "dw.orders__shadow",
            "error_table": "dw.orders_err",
            "write_mode": "SHADOW_ATOMIC_SWAP",
            "primary_keys": ["order_id"],
            "field_mappings": [
                {
                    "source_table": "orders",
                    "source_column": "order_id",
                    "target_column": "order_id",
                    "json_value_kind": "NUMBER",
                }
            ],
        }
        gate_state["candidate_quality_contract"] = {"rules": []}
        gate_state["candidate_hocon"] = 'env { job.mode = "BATCH" }'
        await deterministic_gate_node(gate_state)

        metrics_res = await client.get("/metrics")
        assert metrics_res.status_code == 200
        body = metrics_res.text
        assert "etl_llm_requests_total" in body
        assert "etl_llm_tokens_total" in body
        assert "etl_gate_validations_total" in body
        assert "sk-metrics-secret" not in body
        assert "secret-tenant-id-should-not-leak" not in body
