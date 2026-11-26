"""LLM HTTP 客户端指数退避重试与 Token Usage 结构化日志单测。"""

from __future__ import annotations

import logging

import httpx
import pytest

from app.langgraph_agent.llm_client import (
    AnthropicClient,
    LlmProviderError,
    OpenAICompatibleClient,
)


async def test_openai_client_retries_429_with_retry_after_and_logs_usage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    attempts = 0
    fake_api_key = "sk-secret-unit-test-key-999"
    secret_prompt = "SENSITIVE_PROMPT_SHOULD_NEVER_LOG"

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0.01"})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"ok": true}'}}],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 30,
                    "total_tokens": 150,
                    "prompt_tokens_details": {"cached_tokens": 20},
                },
            },
        )

    caplog.set_level(logging.INFO)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = OpenAICompatibleClient(
            api_key=fake_api_key,
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
            max_retries=2,
            retry_base_seconds=0.01,
            retry_max_seconds=0.05,
            client=hc,
        )
        result = await client.complete_json(
            system_prompt=secret_prompt,
            user_prompt="user-question",
            schema={"type": "object"},
            role="plan_synthesis",
        )

    assert result == {"ok": True}
    assert attempts == 2
    log_text = caplog.text
    assert "llm_call_retrying" in log_text
    assert "llm_call_completed" in log_text
    assert "prompt_tokens=120" in log_text
    assert "completion_tokens=30" in log_text
    assert "total_tokens=150" in log_text
    assert "cached_tokens=20" in log_text
    assert fake_api_key not in log_text
    assert secret_prompt not in log_text


async def test_openai_client_retries_read_timeout() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ReadTimeout("timed out", request=request)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"recovered": true}'}}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = OpenAICompatibleClient(
            api_key="sk-test-timeout",
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
            max_retries=2,
            retry_base_seconds=0.005,
            retry_max_seconds=0.02,
            client=hc,
        )
        result = await client.complete_json(
            system_prompt="sys",
            user_prompt="usr",
            schema={"type": "object"},
        )

    assert result == {"recovered": True}
    assert attempts == 2


@pytest.mark.parametrize("status_code", [400, 401])
async def test_client_does_not_retry_non_retryable_status(status_code: int) -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(status_code, json={"error": "bad request"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = OpenAICompatibleClient(
            api_key="sk-test-no-retry",
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
            max_retries=3,
            retry_base_seconds=0.005,
            retry_max_seconds=0.02,
            client=hc,
        )
        with pytest.raises(LlmProviderError) as exc_info:
            await client.complete_json(
                system_prompt="sys",
                user_prompt="usr",
                schema={"type": "object"},
            )

    assert attempts == 1
    assert exc_info.value.code == "LLM_HTTP_ERROR"
    assert exc_info.value.status_code == status_code


async def test_client_raises_after_exhausting_503_retries() -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = OpenAICompatibleClient(
            api_key="sk-test-503",
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
            max_retries=2,
            retry_base_seconds=0.001,
            retry_max_seconds=0.01,
            client=hc,
        )
        with pytest.raises(LlmProviderError) as exc_info:
            await client.complete_json(
                system_prompt="sys",
                user_prompt="usr",
                schema={"type": "object"},
            )

    assert attempts == 3
    assert exc_info.value.code == "LLM_HTTP_ERROR"
    assert exc_info.value.status_code == 503


async def test_anthropic_client_logs_token_usage_without_leaking_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fake_api_key = "sk-ant-secret-key-xyz"
    secret_prompt = "ANTHROPIC_PRIVATE_PROMPT"

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": '{"summary": "ok"}'}],
                "usage": {
                    "input_tokens": 80,
                    "output_tokens": 25,
                    "cache_read_input_tokens": 10,
                },
            },
        )

    caplog.set_level(logging.INFO)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
        client = AnthropicClient(
            api_key=fake_api_key,
            base_url="https://api.anthropic.com",
            model="claude-3-5-sonnet-latest",
            client=hc,
        )
        result = await client.complete_json(
            system_prompt=secret_prompt,
            user_prompt="hello",
            schema={"type": "object"},
            role="rca_diagnosis",
        )

    assert result == {"summary": "ok"}
    assert "prompt_tokens=80" in caplog.text
    assert "completion_tokens=25" in caplog.text
    assert "total_tokens=105" in caplog.text
    assert "cached_tokens=10" in caplog.text
    assert fake_api_key not in caplog.text
    assert secret_prompt not in caplog.text
