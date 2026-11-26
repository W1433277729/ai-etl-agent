"""LLM 多模型 HTTP 适配层与按角色路由表。

提供 ``OpenAICompatibleClient``（OpenAI / DeepSeek / 任意兼容接口）与
``AnthropicClient`` 结构化 JSON 客户端，以及按 ``SpecialistRole`` 分发的
``LlmRouter``。API Key 只驻留内存，绝不写入日志、异常消息或 Prompt；
``DETERMINISTIC`` 模式下工厂返回 ``None`` / 空路由，完整降级到离线确定性引擎。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum
from typing import Any, ClassVar, Final, Literal, Protocol
from urllib.parse import urlsplit

import httpx

from app.core.observability import (
    get_llm_role,
    get_tenant_id,
    get_trace_id,
    record_llm_metrics,
    record_llm_retry,
)

__all__ = [
    "AnthropicClient",
    "LlmConfigurationError",
    "LlmOutputError",
    "LlmProviderConfig",
    "LlmProviderError",
    "LlmRouter",
    "LlmTokenUsage",
    "OpenAICompatibleClient",
    "ProviderName",
    "RETRYABLE_HTTP_EXCEPTIONS",
    "RETRYABLE_STATUS_CODES",
    "SpecialistRole",
    "StructuredLlmClient",
    "create_llm_client_from_settings",
    "create_llm_router_from_settings",
    "create_structured_llm_client",
]

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES: Final[frozenset[int]] = frozenset({408, 429, 500, 502, 503, 504, 529})
RETRYABLE_HTTP_EXCEPTIONS: Final[tuple[type[Exception], ...]] = (
    httpx.TimeoutException,
    httpx.ConnectError,
    httpx.RemoteProtocolError,
    httpx.ReadError,
)
DEFAULT_RETRY_BASE_SECONDS: Final[float] = 0.5
DEFAULT_RETRY_MAX_SECONDS: Final[float] = 8.0

ProviderName = Literal["DETERMINISTIC", "OPENAI", "ANTHROPIC", "DEEPSEEK"]

_DEFAULT_BASE_URLS: Final[dict[str, str]] = {
    "OPENAI": "https://api.openai.com/v1",
    "ANTHROPIC": "https://api.anthropic.com",
    "DEEPSEEK": "https://api.deepseek.com/v1",
}
_DEFAULT_MODELS: Final[dict[str, str]] = {
    "OPENAI": "gpt-4o-mini",
    "ANTHROPIC": "claude-3-5-sonnet-latest",
    "DEEPSEEK": "deepseek-chat",
}
_JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class LlmProviderError(RuntimeError):
    """LLM 调用失败；``code`` 供上层结构化记录，消息不得包含 API Key 或明文数据。"""

    def __init__(self, code: str, message: str, *, status_code: int | None = None) -> None:
        self.code = code
        self.status_code = status_code
        super().__init__(f"{code}: {message}")


class LlmConfigurationError(LlmProviderError):
    """Provider 配置非法（缺少 API Key / 非法 base_url 等）。"""


class LlmOutputError(LlmProviderError):
    """模型返回内容不是合法 JSON 对象或不满足结构约束。"""


# ---------------------------------------------------------------------------
# 配置与协议
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class LlmTokenUsage:
    """统一的 LLM Token 消耗统计（严禁记录任何 Prompt 或响应明文）。"""

    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    cached_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class LlmProviderConfig:
    """Provider 配置；``api_key`` 使用 ``repr=False`` 避免任何意外回显。"""

    provider: ProviderName = "DETERMINISTIC"
    api_key: str | None = field(default=None, repr=False)
    base_url: str = ""
    model: str = ""
    timeout_seconds: float = 30.0
    max_output_tokens: int = 4096
    temperature: float = 0.0
    max_retries: int = 2
    retry_base_seconds: float = DEFAULT_RETRY_BASE_SECONDS
    retry_max_seconds: float = DEFAULT_RETRY_MAX_SECONDS

    def __post_init__(self) -> None:
        provider = self.provider.upper()
        if provider not in {"DETERMINISTIC", "OPENAI", "ANTHROPIC", "DEEPSEEK"}:
            raise LlmConfigurationError(
                "LLM_PROVIDER_UNSUPPORTED",
                f"不支持的 LLM Provider：{self.provider}",
            )
        object.__setattr__(self, "provider", provider)  # type: ignore[arg-type]
        if provider != "DETERMINISTIC" and not (self.api_key or "").strip():
            raise LlmConfigurationError(
                "LLM_API_KEY_MISSING",
                f"Provider {provider} 必须配置 API Key",
            )
        if self.timeout_seconds <= 0:
            raise LlmConfigurationError("LLM_TIMEOUT_INVALID", "timeout_seconds 必须大于 0")
        if self.max_output_tokens <= 0:
            raise LlmConfigurationError(
                "LLM_MAX_TOKENS_INVALID",
                "max_output_tokens 必须大于 0",
            )
        if not 0.0 <= self.temperature <= 1.0:
            raise LlmConfigurationError(
                "LLM_TEMPERATURE_INVALID",
                "temperature 必须位于 [0, 1]",
            )
        if self.max_retries < 0:
            raise LlmConfigurationError("LLM_MAX_RETRIES_INVALID", "max_retries 不得为负数")
        if self.retry_base_seconds <= 0 or self.retry_max_seconds <= 0:
            raise LlmConfigurationError(
                "LLM_RETRY_DELAY_INVALID",
                "retry_base_seconds 与 retry_max_seconds 必须大于 0",
            )
        if self.base_url:
            parsed = urlsplit(self.base_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise LlmConfigurationError(
                    "LLM_BASE_URL_INVALID",
                    "base_url 必须是合法的 http(s) URL",
                )
            if parsed.username is not None or parsed.password is not None:
                raise LlmConfigurationError(
                    "LLM_BASE_URL_INVALID",
                    "base_url 不得包含内嵌凭据（凭据只允许走 API Key）",
                )

    @classmethod
    def from_settings(cls, settings: Any) -> LlmProviderConfig:
        """从 :class:`app.core.config.Settings` 构造配置（应用运行时唯一入口）。

        直接读取 ``Settings`` 字段（使 ``backend/.env`` 中的 ``ETL_LLM_*`` 生效），
        并把 ``SecretStr`` 解包为内存字符串；解包结果只存在于本对象与 HTTP 客户端内存中。
        """
        provider = str(getattr(settings, "etl_llm_provider", None) or "DETERMINISTIC")
        provider = provider.strip().upper()
        raw_key = getattr(settings, "etl_llm_api_key", None)
        if hasattr(raw_key, "get_secret_value"):
            raw_key = raw_key.get_secret_value()
        api_key = str(raw_key).strip() if raw_key is not None else ""
        base_url = str(getattr(settings, "etl_llm_base_url", None) or "").strip()
        model = str(getattr(settings, "etl_llm_model", None) or "").strip()
        timeout_value = getattr(settings, "etl_llm_timeout_seconds", None)
        tokens_value = getattr(settings, "etl_llm_max_output_tokens", None)
        temperature_value = getattr(settings, "etl_llm_temperature", None)
        max_retries_value = getattr(settings, "etl_llm_max_retries", None)
        return cls(
            provider=provider,  # type: ignore[arg-type]
            api_key=api_key or None,
            base_url=(base_url or _DEFAULT_BASE_URLS.get(provider, "")).rstrip("/"),
            model=model or _DEFAULT_MODELS.get(provider, ""),
            timeout_seconds=float(timeout_value) if timeout_value is not None else 30.0,
            max_output_tokens=int(tokens_value) if tokens_value is not None else 4096,
            temperature=float(temperature_value) if temperature_value is not None else 0.0,
            max_retries=int(max_retries_value) if max_retries_value is not None else 2,
        )

    @classmethod
    def from_environment(cls) -> LlmProviderConfig:
        """从 ``ETL_LLM_*`` 环境变量构造配置（应用运行时请使用 ``from_settings``）。"""
        provider = (os.environ.get("ETL_LLM_PROVIDER") or "DETERMINISTIC").strip().upper()
        api_key = (os.environ.get("ETL_LLM_API_KEY") or "").strip() or None
        base_url = (os.environ.get("ETL_LLM_BASE_URL") or "").strip()
        model = (os.environ.get("ETL_LLM_MODEL") or "").strip()
        timeout_seconds = _parse_env_number(
            "ETL_LLM_TIMEOUT_SECONDS", float, 30.0, "LLM_TIMEOUT_INVALID", "数字"
        )
        max_output_tokens = _parse_env_number(
            "ETL_LLM_MAX_TOKENS", int, 4096, "LLM_MAX_TOKENS_INVALID", "整数"
        ) if os.environ.get("ETL_LLM_MAX_TOKENS") else _parse_env_number(
            "ETL_LLM_MAX_OUTPUT_TOKENS", int, 4096, "LLM_MAX_TOKENS_INVALID", "整数"
        )
        temperature = _parse_env_number(
            "ETL_LLM_TEMPERATURE", float, 0.0, "LLM_TEMPERATURE_INVALID", "数字"
        )
        max_retries = _parse_env_number(
            "ETL_LLM_MAX_RETRIES", int, 2, "LLM_MAX_RETRIES_INVALID", "整数"
        )
        return cls(
            provider=provider,  # type: ignore[arg-type]
            api_key=api_key,
            base_url=(base_url or _DEFAULT_BASE_URLS.get(provider, "")).rstrip("/"),
            model=model or _DEFAULT_MODELS.get(provider, ""),
            timeout_seconds=timeout_seconds,
            max_output_tokens=max_output_tokens,
            temperature=temperature,
            max_retries=max_retries,
        )


def _parse_env_number(
    env_name: str,
    caster: type[int] | type[float],
    default: Any,
    error_code: str,
    type_label: str,
) -> Any:
    raw = (os.environ.get(env_name) or "").strip()
    if not raw:
        return default
    try:
        return caster(raw)
    except ValueError as exc:
        raise LlmConfigurationError(error_code, f"{env_name} 不是合法{type_label}") from exc


class StructuredLlmClient(Protocol):
    """结构化 JSON 补全客户端协议。"""

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
    ) -> dict[str, Any]: ...

    async def aclose(self) -> None: ...


def _extract_json_object(text: str) -> dict[str, Any]:
    """从模型输出中提取 JSON 对象（兼容 ```json 代码围栏与前后说明文字）。"""
    if not isinstance(text, str) or not text.strip():
        raise LlmOutputError("LLM_EMPTY_RESPONSE", "模型返回空内容")
    cleaned = _JSON_FENCE_RE.sub("", text.strip())
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        raise LlmOutputError("LLM_INVALID_JSON", "模型输出中未找到 JSON 对象")
    try:
        parsed = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError as exc:
        raise LlmOutputError("LLM_INVALID_JSON", "模型输出不是合法 JSON") from exc
    if not isinstance(parsed, dict):
        raise LlmOutputError("LLM_INVALID_JSON", "模型输出的 JSON 根节点不是对象")
    return parsed


def _schema_prompt(schema: Mapping[str, Any]) -> str:
    return (
        "你必须只输出一个 JSON 对象，且必须满足以下 JSON Schema；"
        "不得输出 Markdown、注释或任何额外文字：\n"
        + json.dumps(schema, ensure_ascii=False, sort_keys=True)
    )


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        parsed_dt = parsedate_to_datetime(raw)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        return max(0.0, (parsed_dt - datetime.now(UTC)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _compute_retry_delay(
    attempt: int,
    *,
    base_seconds: float,
    max_seconds: float,
    retry_after: str | None = None,
) -> float:
    parsed_after = _parse_retry_after(retry_after)
    if parsed_after is not None:
        return min(parsed_after, max_seconds)
    cap = min(max_seconds, base_seconds * (2**attempt))
    return random.uniform(0.0, cap)  # noqa: S311


def _opt_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _extract_openai_usage(body: Mapping[str, Any]) -> LlmTokenUsage:
    usage = body.get("usage")
    if not isinstance(usage, Mapping):
        return LlmTokenUsage()
    details = usage.get("prompt_tokens_details")
    cached = (
        _opt_int(details.get("cached_tokens"))
        if isinstance(details, Mapping)
        else None
    )
    if cached is None:
        cached = _opt_int(usage.get("prompt_cache_hit_tokens"))
    return LlmTokenUsage(
        prompt_tokens=_opt_int(usage.get("prompt_tokens")),
        completion_tokens=_opt_int(usage.get("completion_tokens")),
        total_tokens=_opt_int(usage.get("total_tokens")),
        cached_tokens=cached,
    )


def _extract_anthropic_usage(body: Mapping[str, Any]) -> LlmTokenUsage:
    usage = body.get("usage")
    if not isinstance(usage, Mapping):
        return LlmTokenUsage()
    input_tokens = _opt_int(usage.get("input_tokens"))
    output_tokens = _opt_int(usage.get("output_tokens"))
    total_tokens = (
        input_tokens + output_tokens
        if input_tokens is not None and output_tokens is not None
        else _opt_int(usage.get("total_tokens"))
    )
    return LlmTokenUsage(
        prompt_tokens=input_tokens,
        completion_tokens=output_tokens,
        total_tokens=total_tokens,
        cached_tokens=_opt_int(usage.get("cache_read_input_tokens")),
    )


# ---------------------------------------------------------------------------
# HTTP 客户端实现
# ---------------------------------------------------------------------------
class _BaseHttpLlmClient:
    """结构化 JSON HTTP 客户端公共底座，封装参数校验、重试退避、Token 日志与资源释放。"""

    _client_label: ClassVar[str]
    _provider_label: ClassVar[str]

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        model: str,
        timeout_seconds: float = 30.0,
        max_output_tokens: int = 4096,
        temperature: float = 0.0,
        max_retries: int = 2,
        retry_base_seconds: float = DEFAULT_RETRY_BASE_SECONDS,
        retry_max_seconds: float = DEFAULT_RETRY_MAX_SECONDS,
        client: httpx.AsyncClient | None = None,
        guard: Any | None = None,
    ) -> None:
        if not api_key.strip():
            raise LlmConfigurationError(
                "LLM_API_KEY_MISSING", f"{self._client_label}客户端缺少 API Key"
            )
        if not base_url.strip():
            raise LlmConfigurationError(
                "LLM_BASE_URL_MISSING", f"{self._client_label}客户端缺少 base_url"
            )
        if not model.strip():
            raise LlmConfigurationError(
                "LLM_MODEL_MISSING", f"{self._client_label}客户端缺少 model"
            )
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._max_output_tokens = max_output_tokens
        self._temperature = temperature
        self._max_retries = max(0, int(max_retries))
        self._retry_base_seconds = float(retry_base_seconds)
        self._retry_max_seconds = float(retry_max_seconds)
        self._client = client or httpx.AsyncClient(timeout=timeout_seconds)
        self._owns_client = client is None
        self._guard = guard

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(provider={self._provider_label}, "
            f"base_url={self._base_url!r}, model={self._model!r})"
        )

    async def _post_json(
        self,
        path: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        role: str | None = None,
    ) -> tuple[httpx.Response, int]:
        trace_id = get_trace_id() or "-"
        role_label = role or "default"
        for attempt in range(self._max_retries + 1):
            try:
                response = await self._client.post(
                    f"{self._base_url}{path}",
                    headers=headers,
                    json=payload,
                )
            except RETRYABLE_HTTP_EXCEPTIONS as exc:
                reason = type(exc).__name__
                if attempt < self._max_retries:
                    delay = _compute_retry_delay(
                        attempt,
                        base_seconds=self._retry_base_seconds,
                        max_seconds=self._retry_max_seconds,
                    )
                    logger.warning(
                        "llm_call_retrying provider=%s model=%s role=%s trace_id=%s "
                        "attempt=%d max_retries=%d reason=%s delay_seconds=%.2f",
                        self._provider_label,
                        self._model,
                        role_label,
                        trace_id,
                        attempt + 1,
                        self._max_retries,
                        reason,
                        delay,
                    )
                    record_llm_retry(
                        provider=self._provider_label,
                        model=self._model,
                        reason=reason,
                    )
                    await asyncio.sleep(delay)
                    continue
                raise LlmProviderError(
                    "LLM_TRANSPORT_ERROR",
                    f"调用模型服务失败：{reason}",
                ) from exc
            except httpx.HTTPError as exc:
                raise LlmProviderError(
                    "LLM_TRANSPORT_ERROR",
                    f"调用模型服务失败：{type(exc).__name__}",
                ) from exc

            if response.status_code in RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                reason = f"http_{response.status_code}"
                delay = _compute_retry_delay(
                    attempt,
                    base_seconds=self._retry_base_seconds,
                    max_seconds=self._retry_max_seconds,
                    retry_after=response.headers.get("Retry-After"),
                )
                logger.warning(
                    "llm_call_retrying provider=%s model=%s role=%s trace_id=%s "
                    "attempt=%d max_retries=%d reason=%s delay_seconds=%.2f",
                    self._provider_label,
                    self._model,
                    role_label,
                    trace_id,
                    attempt + 1,
                    self._max_retries,
                    reason,
                    delay,
                )
                record_llm_retry(
                    provider=self._provider_label,
                    model=self._model,
                    reason=reason,
                )
                await asyncio.sleep(delay)
                continue

            if response.status_code >= 400:
                raise LlmProviderError(
                    "LLM_HTTP_ERROR",
                    f"模型服务返回 HTTP {response.status_code}",
                    status_code=response.status_code,
                )
            return response, attempt + 1

        raise LlmProviderError("LLM_TRANSPORT_ERROR", "调用模型服务失败")

    async def _check_guard(self, role: str | None) -> str | None:
        tenant_id = get_tenant_id()
        if self._guard is not None:
            await self._guard.check_before_call(tenant_id, role=role)
        return tenant_id

    async def _record_success(
        self,
        *,
        tenant_id: str | None,
        role: str | None,
        attempts: int,
        latency_seconds: float,
        usage: LlmTokenUsage,
    ) -> None:
        if self._guard is not None:
            await self._guard.record_usage(tenant_id, usage, role=role)
        logger.info(
            "llm_call_completed provider=%s model=%s role=%s trace_id=%s "
            "attempts=%d latency_ms=%.1f prompt_tokens=%s completion_tokens=%s "
            "total_tokens=%s cached_tokens=%s",
            self._provider_label,
            self._model,
            role or "default",
            get_trace_id() or "-",
            attempts,
            latency_seconds * 1000.0,
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.total_tokens,
            usage.cached_tokens,
        )
        record_llm_metrics(
            provider=self._provider_label,
            model=self._model,
            role=role,
            status="success",
            duration_seconds=latency_seconds,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            cached_tokens=usage.cached_tokens,
        )

    def _record_failure(
        self,
        *,
        role: str | None,
        latency_seconds: float,
        exc: Exception,
    ) -> None:
        code = getattr(exc, "code", type(exc).__name__)
        logger.warning(
            "llm_call_failed provider=%s model=%s role=%s trace_id=%s "
            "latency_ms=%.1f error_code=%s",
            self._provider_label,
            self._model,
            role or "default",
            get_trace_id() or "-",
            latency_seconds * 1000.0,
            code,
        )
        record_llm_metrics(
            provider=self._provider_label,
            model=self._model,
            role=role,
            status="error",
            duration_seconds=latency_seconds,
        )

    async def _execute_json_completion(
        self,
        path: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        role: str | None,
        parse_response: Callable[[httpx.Response], tuple[dict[str, Any], LlmTokenUsage]],
    ) -> dict[str, Any]:
        resolved_role = role or get_llm_role()
        started_at = time.monotonic()
        tenant_id = await self._check_guard(resolved_role)
        try:
            response, attempts = await self._post_json(
                path,
                headers=headers,
                payload=payload,
                role=resolved_role,
            )
            parsed, usage = parse_response(response)
        except Exception as exc:
            self._record_failure(
                role=resolved_role,
                latency_seconds=time.monotonic() - started_at,
                exc=exc,
            )
            raise

        await self._record_success(
            tenant_id=tenant_id,
            role=resolved_role,
            attempts=attempts,
            latency_seconds=time.monotonic() - started_at,
            usage=usage,
        )
        return parsed

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


class OpenAICompatibleClient(_BaseHttpLlmClient):
    """OpenAI Chat Completions 兼容客户端（含 OpenAI / DeepSeek / 自建兼容网关）。"""

    _client_label: ClassVar[str] = "OpenAI 兼容"
    _provider_label: ClassVar[str] = "openai-compatible"

    @classmethod
    def from_config(
        cls,
        config: LlmProviderConfig,
        *,
        client: httpx.AsyncClient | None = None,
        guard: Any | None = None,
    ) -> OpenAICompatibleClient:
        if config.provider == "DETERMINISTIC":
            raise LlmConfigurationError(
                "LLM_PROVIDER_UNSUPPORTED",
                "DETERMINISTIC 模式不允许构造 HTTP 客户端",
            )
        return cls(
            api_key=config.api_key or "",
            base_url=config.base_url,
            model=config.model,
            timeout_seconds=config.timeout_seconds,
            max_output_tokens=config.max_output_tokens,
            temperature=config.temperature,
            max_retries=config.max_retries,
            retry_base_seconds=config.retry_base_seconds,
            retry_max_seconds=config.retry_max_seconds,
            client=client,
            guard=guard,
        )

    @staticmethod
    def _parse_response(response: httpx.Response) -> tuple[dict[str, Any], LlmTokenUsage]:
        try:
            body = response.json()
            content = body["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LlmOutputError(
                "LLM_INVALID_RESPONSE_ENVELOPE",
                "模型服务响应缺少 choices[0].message.content",
            ) from exc
        parsed = _extract_json_object(content)
        usage = _extract_openai_usage(body) if isinstance(body, Mapping) else LlmTokenUsage()
        return parsed, usage

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
        role: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "model": self._model,
            "temperature": self._temperature,
            "max_tokens": self._max_output_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": f"{system_prompt}\n\n{_schema_prompt(schema)}"},
                {"role": "user", "content": user_prompt},
            ],
        }
        return await self._execute_json_completion(
            "/chat/completions",
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
            payload=payload,
            role=role,
            parse_response=self._parse_response,
        )


class AnthropicClient(_BaseHttpLlmClient):
    """Anthropic Messages API 客户端。"""

    _client_label: ClassVar[str] = "Anthropic "
    _provider_label: ClassVar[str] = "anthropic"

    @classmethod
    def from_config(
        cls,
        config: LlmProviderConfig,
        *,
        client: httpx.AsyncClient | None = None,
        guard: Any | None = None,
    ) -> AnthropicClient:
        if config.provider != "ANTHROPIC":
            raise LlmConfigurationError(
                "LLM_PROVIDER_UNSUPPORTED",
                "Anthropic 客户端只接受 ANTHROPIC Provider",
            )
        return cls(
            api_key=config.api_key or "",
            base_url=config.base_url,
            model=config.model,
            timeout_seconds=config.timeout_seconds,
            max_output_tokens=config.max_output_tokens,
            temperature=config.temperature,
            max_retries=config.max_retries,
            retry_base_seconds=config.retry_base_seconds,
            retry_max_seconds=config.retry_max_seconds,
            client=client,
            guard=guard,
        )

    @staticmethod
    def _parse_response(response: httpx.Response) -> tuple[dict[str, Any], LlmTokenUsage]:
        try:
            body = response.json()
            blocks = body["content"]
            text = "".join(
                block.get("text", "")
                for block in blocks
                if isinstance(block, Mapping) and block.get("type") == "text"
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise LlmOutputError(
                "LLM_INVALID_RESPONSE_ENVELOPE",
                "Anthropic 响应缺少 content 文本块",
            ) from exc
        parsed = _extract_json_object(text)
        usage = _extract_anthropic_usage(body) if isinstance(body, Mapping) else LlmTokenUsage()
        return parsed, usage

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
        role: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "model": self._model,
            "max_tokens": self._max_output_tokens,
            "temperature": self._temperature,
            "system": f"{system_prompt}\n\n{_schema_prompt(schema)}",
            "messages": [{"role": "user", "content": user_prompt}],
        }
        return await self._execute_json_completion(
            "/v1/messages",
            headers={
                "x-api-key": self._api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            payload=payload,
            role=role,
            parse_response=self._parse_response,
        )


# ---------------------------------------------------------------------------
# 工厂与分角色路由
# ---------------------------------------------------------------------------
def create_structured_llm_client(
    config: LlmProviderConfig | None = None,
    *,
    client: httpx.AsyncClient | None = None,
    guard: Any | None = None,
) -> StructuredLlmClient | None:
    """按配置构造客户端；``DETERMINISTIC`` 返回 ``None`` 触发离线规则引擎。"""
    resolved = config or LlmProviderConfig.from_environment()
    if resolved.provider == "DETERMINISTIC":
        return None
    if resolved.provider == "ANTHROPIC":
        return AnthropicClient.from_config(resolved, client=client, guard=guard)
    return OpenAICompatibleClient.from_config(resolved, client=client, guard=guard)


def create_llm_client_from_settings(
    settings: Any,
    *,
    client: httpx.AsyncClient | None = None,
) -> StructuredLlmClient | None:
    """应用装配入口：从 ``Settings`` 构造受管 LLM 客户端（未启用返回 ``None``）。"""
    return create_structured_llm_client(
        LlmProviderConfig.from_settings(settings),
        client=client,
    )


class SpecialistRole(StrEnum):
    """专职子智能体角色标识（用于模型分层路由与轨迹审计）。"""

    INTENT_RECALL = "intent_recall"
    PLAN_SYNTHESIS = "plan_synthesis"
    SQL_REPAIR = "sql_repair"
    RCA_DIAGNOSIS = "rca_diagnosis"


_ROLE_SETTINGS_MODEL_ATTR: Final[dict[SpecialistRole, str]] = {
    SpecialistRole.INTENT_RECALL: "etl_llm_model_intent_recall",
    SpecialistRole.PLAN_SYNTHESIS: "etl_llm_model",
    SpecialistRole.SQL_REPAIR: "etl_llm_model_sql_repair",
    SpecialistRole.RCA_DIAGNOSIS: "etl_llm_model_rca_diagnosis",
}


class LlmRouter:
    """按 Specialist 角色分发的受管 LLM 客户端路由表。

    相同模型名复用同一个 ``StructuredLlmClient`` 实例，关闭时按对象标识去重释放。
    """

    def __init__(
        self,
        clients: Mapping[SpecialistRole | str, StructuredLlmClient | None] | None = None,
        *,
        default_client: StructuredLlmClient | None = None,
        guard: Any | None = None,
        owns_guard: bool = False,
    ) -> None:
        normalized: dict[SpecialistRole, StructuredLlmClient] = {}
        for role, client in (clients or {}).items():
            if client is None:
                continue
            resolved_role = role if isinstance(role, SpecialistRole) else SpecialistRole(str(role))
            normalized[resolved_role] = client
        self._clients = normalized
        self._default_client = default_client
        self._guard = guard
        self._owns_guard = owns_guard

    @classmethod
    def from_single_client(
        cls,
        client: StructuredLlmClient | None,
    ) -> LlmRouter:
        """从单个客户端构造兼容路由（``None`` 时返回空路由）。"""
        if client is None:
            return cls()
        return cls(default_client=client)

    def client_for(self, role: SpecialistRole | str) -> StructuredLlmClient | None:
        """返回指定角色绑定的客户端；未启用或空路由返回 ``None``。"""
        resolved_role = role if isinstance(role, SpecialistRole) else SpecialistRole(str(role))
        if resolved_role in self._clients:
            return self._clients[resolved_role]
        return self._default_client

    async def aclose(self) -> None:
        """去重关闭内部全部客户端实例。"""
        seen: set[int] = set()
        unique_clients: list[Any] = []
        for client in [*self._clients.values(), self._default_client]:
            if client is None:
                continue
            client_id = id(client)
            if client_id in seen:
                continue
            seen.add(client_id)
            unique_clients.append(client)

        first_exc: Exception | None = None
        for client in unique_clients:
            close_fn = getattr(client, "aclose", None)
            if callable(close_fn):
                try:
                    await close_fn()
                except Exception as exc:  # noqa: BLE001
                    if first_exc is None:
                        first_exc = exc
        if self._owns_guard and self._guard is not None:
            guard_close = getattr(self._guard, "aclose", None)
            if callable(guard_close):
                try:
                    await guard_close()
                except Exception as exc:  # noqa: BLE001
                    if first_exc is None:
                        first_exc = exc
        if first_exc is not None:
            raise first_exc


def create_llm_router_from_settings(
    settings: Any,
    *,
    client: httpx.AsyncClient | None = None,
    guard: Any | None = None,
    ephemeral_guard_redis: bool = False,
) -> LlmRouter:
    """从 ``Settings`` 构造按角色复用的 ``LlmRouter``。

    - ``DETERMINISTIC`` 模式返回空路由（全部角色返回 ``None``）；
    - 非 ``DETERMINISTIC`` 模式配置非法或缺 Key 抛 ``LlmConfigurationError``；
    - 多个角色解析到同一模型名时复用同一 ``StructuredLlmClient`` 实例。
    """
    base_config = LlmProviderConfig.from_settings(settings)
    if base_config.provider == "DETERMINISTIC":
        return LlmRouter()

    resolved_guard = guard
    owns_guard = False
    if resolved_guard is None:
        rpm_limit = int(getattr(settings, "etl_llm_tenant_rpm_limit", 60))
        daily_limit = int(getattr(settings, "etl_llm_tenant_daily_token_limit", 500_000))
        if rpm_limit > 0 or daily_limit > 0:
            from app.core.llm_guard import TenantLlmGuard

            resolved_guard = TenantLlmGuard.from_settings(
                settings,
                ephemeral=ephemeral_guard_redis,
            )
            owns_guard = True

    clients_by_model: dict[str, StructuredLlmClient] = {}
    role_clients: dict[SpecialistRole, StructuredLlmClient] = {}
    for role in SpecialistRole:
        attr_name = _ROLE_SETTINGS_MODEL_ATTR[role]
        raw_override = getattr(settings, attr_name, None)
        override = str(raw_override).strip() if isinstance(raw_override, str) else ""
        model_name = override or base_config.model
        shared_client = clients_by_model.get(model_name)
        if shared_client is None:
            role_config = LlmProviderConfig(
                provider=base_config.provider,
                api_key=base_config.api_key,
                base_url=base_config.base_url,
                model=model_name,
                timeout_seconds=base_config.timeout_seconds,
                max_output_tokens=base_config.max_output_tokens,
                temperature=base_config.temperature,
                max_retries=base_config.max_retries,
                retry_base_seconds=base_config.retry_base_seconds,
                retry_max_seconds=base_config.retry_max_seconds,
            )
            created = create_structured_llm_client(
                role_config,
                client=client,
                guard=resolved_guard,
            )
            if created is not None:
                clients_by_model[model_name] = created
                shared_client = created
        if shared_client is not None:
            role_clients[role] = shared_client

    return LlmRouter(
        role_clients,
        default_client=role_clients.get(SpecialistRole.PLAN_SYNTHESIS),
        guard=resolved_guard,
        owns_guard=owns_guard,
    )
