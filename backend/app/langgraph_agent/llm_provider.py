"""LLM 多模型适配层与确定性规则合成引擎。

本模块承担两件事：

1. **多模型适配**：``OpenAICompatibleClient``（OpenAI / DeepSeek / 任意兼容接口）与
   ``AnthropicClient`` 通过真实 HTTP 调用返回严格 JSON；API Key 只驻留内存，绝不写入
   日志、异常消息或 Prompt。未配置 Key 时工厂返回 ``None``，完整回退到确定性合成引擎。
2. **确定性规则合成（Deterministic Rule-guided Synthesizer）**：在无外网 / CI 离线环境中，
   依据只读元数据快照与已解析槽位，确定性地推导 ``EtlPlan`` / ``QualityContract`` /
   ``RuntimeSupervisionContract`` 的原始 JSON。它只做名称与语义映射，**不做隐式类型强转**：
   跨族类型由确定性门禁识别，再由 ``auto_repair`` 节点补齐显式 ``CAST``。

该模块不接触任何数据库连接，也不输出明文凭据；数据源连接信息只在 ``plan_generator``
中通过受控 resolver 获取。
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final, Literal, Protocol
from urllib.parse import urlsplit

import httpx
import sqlglot

__all__ = [
    "AnthropicClient",
    "DeterministicSynthesizer",
    "LlmConfigurationError",
    "LlmOutputError",
    "LlmProviderConfig",
    "LlmProviderError",
    "LlmRouter",
    "OpenAICompatibleClient",
    "PII_TRANSFORM_BY_TYPE",
    "ProfileColumn",
    "ProfileTable",
    "SpecialistRole",
    "StructuredLlmClient",
    "SynthesisError",
    "SynthesisRequest",
    "SynthesisResult",
    "build_profile_table",
    "build_profile_tables",
    "create_llm_client_from_settings",
    "create_llm_router_from_settings",
    "create_structured_llm_client",
    "derive_quality_rules_from_request",
    "detect_dedup_intent",
    "infer_join_clauses",
    "select_order_column",
]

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
_TIMESTAMP_COLUMN_HINTS: Final[tuple[str, ...]] = (
    "updated_at",
    "updated_time",
    "last_modified",
    "modified_at",
    "last_update",
    "created_at",
    "event_time",
    "log_ts",
)
_AMOUNT_COLUMN_HINTS: Final[tuple[str, ...]] = (
    "amount",
    "price",
    "total",
    "quantity",
    "qty",
    "salary",
    "count",
)

#: 去重/仅保留最新记录的自然语言信号（确定性正则，不依赖 LLM）。
#:
#: 设计约束：
#: - 必须覆盖常见中文/英文改写（"保留最后一条""最后修改的那条""keep the latest"），
#:   避免用户明确要求去重却被静默忽略；
#: - **不能**把"只保留 response_latency_ms 合法的记录"这类**过滤**语义误判为去重——
#:   因此"只保留/只留"必须搭配"一条/1 条/最后/最新"才算去重意图。
DEDUP_INTENT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"去重|主键去重|dedup|deduplicate|distinct\s+on|duplicate"
    r"|重复(?:的|记录|数据|行|值)?"
    r"|取最新|保留最新|最新一条|最后一条"
    r"|最后(?:修改|更新|写入|产生)的那条"
    r"|只(?:保留|留)\s*(?:最后|最新)?\s*(?:一|1)\s*条"
    r"|keep\s+(?:the\s+)?latest|keep\s+last"
    r")",
    re.IGNORECASE,
)

#: 需求文本中可安全映射为 ``QualityRule`` 的谓词模式（保守集合）。
#:
#: 只接受"需求里点名了真实列 + 明确给出比较关系/字面量"的句式；"合法/非合法"这类
#: 语义模糊的表述**不会**被猜测为某个具体谓词（避免把过滤条件编造成错误规则）。
_REQUEST_COLUMN_REF: Final[str] = r"[A-Za-z_][A-Za-z0-9_]*"
_REQUEST_LITERAL_REF: Final[str] = (
    r"""(?:['"“”‘’][^'"“”‘’]{1,64}['"“”‘’]|[A-Za-z0-9_.\-]{1,64})"""
)
_DERIVED_RULE_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (
        re.compile(
            rf"(?:过滤掉?|剔除|排除|去掉|去除|filter\s+out)\s*(?:所有)?\s*"
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:为|等于|==|=)\s*"
            rf"(?P<literal>{_REQUEST_LITERAL_REF})",
            re.IGNORECASE,
        ),
        "FORBID",
    ),
    (
        re.compile(
            rf"(?:只保留|仅保留|只留)\s*(?:所有)?\s*"
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:为|等于|==|=)\s*"
            rf"(?P<literal>{_REQUEST_LITERAL_REF})",
            re.IGNORECASE,
        ),
        "REQUIRE",
    ),
    (
        re.compile(
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:不能|不得|禁止|不可)\s*(?:为|是)?\s*负",
            re.IGNORECASE,
        ),
        "NON_NEGATIVE",
    ),
    (
        re.compile(
            rf"(?:过滤掉?|剔除|排除|去掉|去除)\s*(?:所有)?\s*负(?:数)?\s*(?:的)?\s*"
            rf"(?P<column>{_REQUEST_COLUMN_REF})",
            re.IGNORECASE,
        ),
        "NON_NEGATIVE",
    ),
    (
        re.compile(
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:不能|不得|不可|禁止)\s*(?:为)?\s*空",
            re.IGNORECASE,
        ),
        "NOT_NULL",
    ),
)

#: 推导规则的错误码后缀与中文说明。
_DERIVED_RULE_META: Final[dict[str, tuple[str, str]]] = {
    "FORBID": ("INVALID_VALUE", "不得等于需求中明确排除的取值"),
    "REQUIRE": ("UNEXPECTED_VALUE", "只允许等于需求中明确要求的取值"),
    "NON_NEGATIVE": ("NEGATIVE", "不得为负数"),
    "NOT_NULL": ("NULL", "不得为空"),
}
_TARGET_ALIASES: Final[dict[str, tuple[str, ...]]] = {
    "user_name": ("full_name", "name", "username", "customer_name", "user_name"),
    "customer_name": ("full_name", "name", "customer_name", "user_name"),
    "user_id": ("user_id", "id"),
    # 日志类目标表的代理主键命名（log_id / event_id / record_id ← 源端自增 id）
    "log_id": ("log_id", "id"),
    "event_id": ("event_id", "id"),
    "record_id": ("record_id", "id"),
    "phone": ("phone", "mobile", "phone_number", "mobile_number"),
    "email": ("email", "email_address", "mail"),
    "order_amount": ("order_amount", "amount", "total_amount", "price"),
    "amount": ("amount", "order_amount", "total_amount", "price"),
    "created_at": ("created_at", "create_time", "created_time", "ts"),
    "updated_at": ("updated_at", "update_time", "updated_time", "modified_at"),
}
_TYPE_FAMILY_MAP: Final[dict[str, str]] = {
    **{
        name: "TEXT"
        for name in (
            "varchar",
            "char",
            "nchar",
            "nvarchar",
            "text",
            "tinytext",
            "mediumtext",
            "longtext",
            "string",
            "uuid",
            "citext",
            "enum",
        )
    },
    **{
        name: "INTEGER"
        for name in (
            "tinyint",
            "smallint",
            "int",
            "int2",
            "int4",
            "int8",
            "integer",
            "bigint",
            "serial",
            "bigserial",
            "smallserial",
            "uint8",
            "uint16",
            "uint32",
            "uint64",
        )
    },
    **{name: "DECIMAL" for name in ("decimal", "numeric", "number", "money", "dec", "fixed")},
    **{name: "FLOAT" for name in ("float", "double", "real", "double precision")},
    **{name: "BOOLEAN" for name in ("bool", "boolean", "logical", "bit")},
    **{
        name: "TEMPORAL"
        for name in (
            "date",
            "datetime",
            "datetime2",
            "datetime64",
            "timestamp",
            "timestamptz",
            "timestamp with time zone",
            "timestamp without time zone",
            "time",
            "time with time zone",
            "time without time zone",
        )
    },
    **{name: "BINARY" for name in ("blob", "binary", "varbinary", "bytea", "raw", "clob")},
    **{name: "JSON" for name in ("json", "jsonb")},
}

#: PII 类型 → 脱敏策略（与 ``EtlPlan`` 的 ``pii_transform`` 字面量保持一致）。
PII_TRANSFORM_BY_TYPE: Final[dict[str, str]] = {
    "PHONE": "MASK_PHONE",
    "MOBILE": "MASK_PHONE",
    "ID_CARD": "MASK_ID_CARD",
    "EMAIL": "MASK_EMAIL",
    "PERSON_NAME": "MASK_NAME",
    "NAME": "MASK_NAME",
}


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


class SynthesisError(RuntimeError):
    """确定性合成失败（例如无法推导 Join 或字段映射）。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# 配置与客户端
# ---------------------------------------------------------------------------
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

        与 ``from_environment`` 的差异：直接读取 ``Settings`` 字段（因此
        ``backend/.env`` 中的 ``ETL_LLM_*`` 会生效），并把 ``SecretStr`` 解包为
        内存字符串——解包结果只存在于本对象与 HTTP 客户端内存中，绝不写日志。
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
        return cls(
            provider=provider,  # type: ignore[arg-type]
            api_key=api_key or None,
            base_url=(base_url or _DEFAULT_BASE_URLS.get(provider, "")).rstrip("/"),
            model=model or _DEFAULT_MODELS.get(provider, ""),
            timeout_seconds=float(timeout_value) if timeout_value is not None else 30.0,
            max_output_tokens=int(tokens_value) if tokens_value is not None else 4096,
            temperature=float(temperature_value) if temperature_value is not None else 0.0,
        )

    @classmethod
    def from_environment(cls) -> LlmProviderConfig:
        """从 ``ETL_LLM_*`` 环境变量构造配置（不读取任何明文凭据到日志）。

        保留该入口用于脚本/工具与向后兼容；应用运行时请使用 ``from_settings``
        以便 ``backend/.env`` 生效。
        """
        provider = (os.environ.get("ETL_LLM_PROVIDER") or "DETERMINISTIC").strip().upper()
        api_key = (os.environ.get("ETL_LLM_API_KEY") or "").strip() or None
        base_url = (os.environ.get("ETL_LLM_BASE_URL") or "").strip()
        model = (os.environ.get("ETL_LLM_MODEL") or "").strip()
        default_base = _DEFAULT_BASE_URLS.get(provider, "")
        default_model = _DEFAULT_MODELS.get(provider, "")
        timeout_raw = (os.environ.get("ETL_LLM_TIMEOUT_SECONDS") or "").strip()
        tokens_raw = (os.environ.get("ETL_LLM_MAX_OUTPUT_TOKENS") or "").strip()
        temperature_raw = (os.environ.get("ETL_LLM_TEMPERATURE") or "").strip()
        try:
            timeout_seconds = float(timeout_raw) if timeout_raw else 30.0
        except ValueError as exc:
            raise LlmConfigurationError(
                "LLM_TIMEOUT_INVALID",
                "ETL_LLM_TIMEOUT_SECONDS 不是合法数字",
            ) from exc
        try:
            max_output_tokens = int(tokens_raw) if tokens_raw else 4096
        except ValueError as exc:
            raise LlmConfigurationError(
                "LLM_MAX_TOKENS_INVALID",
                "ETL_LLM_MAX_OUTPUT_TOKENS 不是合法整数",
            ) from exc
        try:
            temperature = float(temperature_raw) if temperature_raw else 0.0
        except ValueError as exc:
            raise LlmConfigurationError(
                "LLM_TEMPERATURE_INVALID",
                "ETL_LLM_TEMPERATURE 不是合法数字",
            ) from exc
        return cls(
            provider=provider,  # type: ignore[arg-type]
            api_key=api_key,
            base_url=(base_url or default_base).rstrip("/"),
            model=model or default_model,
            timeout_seconds=timeout_seconds,
            max_output_tokens=max_output_tokens,
            temperature=temperature,
        )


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


class OpenAICompatibleClient:
    """OpenAI Chat Completions 兼容客户端（含 OpenAI / DeepSeek / 自建兼容网关）。"""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        model: str,
        timeout_seconds: float = 30.0,
        max_output_tokens: int = 4096,
        temperature: float = 0.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key.strip():
            raise LlmConfigurationError("LLM_API_KEY_MISSING", "OpenAI 兼容客户端缺少 API Key")
        if not base_url.strip():
            raise LlmConfigurationError("LLM_BASE_URL_MISSING", "OpenAI 兼容客户端缺少 base_url")
        if not model.strip():
            raise LlmConfigurationError("LLM_MODEL_MISSING", "OpenAI 兼容客户端缺少 model")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._max_output_tokens = max_output_tokens
        self._temperature = temperature
        self._client = client or httpx.AsyncClient(timeout=timeout_seconds)
        self._owns_client = client is None

    @classmethod
    def from_config(
        cls,
        config: LlmProviderConfig,
        *,
        client: httpx.AsyncClient | None = None,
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
            client=client,
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(provider=openai-compatible, "
            f"base_url={self._base_url!r}, model={self._model!r})"
        )

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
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
        try:
            response = await self._client.post(
                f"{self._base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
        except httpx.HTTPError as exc:
            raise LlmProviderError(
                "LLM_TRANSPORT_ERROR",
                f"调用模型服务失败：{type(exc).__name__}",
            ) from exc
        if response.status_code >= 400:
            raise LlmProviderError(
                "LLM_HTTP_ERROR",
                f"模型服务返回 HTTP {response.status_code}",
                status_code=response.status_code,
            )
        try:
            body = response.json()
            content = body["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LlmOutputError(
                "LLM_INVALID_RESPONSE_ENVELOPE",
                "模型服务响应缺少 choices[0].message.content",
            ) from exc
        return _extract_json_object(content)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


class AnthropicClient:
    """Anthropic Messages API 客户端。"""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        model: str,
        timeout_seconds: float = 30.0,
        max_output_tokens: int = 4096,
        temperature: float = 0.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key.strip():
            raise LlmConfigurationError("LLM_API_KEY_MISSING", "Anthropic 客户端缺少 API Key")
        if not base_url.strip():
            raise LlmConfigurationError("LLM_BASE_URL_MISSING", "Anthropic 客户端缺少 base_url")
        if not model.strip():
            raise LlmConfigurationError("LLM_MODEL_MISSING", "Anthropic 客户端缺少 model")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._max_output_tokens = max_output_tokens
        self._temperature = temperature
        self._client = client or httpx.AsyncClient(timeout=timeout_seconds)
        self._owns_client = client is None

    @classmethod
    def from_config(
        cls,
        config: LlmProviderConfig,
        *,
        client: httpx.AsyncClient | None = None,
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
            client=client,
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(provider=anthropic, "
            f"base_url={self._base_url!r}, model={self._model!r})"
        )

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = {
            "model": self._model,
            "max_tokens": self._max_output_tokens,
            "temperature": self._temperature,
            "system": f"{system_prompt}\n\n{_schema_prompt(schema)}",
            "messages": [{"role": "user", "content": user_prompt}],
        }
        try:
            response = await self._client.post(
                f"{self._base_url}/v1/messages",
                headers={
                    "x-api-key": self._api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
        except httpx.HTTPError as exc:
            raise LlmProviderError(
                "LLM_TRANSPORT_ERROR",
                f"调用模型服务失败：{type(exc).__name__}",
            ) from exc
        if response.status_code >= 400:
            raise LlmProviderError(
                "LLM_HTTP_ERROR",
                f"模型服务返回 HTTP {response.status_code}",
                status_code=response.status_code,
            )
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
        return _extract_json_object(text)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


def create_structured_llm_client(
    config: LlmProviderConfig | None = None,
    *,
    client: httpx.AsyncClient | None = None,
) -> StructuredLlmClient | None:
    """按配置构造客户端；``DETERMINISTIC`` 返回 ``None`` 触发离线规则引擎。"""
    resolved = config or LlmProviderConfig.from_environment()
    if resolved.provider == "DETERMINISTIC":
        return None
    if resolved.provider == "ANTHROPIC":
        return AnthropicClient.from_config(resolved, client=client)
    return OpenAICompatibleClient.from_config(resolved, client=client)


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
    ) -> None:
        normalized: dict[SpecialistRole, StructuredLlmClient] = {}
        for role, client in (clients or {}).items():
            if client is None:
                continue
            resolved_role = role if isinstance(role, SpecialistRole) else SpecialistRole(str(role))
            normalized[resolved_role] = client
        self._clients = normalized
        self._default_client = default_client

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
        if first_exc is not None:
            raise first_exc


def create_llm_router_from_settings(
    settings: Any,
    *,
    client: httpx.AsyncClient | None = None,
) -> LlmRouter:
    """从 ``Settings`` 构造按角色复用的 ``LlmRouter``。

    - ``DETERMINISTIC`` 模式返回空路由（全部角色返回 ``None``）；
    - 非 ``DETERMINISTIC`` 模式配置非法或缺 Key 抛 ``LlmConfigurationError``；
    - 多个角色解析到同一模型名时复用同一 ``StructuredLlmClient`` 实例。
    """
    base_config = LlmProviderConfig.from_settings(settings)
    if base_config.provider == "DETERMINISTIC":
        return LlmRouter()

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
            )
            created = create_structured_llm_client(role_config, client=client)
            if created is not None:
                clients_by_model[model_name] = created
                shared_client = created
        if shared_client is not None:
            role_clients[role] = shared_client

    return LlmRouter(
        role_clients,
        default_client=role_clients.get(SpecialistRole.PLAN_SYNTHESIS),
    )


# ---------------------------------------------------------------------------
# 只读元数据快照视图
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ProfileColumn:
    name: str
    data_type: str
    nullable: bool = True
    is_primary_key: bool = False

    @property
    def family(self) -> str:
        return _type_family(self.data_type)


@dataclass(frozen=True, slots=True)
class ProfileTable:
    table_name: str
    columns: tuple[ProfileColumn, ...]
    primary_keys: tuple[str, ...]
    pii_columns: Mapping[str, str]
    approx_row_count: int | None = None

    @property
    def basename(self) -> str:
        return self.table_name.rsplit(".", 1)[-1]

    def column(self, name: str) -> ProfileColumn | None:
        lowered = name.strip().lower()
        for column in self.columns:
            if column.name.lower() == lowered:
                return column
        return None

    def column_names(self) -> tuple[str, ...]:
        return tuple(column.name for column in self.columns)


def build_profile_table(snapshot: Mapping[str, Any]) -> ProfileTable:
    """把状态里的元数据快照（纯字典）解析为只读视图；非法快照立即抛出。"""
    if not isinstance(snapshot, Mapping):
        raise ValueError("元数据快照必须是对象")
    table_name = snapshot.get("table_name")
    if not isinstance(table_name, str) or not table_name.strip():
        raise ValueError("元数据快照缺少 table_name")
    raw_columns = snapshot.get("columns")
    if not isinstance(raw_columns, Sequence) or isinstance(raw_columns, (str, bytes)):
        raise ValueError(f"元数据快照 {table_name} 缺少 columns")

    columns: list[ProfileColumn] = []
    for raw_column in raw_columns:
        if not isinstance(raw_column, Mapping):
            raise ValueError(f"元数据快照 {table_name} 的列定义必须是对象")
        name = raw_column.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"元数据快照 {table_name} 存在无名列")
        data_type = raw_column.get("data_type")
        columns.append(
            ProfileColumn(
                name=name.strip(),
                data_type=data_type.strip() if isinstance(data_type, str) else "",
                nullable=bool(raw_column.get("nullable", True)),
                is_primary_key=bool(raw_column.get("is_primary_key", False)),
            )
        )
    if not columns:
        raise ValueError(f"元数据快照 {table_name} 的 columns 不得为空")

    raw_primary_keys = snapshot.get("primary_keys")
    primary_keys: list[str] = []
    if isinstance(raw_primary_keys, Sequence) and not isinstance(raw_primary_keys, (str, bytes)):
        primary_keys = [
            item.strip() for item in raw_primary_keys if isinstance(item, str) and item.strip()
        ]

    raw_pii = snapshot.get("detected_pii_columns")
    if not isinstance(raw_pii, Sequence) or isinstance(raw_pii, (str, bytes)):
        raw_pii = snapshot.get("pii_columns")
    pii_columns: dict[str, str] = {}
    if isinstance(raw_pii, Sequence) and not isinstance(raw_pii, (str, bytes)):
        for entry in raw_pii:
            if not isinstance(entry, Mapping):
                continue
            column_name = entry.get("column_name")
            if not isinstance(column_name, str) or not column_name.strip():
                continue
            pii_type = entry.get("pii_type")
            pii_columns[column_name.strip().lower()] = (
                pii_type if isinstance(pii_type, str) and pii_type else "UNKNOWN"
            )

    approx_row_count = snapshot.get("approx_row_count")
    if not isinstance(approx_row_count, int) or isinstance(approx_row_count, bool):
        approx_row_count = None

    return ProfileTable(
        table_name=table_name.strip(),
        columns=tuple(columns),
        primary_keys=tuple(primary_keys),
        pii_columns=pii_columns,
        approx_row_count=approx_row_count,
    )


def build_profile_tables(snapshots: Sequence[Mapping[str, Any]] | None) -> tuple[ProfileTable, ...]:
    return tuple(build_profile_table(snapshot) for snapshot in (snapshots or []))


def _type_family(raw_type: str) -> str:
    normalized = re.sub(r"\s+", " ", raw_type.strip().lower())
    if not normalized:
        return ""
    normalized = re.sub(r"\(.*\)$", "", normalized).strip()
    normalized = re.sub(r"^nullable\((.*)\)$", r"\1", normalized)
    return _TYPE_FAMILY_MAP.get(normalized, "OTHER")


def _is_numeric_family(family: str) -> bool:
    return family in {"INTEGER", "DECIMAL", "FLOAT"}


def detect_dedup_intent(text: object) -> bool:
    """判断需求文本是否表达了去重 / 仅保留最新记录的意图。

    供意图解析（是否触发去重槽位）与确定性门禁（是否必须存在 dedup_strategy）共用，
    保证"用户说了要只留一条"与"制品必须真的去重"之间不存在静默缺口。
    """
    if not isinstance(text, str):
        return False
    return bool(DEDUP_INTENT_PATTERN.search(text))


def _json_value_kind(family: str) -> str:
    if _is_numeric_family(family):
        return "NUMBER"
    if family == "BOOLEAN":
        return "BOOLEAN"
    return "STRING"


def _singular(name: str) -> str:
    return name[:-1] if name.endswith("s") and len(name) > 1 else name


# ---------------------------------------------------------------------------
# Join 推导
# ---------------------------------------------------------------------------
def infer_join_clauses(
    profiles: Sequence[ProfileTable],
) -> list[dict[str, Any]]:
    """按输入顺序为后续表推导等值 Join；无法推导时返回空列表。"""
    if not profiles:
        return []
    introduced = [profiles[0]]
    clauses: list[dict[str, Any]] = []
    for profile in profiles[1:]:
        clause = _infer_single_join(profile, introduced)
        if clause is None:
            return []
        clauses.append(clause)
        introduced.append(profile)
    return clauses


def _infer_single_join(
    new_profile: ProfileTable,
    introduced: Sequence[ProfileTable],
) -> dict[str, Any] | None:
    new_basename = _singular(new_profile.basename.lower())

    # 1) 公共列同名等值 Join（排除两边恰好都是主键 id 的情况；时间戳列几乎从不作为
    #    Join 键，若在此处误匹配 updated_at/created_at 会生成笛卡尔积放大，必须跳过，
    #    交给下面更精确的外键规则处理）
    for previous in introduced:
        common = {column.name.lower() for column in new_profile.columns} & set(
            previous.column_names()
        )
        for candidate in sorted(common):
            if candidate == "id" or candidate in _TIMESTAMP_COLUMN_HINTS:
                continue
            left = previous.column(candidate)
            right = new_profile.column(candidate)
            if left is not None and right is not None:
                return _join_payload(previous, left.name, new_profile, right.name)

    # 2) 新表主键 id ← 前序表的 {表名}_id 外键
    new_primary = new_profile.primary_keys[0] if new_profile.primary_keys else None
    if new_primary:
        for previous in introduced:
            for pattern in (
                f"{new_basename}_id",
                f"{_singular(previous.basename.lower())}_id",
            ):
                left = previous.column(pattern)
                right = new_profile.column(new_primary)
                if left is not None and right is not None and pattern != new_primary.lower():
                    return _join_payload(previous, left.name, new_profile, right.name)

    # 3) 新表的 {前序表单数}_id 外键 ← 前序表主键
    for previous in introduced:
        previous_primary = previous.primary_keys[0] if previous.primary_keys else None
        if not previous_primary:
            continue
        for pattern in (
            f"{_singular(previous.basename.lower())}_id",
            f"{new_basename}_id",
        ):
            right = new_profile.column(pattern)
            left = previous.column(previous_primary)
            if right is not None and left is not None:
                return _join_payload(previous, left.name, new_profile, right.name)
    return None


def _join_payload(
    left_profile: ProfileTable,
    left_column: str,
    right_profile: ProfileTable,
    right_column: str,
) -> dict[str, Any]:
    return {
        "left_table": left_profile.table_name,
        "left_column": left_column,
        "right_table": right_profile.table_name,
        "right_column": right_column,
        "join_type": "INNER",
        "extra_predicates": [],
    }


# ---------------------------------------------------------------------------
# 确定性规则合成引擎
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class SynthesisRequest:
    user_request: str
    slots: Mapping[str, Any]
    source_profiles: tuple[ProfileTable, ...]
    target_profile: ProfileTable


@dataclass(frozen=True, slots=True)
class SynthesisResult:
    plan: dict[str, Any]
    quality_contract: dict[str, Any]
    supervision_contract: dict[str, Any]


class DeterministicSynthesizer:
    """规则驱动的确定性合成器：无 LLM、无网络、无随机数。"""

    def synthesize(self, request: SynthesisRequest) -> SynthesisResult:
        source_profiles = self._select_source_profiles(request)
        target = request.target_profile
        if not source_profiles:
            raise SynthesisError("NO_SOURCE_PROFILES", "至少需要一个源端元数据快照")

        mappings = self._build_mappings(source_profiles, target)
        mapped_targets = {mapping["target_column"] for mapping in mappings}
        if not mappings:
            raise SynthesisError(
                "NO_FIELD_MAPPING",
                "源表与目标表之间不存在可推导的字段映射",
            )
        missing_primary_keys = [
            key
            for key in target.primary_keys
            if key.lower() not in {m.lower() for m in mapped_targets}
        ]
        if missing_primary_keys:
            raise SynthesisError(
                "TARGET_PRIMARY_KEY_NOT_MAPPED",
                f"目标主键列无法从源表推导：{missing_primary_keys}",
            )

        join_conditions = request.slots.get("join_conditions") or infer_join_clauses(
            source_profiles
        )
        if len(source_profiles) > 1 and not join_conditions:
            raise SynthesisError(
                "JOIN_INFERENCE_FAILED",
                "多源表场景无法推导等值 Join 条件",
            )

        dedup_strategy = self._build_dedup(request, mappings)
        write_mode = str(request.slots.get("write_mode") or "SHADOW_ATOMIC_SWAP").upper()
        if write_mode not in {"SHADOW_ATOMIC_SWAP", "APPEND"}:
            raise SynthesisError("UNSUPPORTED_WRITE_MODE", f"不支持的写入模式：{write_mode}")

        target_table = target.table_name
        plan = {
            "source_tables": [profile.table_name for profile in source_profiles],
            "join_conditions": join_conditions,
            "dedup_strategy": dedup_strategy,
            "field_mappings": mappings,
            "target_table": target_table,
            "shadow_table": f"{target_table}__shadow",
            "error_table": f"{target_table}_err",
            "primary_keys": list(target.primary_keys),
            "write_mode": write_mode,
            "pii_waivers": [],
        }
        quality = self._build_quality_contract(
            source_profiles, target, mappings, request.user_request
        )
        supervision = self._build_supervision_contract(source_profiles, quality)
        return SynthesisResult(
            plan=plan,
            quality_contract=quality,
            supervision_contract=supervision,
        )

    # ------------------------------------------------------------- mappings
    @staticmethod
    def _select_source_profiles(request: SynthesisRequest) -> tuple[ProfileTable, ...]:
        raw_tables = request.slots.get("source_tables")
        if not raw_tables:
            return request.source_profiles
        names = [str(item).strip().lower() for item in raw_tables]
        selected: list[ProfileTable] = []
        for name in names:
            for profile in request.source_profiles:
                if (
                    profile.table_name.lower() == name or profile.basename.lower() == name
                ) and profile not in selected:
                    selected.append(profile)
                    break
        return tuple(selected) or request.source_profiles

    @staticmethod
    def _build_mappings(
        source_profiles: Sequence[ProfileTable],
        target: ProfileTable,
    ) -> list[dict[str, Any]]:
        mappings_by_target: dict[str, dict[str, Any]] = {}
        used: set[tuple[str, str]] = set()

        def assign(
            target_column: ProfileColumn, profile: ProfileTable, source_column: ProfileColumn
        ) -> None:
            key = (profile.table_name.lower(), source_column.name.lower())
            if key in used:
                return
            used.add(key)
            pii_type = profile.pii_columns.get(source_column.name.lower())
            mappings_by_target[target_column.name] = {
                "source_table": profile.table_name,
                "source_column": source_column.name,
                "target_column": target_column.name,
                "cast_to": None,
                "expression": None,
                "pii_transform": PII_TRANSFORM_BY_TYPE.get(pii_type or "", "NONE"),
                "json_value_kind": _json_value_kind(source_column.family),
            }

        # 第一轮：同名精确匹配，避免别名规则抢占正确列
        for target_column in target.columns:
            for profile in source_profiles:
                source_column = profile.column(target_column.name)
                if source_column is not None:
                    assign(target_column, profile, source_column)
                    break

        # 第二轮：语义别名匹配（例如 full_name -> user_name）
        for target_column in target.columns:
            if target_column.name in mappings_by_target:
                continue
            for alias in _TARGET_ALIASES.get(target_column.name.lower(), ()):
                assigned = False
                for profile in source_profiles:
                    source_column = profile.column(alias)
                    if source_column is None:
                        continue
                    before = len(mappings_by_target)
                    assign(target_column, profile, source_column)
                    if len(mappings_by_target) > before:
                        assigned = True
                        break
                if assigned:
                    break

        return [
            mappings_by_target[column.name]
            for column in target.columns
            if column.name in mappings_by_target
        ]

    # ---------------------------------------------------------------- dedup
    @staticmethod
    def _build_dedup(
        request: SynthesisRequest,
        mappings: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any] | None:
        dedup_required = len(request.source_profiles) > 1 or bool(
            request.slots.get("dedup_required")
        )
        if not dedup_required:
            return None
        mapped_targets = {str(mapping["target_column"]).lower() for mapping in mappings}
        raw_keys = request.slots.get("dedup_partition_keys") or list(
            request.target_profile.primary_keys
        )
        partition_keys = [str(key) for key in raw_keys if str(key).lower() in mapped_targets]
        order_column = request.slots.get("dedup_order_by_column")
        if not partition_keys or not isinstance(order_column, str) or not order_column.strip():
            return None
        if order_column.strip().lower() not in mapped_targets:
            return None
        direction = str(request.slots.get("dedup_order_direction") or "DESC").upper()
        if direction not in {"ASC", "DESC"}:
            direction = "DESC"
        return {
            "partition_keys": partition_keys,
            "order_by_column": order_column.strip(),
            "order_direction": direction,
        }

    # -------------------------------------------------------------- quality
    @staticmethod
    def _build_quality_contract(
        source_profiles: Sequence[ProfileTable],
        target: ProfileTable,
        mappings: Sequence[Mapping[str, Any]],
        user_request: str = "",
    ) -> dict[str, Any]:
        # 需求文本中显式声明的谓词优先（用户说了"过滤 X 为 Y"就必须真的分流），
        # 其后追加 Schema 启发式规则（金额非负 / 非空）作为兜底默认值。
        rules: list[dict[str, Any]] = derive_quality_rules_from_request(
            user_request, mappings, target
        )
        seen: set[tuple[str, str]] = {
            (str(rule["column"]), str(rule["sql_predicate"])) for rule in rules
        }
        profiles_by_table = {profile.table_name: profile for profile in source_profiles}
        for mapping in mappings:
            target_column = target.column(str(mapping["target_column"]))
            source_profile = profiles_by_table.get(str(mapping["source_table"]))
            source_column = (
                source_profile.column(str(mapping["source_column"]))
                if source_profile is not None
                else None
            )
            if target_column is None:
                continue
            target_name = target_column.name
            lowered = target_name.lower()
            if any(hint in lowered for hint in _AMOUNT_COLUMN_HINTS):
                rule = _amount_rule(target_name)
                signature = (rule["column"], rule["sql_predicate"])
                if signature not in seen:
                    seen.add(signature)
                    rules.append(rule)
            if source_column is not None and not target_column.nullable and source_column.nullable:
                rule = _not_null_rule(target_name)
                signature = (rule["column"], rule["sql_predicate"])
                if signature not in seen:
                    seen.add(signature)
                    rules.append(rule)
            if len(rules) >= 8:
                break
        return {"rules": rules, "max_rejection_rate": 0.20}

    # ---------------------------------------------------------- supervision
    @staticmethod
    def _build_supervision_contract(
        source_profiles: Sequence[ProfileTable],
        quality_contract: Mapping[str, Any],
    ) -> dict[str, Any]:
        approx_rows = sum(profile.approx_row_count or 0 for profile in source_profiles)
        max_read_rows = max(1000, approx_rows * 10)
        max_write_bytes = max(1_048_576, max_read_rows * 1024)
        return {
            "max_read_rows": max_read_rows,
            "max_write_bytes": max_write_bytes,
            "max_execution_seconds": 600,
            "max_amplification_ratio": 1.2,
            "max_rejection_rate": float(quality_contract.get("max_rejection_rate", 0.20)),
        }


def _unquote_literal(raw: str) -> str:
    """去掉需求文本中值两端的引号（中英文引号均可）。"""
    text = raw.strip()
    if len(text) >= 2 and text[0] in "\"'“”‘’" and text[-1] in "\"'“”‘’":
        text = text[1:-1].strip()
    return text


def _comparison_literal(target: ProfileTable, column_name: str, value: str) -> str:
    """按目标列类型渲染字面量：数值列用裸数字，其余用转义后的 SQL 字符串。"""
    column = target.column(column_name)
    family = column.family if column is not None else "OTHER"
    if _is_numeric_family(family) and re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        return value
    return "'" + value.replace("'", "''") + "'"


def _predicate_parses(predicate: str) -> bool:
    """用 sqlglot 预校验谓词可解析，避免把不可编译片段写进制品。"""
    try:
        sqlglot.parse_one(
            f"SELECT 1 FROM __quality_probe WHERE {predicate}"  # noqa: S608 - 仅静态解析，绝不执行
        )
    except Exception:  # noqa: BLE001 —— 任何解析失败都视为不安全
        return False
    return True


def derive_quality_rules_from_request(
    user_request: str,
    mappings: Sequence[Mapping[str, Any]],
    target: ProfileTable,
) -> list[dict[str, Any]]:
    """从需求文本确定性推导质量规则（保守、可解释、绝不猜测）。

    仅处理同时满足三个条件的句子：

    1. 明确点名了**已映射的真实列**（源列或目标列，大小写不敏感）；
    2. 明确给出比较关系（``为/等于/==``）与字面量，或明确的否定语义（负数/空）；
    3. 生成的谓词能被 ``sqlglot`` 解析（否则放弃，交由门禁/PDP 处理）。

    因此"只保留 response_latency_ms 合法的记录"这类无法安全落成具体谓词的表述**不会**
    被臆测，避免把过滤语义编造成错误的质量规则。返回值保持确定性顺序（句式表顺序 +
    文本出现顺序），并已按 ``(column, sql_predicate)`` 去重。
    """
    request = user_request if isinstance(user_request, str) else ""
    if not request.strip() or not mappings:
        return []

    by_target: dict[str, str] = {}
    by_source: dict[str, str] = {}
    for mapping in mappings:
        target_column = str(mapping.get("target_column") or "").strip()
        source_column = str(mapping.get("source_column") or "").strip()
        if target_column:
            by_target.setdefault(target_column.lower(), target_column)
        if source_column and target_column:
            by_source.setdefault(source_column.lower(), target_column)

    def resolve(raw: str) -> str | None:
        key = raw.strip().strip("`").lower()
        if not key:
            return None
        return by_target.get(key) or by_source.get(key)

    rules: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for pattern, kind in _DERIVED_RULE_PATTERNS:
        for match in pattern.finditer(request):
            column = resolve(match.group("column") or "")
            if column is None:
                continue
            if kind in {"FORBID", "REQUIRE"}:
                value = _unquote_literal(match.group("literal") or "")
                if not value:
                    continue
                operator = "<>" if kind == "FORBID" else "="
                predicate = (
                    f"{column} {operator} {_comparison_literal(target, column, value)}"
                )
            elif kind == "NON_NEGATIVE":
                predicate = f"{column} >= 0"
            else:
                predicate = f"{column} IS NOT NULL"

            if not _predicate_parses(predicate):
                continue
            signature = (column, predicate)
            if signature in seen:
                continue
            seen.add(signature)
            suffix = re.sub(r"[^A-Za-z0-9_]", "_", column).upper()
            code_kind, description = _DERIVED_RULE_META[kind]
            rules.append(
                {
                    "rule_id": f"{code_kind}_{suffix}"[:64],
                    "column": column,
                    "sql_predicate": predicate,
                    "error_code": f"ERR_{suffix}_{code_kind}"[:64],
                    "description": f"{column} {description}（由需求文本确定性推导）",
                }
            )
            if len(rules) >= 8:
                return rules
    return rules


def _amount_rule(target_column: str) -> dict[str, Any]:
    suffix = re.sub(r"[^A-Za-z0-9_]", "_", target_column).upper()
    return {
        "rule_id": f"NEGATIVE_{suffix}"[:64],
        "column": target_column,
        "sql_predicate": f"{target_column} >= 0",
        "error_code": f"ERR_NEGATIVE_{suffix}"[:64],
        "description": f"{target_column} 不得为负数",
    }


def _not_null_rule(target_column: str) -> dict[str, Any]:
    suffix = re.sub(r"[^A-Za-z0-9_]", "_", target_column).upper()
    return {
        "rule_id": f"NULL_{suffix}"[:64],
        "column": target_column,
        "sql_predicate": f"{target_column} IS NOT NULL",
        "error_code": f"ERR_NULL_{suffix}"[:64],
        "description": f"{target_column} 为目标表非空列，必须存在有效值",
    }


def select_order_column(target: ProfileTable, mappings: Sequence[Mapping[str, Any]]) -> str | None:
    """为自动修复选择确定性去重排序键：优先时间戳列，其次主键。"""
    mapped = {str(mapping["target_column"]).lower() for mapping in mappings}
    for hint in _TIMESTAMP_COLUMN_HINTS:
        if hint in mapped:
            return hint
    for primary_key in target.primary_keys:
        if primary_key.lower() in mapped:
            return primary_key
    return next(iter(sorted(mapped)), None)
