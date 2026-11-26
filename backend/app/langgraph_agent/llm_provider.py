"""LLM 多模型适配层与确定性规则合成引擎（向后兼容 re-export 门面）。

内部实现已拆分为：

- :mod:`app.langgraph_agent.llm_client`：OpenAI / Anthropic HTTP 客户端与 ``LlmRouter``；
- :mod:`app.langgraph_agent.deterministic_synthesizer`：确定性规则合成器、Join 推导与质量规则推导。

本模块仅保留完整向后兼容导出，确保 ``nodes/``、``specialists/``、``supervision/`` 与测试零改动导入。
"""

from __future__ import annotations

from app.langgraph_agent.deterministic_synthesizer import (
    PII_TRANSFORM_BY_TYPE,
    DeterministicSynthesizer,
    ProfileColumn,
    ProfileTable,
    SynthesisError,
    SynthesisRequest,
    SynthesisResult,
    build_profile_table,
    build_profile_tables,
    derive_quality_rules_from_request,
    detect_dedup_intent,
    infer_join_clauses,
    select_order_column,
)
from app.langgraph_agent.llm_client import (
    RETRYABLE_HTTP_EXCEPTIONS,
    RETRYABLE_STATUS_CODES,
    AnthropicClient,
    LlmConfigurationError,
    LlmOutputError,
    LlmProviderConfig,
    LlmProviderError,
    LlmRouter,
    LlmTokenUsage,
    OpenAICompatibleClient,
    SpecialistRole,
    StructuredLlmClient,
    create_llm_client_from_settings,
    create_llm_router_from_settings,
    create_structured_llm_client,
)

__all__ = [
    "AnthropicClient",
    "DeterministicSynthesizer",
    "LlmConfigurationError",
    "LlmOutputError",
    "LlmProviderConfig",
    "LlmProviderError",
    "LlmRouter",
    "LlmTokenUsage",
    "OpenAICompatibleClient",
    "PII_TRANSFORM_BY_TYPE",
    "ProfileColumn",
    "ProfileTable",
    "RETRYABLE_HTTP_EXCEPTIONS",
    "RETRYABLE_STATUS_CODES",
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
