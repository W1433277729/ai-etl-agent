"""轻量可观测性：链路 ContextVar、低基数 Prometheus 指标与可选 OpenTelemetry Hook。

安全与基数约束：
- 严禁将 ``tenant_id``、``user_id``、``pipeline_id`` 等高基数字段放入 Prometheus 标签；
- 任何日志或指标均禁止包含 API Key、数据库密码或 Prompt 明文；
- 指标打点异常会被静默吸收，绝不阻断主业务链路。
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

__all__ = [
    "bind_observability_context",
    "etl_gate_validations_total",
    "etl_llm_guard_rejections_total",
    "etl_llm_request_duration_seconds",
    "etl_llm_requests_total",
    "etl_llm_retries_total",
    "etl_llm_tokens_total",
    "get_llm_role",
    "get_tenant_id",
    "get_trace_id",
    "llm_role_var",
    "record_gate_metrics",
    "record_llm_guard_rejection",
    "record_llm_metrics",
    "record_llm_retry",
    "render_prometheus_metrics",
    "tenant_id_var",
    "trace_id_var",
]

logger = logging.getLogger(__name__)

trace_id_var: ContextVar[str | None] = ContextVar("etl_trace_id", default=None)
tenant_id_var: ContextVar[str | None] = ContextVar("etl_tenant_id", default=None)
llm_role_var: ContextVar[str | None] = ContextVar("etl_llm_role", default=None)

etl_llm_requests_total = Counter(
    "etl_llm_requests_total",
    "Total number of LLM JSON completion requests",
    labelnames=("provider", "model", "role", "status"),
)
etl_llm_tokens_total = Counter(
    "etl_llm_tokens_total",
    "Total number of LLM tokens consumed",
    labelnames=("provider", "model", "role", "token_type"),
)
etl_llm_request_duration_seconds = Histogram(
    "etl_llm_request_duration_seconds",
    "Latency of LLM JSON completion requests in seconds",
    labelnames=("provider", "model", "role"),
    buckets=(0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0),
)
etl_llm_retries_total = Counter(
    "etl_llm_retries_total",
    "Total number of LLM HTTP retry attempts",
    labelnames=("provider", "model", "reason"),
)
etl_llm_guard_rejections_total = Counter(
    "etl_llm_guard_rejections_total",
    "Total number of tenant LLM guard rejections",
    labelnames=("reason",),
)
etl_gate_validations_total = Counter(
    "etl_gate_validations_total",
    "Total number of deterministic static gate validations",
    labelnames=("passed",),
)


def get_trace_id() -> str | None:
    """获取当前协程上下文中的 ``trace_id``。"""
    return trace_id_var.get()


def get_tenant_id() -> str | None:
    """获取当前协程上下文中的 ``tenant_id``。"""
    return tenant_id_var.get()


def get_llm_role() -> str | None:
    """获取当前协程上下文中的 ``llm_role``。"""
    return llm_role_var.get()


@contextmanager
def bind_observability_context(
    *,
    trace_id: str | None = None,
    tenant_id: str | None = None,
    llm_role: str | None = None,
) -> Iterator[None]:
    """绑定链路 ``trace_id`` / ``tenant_id`` / ``llm_role`` 到 ``ContextVar``，退出时安全复位。"""
    trace_token: Token[str | None] | None = None
    tenant_token: Token[str | None] | None = None
    role_token: Token[str | None] | None = None
    if trace_id is not None:
        trace_token = trace_id_var.set(str(trace_id))
    if tenant_id is not None:
        tenant_token = tenant_id_var.set(str(tenant_id))
    if llm_role is not None:
        role_token = llm_role_var.set(str(llm_role))
    try:
        yield
    finally:
        if role_token is not None:
            llm_role_var.reset(role_token)
        if tenant_token is not None:
            tenant_id_var.reset(tenant_token)
        if trace_token is not None:
            trace_id_var.reset(trace_token)


def record_llm_metrics(
    *,
    provider: str,
    model: str,
    role: str | None,
    status: str,
    duration_seconds: float,
    prompt_tokens: int | None = None,
    completion_tokens: int | None = None,
    cached_tokens: int | None = None,
) -> None:
    """安全记录 LLM 请求次数、耗时与 Token 消耗。"""
    resolved_role = role or "default"
    try:
        etl_llm_requests_total.labels(
            provider=provider,
            model=model,
            role=resolved_role,
            status=status,
        ).inc()
        etl_llm_request_duration_seconds.labels(
            provider=provider,
            model=model,
            role=resolved_role,
        ).observe(max(0.0, duration_seconds))
        for token_kind, count in (
            ("prompt", prompt_tokens),
            ("completion", completion_tokens),
            ("cached", cached_tokens),
        ):
            if count is not None and count > 0:
                etl_llm_tokens_total.labels(
                    provider=provider,
                    model=model,
                    role=resolved_role,
                    token_type=token_kind,
                ).inc(count)
    except Exception:  # noqa: BLE001
        return


def record_llm_retry(*, provider: str, model: str, reason: str) -> None:
    """安全记录一次 LLM HTTP 重试。"""
    try:
        etl_llm_retries_total.labels(provider=provider, model=model, reason=reason).inc()
    except Exception:  # noqa: BLE001
        return


def record_llm_guard_rejection(reason: str) -> None:
    """安全记录一次租户限流或预算超限拒绝。"""
    try:
        etl_llm_guard_rejections_total.labels(reason=reason).inc()
    except Exception:  # noqa: BLE001
        return


def record_gate_metrics(passed: bool) -> None:
    """安全记录一次确定性静态门禁结果。"""
    try:
        etl_gate_validations_total.labels(passed="true" if passed else "false").inc()
    except Exception:  # noqa: BLE001
        return


def render_prometheus_metrics() -> tuple[bytes, str]:
    """序列化当前进程 Prometheus 指标文本与 Content-Type。"""
    return generate_latest(), CONTENT_TYPE_LATEST
