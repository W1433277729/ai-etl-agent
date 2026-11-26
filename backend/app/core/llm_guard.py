"""基于 Redis 的按租户 LLM RPM 限流与每日 Token 预算降级守卫。"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any, Final

from app.core.observability import record_llm_guard_rejection
from app.core.redis_client import (
    create_ephemeral_redis_client,
    redis_client_from_url,
    redis_llm_daily_tokens_key,
    redis_llm_rpm_key,
)
from app.langgraph_agent.llm_client import LlmProviderError, LlmTokenUsage

__all__ = [
    "LlmBudgetExceededError",
    "LlmRateLimitError",
    "TenantLlmGuard",
]

logger = logging.getLogger(__name__)

_RPM_TTL_SECONDS = 120
_DAILY_TOKENS_TTL_SECONDS = 172_800
DEFAULT_BUDGET_WARN_RATIO: Final[float] = 0.8


class LlmRateLimitError(LlmProviderError):
    """租户触发每分钟 LLM 请求限流，上层捕获后自动降级为确定性引擎。"""

    def __init__(self, message: str = "租户 LLM 请求频率超限") -> None:
        super().__init__("LLM_TENANT_RATE_LIMITED", message, status_code=429)


class LlmBudgetExceededError(LlmProviderError):
    """租户每日 LLM Token 预算耗尽，上层捕获后自动降级为确定性引擎。"""

    def __init__(self, message: str = "租户每日 LLM Token 预算已超限") -> None:
        super().__init__("LLM_TENANT_BUDGET_EXCEEDED", message, status_code=429)


class TenantLlmGuard:
    """按租户维度的 RPM 限流与每日 Token 预算守卫（Redis 不可用时 fail-open 放行）。"""

    def __init__(
        self,
        *,
        redis_client: Any | None = None,
        enabled: bool = True,
        rpm_limit: int = 60,
        daily_token_limit: int = 500_000,
        budget_warn_ratio: float = DEFAULT_BUDGET_WARN_RATIO,
        owns_client: bool = False,
    ) -> None:
        self._redis = redis_client
        self._enabled = enabled
        self._rpm_limit = max(0, int(rpm_limit))
        self._daily_token_limit = max(0, int(daily_token_limit))
        self._budget_warn_ratio = float(budget_warn_ratio)
        self._owns_client = owns_client
        self._warned_fail_open = False

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        ephemeral: bool = False,
    ) -> TenantLlmGuard:
        """从 ``Settings`` 构造守卫；``ephemeral=True`` 适用于 Worker 短生命周期事件循环。"""
        rpm_limit = int(getattr(settings, "etl_llm_tenant_rpm_limit", 60))
        daily_token_limit = int(getattr(settings, "etl_llm_tenant_daily_token_limit", 500_000))
        enabled = rpm_limit > 0 or daily_token_limit > 0
        if not enabled:
            return cls(
                redis_client=None,
                enabled=False,
                rpm_limit=rpm_limit,
                daily_token_limit=daily_token_limit,
            )

        redis_url = str(getattr(settings, "redis_url", "") or "")
        client: Any | None = None
        owns_client = False
        if ephemeral:
            client = create_ephemeral_redis_client(redis_url)
            owns_client = client is not None
        else:
            try:
                client = redis_client_from_url(redis_url)
            except Exception as exc:  # noqa: BLE001
                logger.warning("llm_guard_redis_unavailable error=%s", type(exc).__name__)
                client = None

        return cls(
            redis_client=client,
            enabled=enabled,
            rpm_limit=rpm_limit,
            daily_token_limit=daily_token_limit,
            owns_client=owns_client,
        )

    def _log_fail_open_once(self, reason: str) -> None:
        if not self._warned_fail_open:
            self._warned_fail_open = True
            logger.warning("llm_guard_fail_open reason=%s", reason)

    async def check_before_call(
        self,
        tenant_id: str | None,
        *,
        role: str | None = None,
    ) -> None:
        """在发起 LLM HTTP 请求前执行 RPM 限流与每日预算预检。"""
        del role
        if not self._enabled or not tenant_id:
            return
        if self._redis is None:
            self._log_fail_open_once("redis_client_missing")
            return

        now = datetime.now(UTC)
        try:
            if self._rpm_limit > 0:
                rpm_key = redis_llm_rpm_key(tenant_id, now.strftime("%Y%m%d%H%M"))
                current_rpm = int(await self._redis.incr(rpm_key))
                if current_rpm == 1:
                    await self._redis.expire(rpm_key, _RPM_TTL_SECONDS)
                if current_rpm > self._rpm_limit:
                    record_llm_guard_rejection("rate_limited")
                    raise LlmRateLimitError()

            if self._daily_token_limit > 0:
                tokens_key = redis_llm_daily_tokens_key(tenant_id, now.strftime("%Y%m%d"))
                raw_used = await self._redis.get(tokens_key)
                used_tokens = int(raw_used) if raw_used is not None else 0
                if used_tokens >= self._daily_token_limit:
                    record_llm_guard_rejection("budget_exceeded")
                    raise LlmBudgetExceededError()
        except (LlmRateLimitError, LlmBudgetExceededError):
            raise
        except Exception as exc:  # noqa: BLE001
            self._log_fail_open_once(type(exc).__name__)

    async def record_usage(
        self,
        tenant_id: str | None,
        usage: LlmTokenUsage,
        *,
        role: str | None = None,
    ) -> None:
        """记录租户当日 Token 消耗并在首次跨过告警阈值时打结构化告警。"""
        if not self._enabled or not tenant_id or self._redis is None:
            return
        total = usage.total_tokens
        if total is None or total <= 0:
            return

        now = datetime.now(UTC)
        tokens_key = redis_llm_daily_tokens_key(tenant_id, now.strftime("%Y%m%d"))
        try:
            new_total = int(await self._redis.incrby(tokens_key, total))
            if new_total == total:
                await self._redis.expire(tokens_key, _DAILY_TOKENS_TTL_SECONDS)
            if self._daily_token_limit > 0:
                warn_threshold = self._daily_token_limit * self._budget_warn_ratio
                prev_total = new_total - total
                if prev_total < warn_threshold <= new_total:
                    logger.warning(
                        "llm_tenant_budget_warning tenant_id=%s role=%s "
                        "used_tokens=%d daily_limit=%d ratio=%.2f",
                        tenant_id,
                        role or "default",
                        new_total,
                        self._daily_token_limit,
                        new_total / self._daily_token_limit,
                    )
        except Exception as exc:  # noqa: BLE001
            self._log_fail_open_once(type(exc).__name__)

    async def aclose(self) -> None:
        """若守卫独占了短生命周期 Redis 客户端，关闭释放连接。"""
        if self._owns_client and self._redis is not None:
            close_fn = getattr(self._redis, "aclose", None) or getattr(self._redis, "close", None)
            if callable(close_fn):
                result = close_fn()
                if hasattr(result, "__await__"):
                    await result
