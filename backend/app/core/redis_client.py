"""Async Redis 连接池（Replay Guard / 实时指标 / 事件广播）。

职责边界（与 ``项目分析及任务.md`` 2.1 节目录树对齐）：

- 为 FastAPI 依赖注入提供**进程内复用**的 ``redis.asyncio.Redis`` 客户端；
- 为 Celery Worker 的实时指标旁路（``etl:run:{run_id}:metrics`` 与
  ``etl:run:{run_id}:series``）提供同一份连接工厂；
- **零明文红线**：``REDIS_PASSWORD`` 只存在于 ``settings.redis_url`` 中，
  本模块的任何日志、异常 detail 与返回值都绝不输出 URL 或密码原文。

失败关闭策略：客户端不可用（未安装 ``redis`` 包、URL 非法）时，
``get_redis_client`` 返回 ``None``，由 ``ReplayGuard`` 在业务端点内抛出结构化
503 ``REPLAY_GUARD_UNAVAILABLE``，绝不降级放行副作用操作。
"""

from __future__ import annotations

import logging
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, status

from app.core.config import Settings, get_settings

__all__ = [
    "REDIS_CLIENT_UNAVAILABLE",
    "REDIS_METRICS_SERIES_TTL_SECONDS",
    "clear_redis_client_cache",
    "create_ephemeral_redis_client",
    "get_redis_client",
    "redis_client_from_url",
    "redis_llm_daily_tokens_key",
    "redis_llm_rpm_key",
    "redis_metrics_series_key",
    "redis_metrics_snapshot_key",
    "validate_redis_url",
]

logger = logging.getLogger(__name__)

REDIS_CLIENT_UNAVAILABLE = "REDIS_CLIENT_UNAVAILABLE"

#: 实时指标 Hash / 序列在 Redis 中的存活时间（秒）；与 5 分钟 Capability TTL 解耦，
#: 保留 1 小时便于运行中心回看最近一次执行的吞吐曲线。
REDIS_METRICS_SERIES_TTL_SECONDS: int = 3600

_ALLOWED_REDIS_SCHEMES = frozenset({"redis", "rediss", "unix"})


# ---------------------------------------------------------------------------
# 连接工厂
# ---------------------------------------------------------------------------
def validate_redis_url(redis_url: str) -> str:
    """校验 Redis URL 结构并返回原值（绝不回显密码）。

    非法 URL（缺 scheme / 非 redis 协议 / 缺 host）立即抛 503
    ``REDIS_CLIENT_UNAVAILABLE``，避免把畸形 URL 传进驱动后产生含凭据的异常消息。
    """
    candidate = (redis_url or "").strip()
    if not candidate:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REDIS_CLIENT_UNAVAILABLE,
        )
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:  # pragma: no cover - urlsplit 极少对 str 失败
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REDIS_CLIENT_UNAVAILABLE,
        ) from exc
    if parsed.scheme not in _ALLOWED_REDIS_SCHEMES:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REDIS_CLIENT_UNAVAILABLE,
        )
    if parsed.scheme != "unix" and not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REDIS_CLIENT_UNAVAILABLE,
        )
    return candidate


@lru_cache(maxsize=4)
def _cached_redis_client_from_url(redis_url: str) -> Any:
    try:
        from redis.asyncio import Redis  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - 生产环境必然安装 redis
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REDIS_CLIENT_UNAVAILABLE,
        ) from exc
    try:
        return Redis.from_url(redis_url, decode_responses=True)
    except (ValueError, TypeError) as exc:
        # 驱动异常消息可能包含完整 URL（含密码），只暴露错误类型。
        logger.error("redis_client_init_failed error_type=%s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REDIS_CLIENT_UNAVAILABLE,
        ) from exc


def redis_client_from_url(redis_url: str) -> Any:
    """按 URL 构造（或复用）Async Redis 客户端。"""
    return _cached_redis_client_from_url(validate_redis_url(redis_url))


def create_ephemeral_redis_client(redis_url: str) -> Any | None:
    """构造非缓存的短生命周期 Async Redis 客户端（供 Worker 单次 ``asyncio.run`` 使用）。"""
    try:
        validated = validate_redis_url(redis_url)
    except HTTPException:
        return None
    try:
        from redis.asyncio import Redis  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        return Redis.from_url(validated, decode_responses=True)
    except (ValueError, TypeError) as exc:
        logger.error("ephemeral_redis_client_init_failed error_type=%s", type(exc).__name__)
        return None


def clear_redis_client_cache() -> None:
    """清空客户端缓存（测试与凭据轮转后重建连接池时使用）。"""
    _cached_redis_client_from_url.cache_clear()


def get_redis_client(settings: Settings = Depends(get_settings)) -> Any | None:
    """FastAPI 依赖：Async Redis 客户端；不可用时返回 ``None``（由调用方失败关闭）。"""
    try:
        return redis_client_from_url(settings.redis_url)
    except HTTPException as exc:
        logger.error("redis_client_unavailable error_code=%s", exc.detail)
        return None


# ---------------------------------------------------------------------------
# 键名（唯一来源，避免 API 与 Worker 各自硬编码拼接）
# ---------------------------------------------------------------------------
def redis_metrics_snapshot_key(run_id: Any) -> str:
    """实时指标最新快照 Hash：``etl:run:{run_id}:metrics``。"""
    return f"etl:run:{run_id}:metrics"


def redis_metrics_series_key(run_id: Any) -> str:
    """实时指标时间序列 List：``etl:run:{run_id}:series``。"""
    return f"etl:run:{run_id}:series"


def redis_llm_rpm_key(tenant_id: Any, minute_bucket: str) -> str:
    """租户每分钟 LLM 请求计数键：``etl:llm:rpm:{tenant_id}:{minute_bucket}``。"""
    return f"etl:llm:rpm:{tenant_id}:{minute_bucket}"


def redis_llm_daily_tokens_key(tenant_id: Any, utc_date: str) -> str:
    """租户每日 LLM Token 消耗累计键：``etl:llm:tokens:{tenant_id}:{utc_date}``。"""
    return f"etl:llm:tokens:{tenant_id}:{utc_date}"
