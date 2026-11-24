"""Studio 实时事件总线：Redis Stream + SSE 编码。

设计要点：

- 每个 Pipeline 一条 Redis Stream：``etl:studio:{pipeline_id}:events``，
  ``MAXLEN ~ 500``，天然支持 ``Last-Event-ID`` 断线续传；
- Redis 不可用时退化为**进程内环形缓冲**（单实例降级），保证 Studio 仍能流式
  展示节点状态；跨进程回放能力仅在 Redis 可用时生效；
- **零泄漏红线**：事件载荷在入队前统一脱敏——丢弃 secret / password / token /
  credential 等字段，抹掉 HOCON 明文口令赋值，并截断超长字符串（绝不携带原始
  数据样本）。

事件字段（与交接文档一致）：
``event_id``、``type``、``node``、``status``、``payload``、``timestamp``。
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections import deque
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final, Protocol

__all__ = [
    "DEFAULT_EVENT_MAXLEN",
    "STUDIO_EVENT_TYPES",
    "InMemoryStudioEventBus",
    "StudioEventBus",
    "format_sse_event",
    "sanitize_event_payload",
    "service_stage_for_node",
    "studio_events_key",
]

logger = logging.getLogger(__name__)

DEFAULT_EVENT_MAXLEN: Final[int] = 500

STUDIO_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {
        "node.started",
        "node.completed",
        "clarification",
        "gate.completed",
        "artifact.ready",
        "run.completed",
        "run.failed",
    }
)

#: LangGraph 节点名 -> 前端 stage key（``studioStore.stageStates``）。
_NODE_STAGE: Final[dict[str, str]] = {
    "intent_recall": "intent",
    "intent_recall_node": "intent",
    "intent_parser": "intent",
    "intent_parser_node": "intent",
    "plan_generator": "generate",
    "plan_generator_node": "generate",
    "deterministic_gate": "gate",
    "deterministic_gate_node": "gate",
    "auto_repair": "repair",
    "auto_repair_node": "repair",
    "human_review": "gate",
    "human_review_node": "gate",
}

_SECRET_KEY_PATTERN = re.compile(
    r"(?i)(raw_secret|secret|password|passwd|credential|api[_-]?key|private[_-]?key|token)"
)
#: HOCON / SQL 中形如 ``password = "明文"`` 的赋值（保留 ``${SECRET_*}`` 占位符）。
_PLAINTEXT_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|secret|token)\s*[=:]\s*"
    r"(?![\"']?\$\{SECRET_)(\"[^\"\n]*\"|'[^'\n]*'|[^\s,;}\"'{\n]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}")
_MAX_PAYLOAD_STRING = 4000

_MEMORY_STREAMS: dict[str, deque[dict[str, Any]]] = {}
_MEMORY_SEQUENCE = 0


def studio_events_key(pipeline_id: Any) -> str:
    """Pipeline 事件 Stream 键。"""
    return f"etl:studio:{pipeline_id}:events"


def service_stage_for_node(node: str) -> str:
    """把 LangGraph 节点名映射为前端 stage key；未知节点原样返回。"""
    return _NODE_STAGE.get(node, node)


# ---------------------------------------------------------------------------
# 载荷脱敏
# ---------------------------------------------------------------------------
def _sanitize_text(value: str) -> str:
    sanitized = _PLAINTEXT_ASSIGNMENT.sub(r'\1 = "${REDACTED}"', value)
    sanitized = _BEARER_PATTERN.sub("Bearer <redacted>", sanitized)
    if len(sanitized) > _MAX_PAYLOAD_STRING:
        sanitized = sanitized[:_MAX_PAYLOAD_STRING] + "…[truncated]"
    return sanitized


def sanitize_event_payload(value: Any) -> Any:
    """递归脱敏事件载荷：删除凭据字段、抹掉明文口令、截断超长字符串。"""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _SECRET_KEY_PATTERN.search(name):
                continue
            sanitized[name] = sanitize_event_payload(item)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [sanitize_event_payload(item) for item in value]
    if isinstance(value, str):
        return _sanitize_text(value)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return _sanitize_text(str(value))


def _iso_now() -> str:
    return (
        datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )


def _memory_event_id() -> str:
    global _MEMORY_SEQUENCE
    _MEMORY_SEQUENCE += 1
    return f"{int(time.time() * 1000)}-{_MEMORY_SEQUENCE}"


def _event_order(event_id: str) -> tuple[int, int]:
    try:
        milliseconds, sequence = event_id.split("-", 1)
        return int(milliseconds), int(sequence)
    except (AttributeError, ValueError):
        return 0, 0


# ---------------------------------------------------------------------------
# 端口与实现
# ---------------------------------------------------------------------------
class StudioEventBus(Protocol):
    """Studio 事件发布 / 回放端口。"""

    async def publish(
        self,
        pipeline_id: Any,
        event_type: str,
        *,
        node: str | None = None,
        status: str = "",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    async def read(
        self,
        pipeline_id: Any,
        last_event_id: str | None = None,
        *,
        block_ms: int = 0,
        count: int = 100,
    ) -> list[dict[str, Any]]: ...


class InMemoryStudioEventBus:
    """Redis 不可用时的单进程降级实现（模块级共享环形缓冲）。"""

    def __init__(self, maxlen: int = DEFAULT_EVENT_MAXLEN) -> None:
        self._maxlen = maxlen

    def _stream(self, pipeline_id: Any) -> deque[dict[str, Any]]:
        key = str(pipeline_id)
        stream = _MEMORY_STREAMS.get(key)
        if stream is None:
            stream = deque(maxlen=self._maxlen)
            _MEMORY_STREAMS[key] = stream
        return stream

    async def publish(
        self,
        pipeline_id: Any,
        event_type: str,
        *,
        node: str | None = None,
        status: str = "",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        event = {
            "event_id": _memory_event_id(),
            "type": event_type,
            "node": node or "",
            "status": status,
            "payload": sanitize_event_payload(dict(payload or {})),
            "timestamp": _iso_now(),
        }
        self._stream(pipeline_id).append(event)
        return event

    async def read(
        self,
        pipeline_id: Any,
        last_event_id: str | None = None,
        *,
        block_ms: int = 0,
        count: int = 100,
    ) -> list[dict[str, Any]]:
        del block_ms  # 内存实现不阻塞；由调用方控制心跳节奏
        stream = self._stream(pipeline_id)
        if last_event_id:
            threshold = _event_order(last_event_id)
            events = [
                event for event in stream if _event_order(event["event_id"]) > threshold
            ]
        else:
            events = list(stream)
        return events[:count]


class RedisStreamStudioEventBus:
    """生产实现：Redis Stream（``XADD`` / ``XREAD``）。"""

    def __init__(
        self,
        redis: Any | None,
        *,
        maxlen: int = DEFAULT_EVENT_MAXLEN,
    ) -> None:
        self._redis = redis
        self._maxlen = maxlen
        self._memory = InMemoryStudioEventBus(maxlen=maxlen)

    @property
    def redis_available(self) -> bool:
        return self._redis is not None

    async def publish(
        self,
        pipeline_id: Any,
        event_type: str,
        *,
        node: str | None = None,
        status: str = "",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        event = {
            "event_id": "",
            "type": event_type,
            "node": node or "",
            "status": status,
            "payload": sanitize_event_payload(dict(payload or {})),
            "timestamp": _iso_now(),
        }
        if self._redis is None:
            return await self._memory.publish(
                pipeline_id,
                event_type,
                node=node,
                status=status,
                payload=payload,
            )
        fields = {
            "type": event["type"],
            "node": event["node"],
            "status": event["status"],
            "payload": json.dumps(event["payload"], ensure_ascii=False, sort_keys=True),
            "timestamp": event["timestamp"],
        }
        try:
            event_id = await self._redis.xadd(
                studio_events_key(pipeline_id),
                fields,
                maxlen=self._maxlen,
                approximate=True,
            )
        except Exception as exc:  # noqa: BLE001 —— Redis 故障降级为进程内缓冲
            logger.warning("studio_event_bus_publish_degraded error=%s", type(exc).__name__)
            return await self._memory.publish(
                pipeline_id,
                event_type,
                node=node,
                status=status,
                payload=payload,
            )
        event["event_id"] = str(event_id)
        return event

    async def read(
        self,
        pipeline_id: Any,
        last_event_id: str | None = None,
        *,
        block_ms: int = 0,
        count: int = 100,
    ) -> list[dict[str, Any]]:
        if self._redis is None:
            events = await self._memory.read(
                pipeline_id,
                last_event_id,
                block_ms=block_ms,
                count=count,
            )
            if not events and block_ms > 0:
                await asyncio.sleep(min(block_ms, 1000) / 1000)
                events = await self._memory.read(
                    pipeline_id,
                    last_event_id,
                    count=count,
                )
            return events
        start = last_event_id or "0-0"
        try:
            response = await self._redis.xread(
                {studio_events_key(pipeline_id): start},
                count=count,
                block=block_ms or None,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("studio_event_bus_read_degraded error=%s", type(exc).__name__)
            return await self._memory.read(
                pipeline_id,
                last_event_id,
                block_ms=0,
                count=count,
            )
        events: list[dict[str, Any]] = []
        for _stream_name, entries in response or []:
            for event_id, fields in entries:
                payload_raw = fields.get("payload") or "{}"
                try:
                    payload = json.loads(payload_raw)
                except (TypeError, ValueError):
                    payload = {}
                events.append(
                    {
                        "event_id": str(event_id),
                        "type": str(fields.get("type") or ""),
                        "node": str(fields.get("node") or ""),
                        "status": str(fields.get("status") or ""),
                        "payload": payload if isinstance(payload, dict) else {},
                        "timestamp": str(fields.get("timestamp") or ""),
                    }
                )
        return events


def format_sse_event(event: Mapping[str, Any]) -> str:
    """把事件编码为 SSE 帧（``id`` + ``event`` + ``data``）。"""
    data = json.dumps(dict(event), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return (
        f"id: {event.get('event_id', '')}\n"
        f"event: {event.get('type', 'message')}\n"
        f"data: {data}\n\n"
    )
