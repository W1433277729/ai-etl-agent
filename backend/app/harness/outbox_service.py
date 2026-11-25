"""Transactional Outbox：事件写入与 Relay 投递器。

红线要求（Agent.md 第 6 条）：Commit 阶段的状态更新、Capability 核销、
``ExecutionRun`` 创建、Outbox 事件写入与账本记账必须处于**同一个数据库事务**；
严禁先提交数据库再裸调 ``celery.send_task``。

本模块提供：

- ``OutboxService.enqueue``：在调用方事务内写入 ``PENDING`` 事件（不 commit）；
- ``OutboxService.relay_once``：受管 Relay——锁定 ``PENDING`` 事件、调用投递器、
  成功置 ``DISPATCHED``，失败按指数退避重试，超过上限置 ``FAILED_DEAD``；
- ``compute_retry_backoff_seconds``：确定性退避计算（便于审计）。
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from app.harness.capability_issuer import CAPABILITY_TOKEN_TTL_SECONDS
from app.harness.preparation_service import HarnessStore
from app.models.enums import OutboxStatusEnum
from app.models.harness import TransactionalOutbox

__all__ = [
    "DISPATCH_SEATUNNEL_JOB",
    "OUTBOX_AGGREGATE_EXECUTION_RUN",
    "OUTBOX_CAPABILITY_RETRY_HORIZON_SECONDS",
    "OUTBOX_MAX_RETRIES",
    "OUTBOX_RETRY_BACKOFF_CAP_SECONDS",
    "OutboxRelayReport",
    "OutboxService",
    "compute_retry_backoff_seconds",
]

logger = logging.getLogger(__name__)

DISPATCH_SEATUNNEL_JOB = "DISPATCH_SEATUNNEL_JOB"
OUTBOX_AGGREGATE_EXECUTION_RUN = "EXECUTION_RUN"
OUTBOX_MAX_RETRIES = 5
_BACKOFF_BASE_SECONDS = 10
_BACKOFF_MAX_SECONDS = 3600
# T3-01：Capability Token 硬性 TTL 为 300s，Outbox 退避单次封顶与总窗口必须严守该期限，
# 避免队列重试窗口长于令牌有效期导致重试必然以过期失败。
OUTBOX_RETRY_BACKOFF_CAP_SECONDS = 60
OUTBOX_CAPABILITY_RETRY_HORIZON_SECONDS = CAPABILITY_TOKEN_TTL_SECONDS

OutboxDispatcher = Callable[[Any], Awaitable[None]]


def compute_retry_backoff_seconds(retry_count: int) -> int:
    """指数退避：10s、20s、40s……上限 1 小时。"""
    if retry_count < 1:
        raise ValueError("retry_count 必须 >= 1")
    return int(min(_BACKOFF_BASE_SECONDS * (2 ** (retry_count - 1)), _BACKOFF_MAX_SECONDS))


def _coerce_utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    return None


def _resolve_capability_deadline(event: Any, retry_horizon_seconds: int | None) -> datetime | None:
    payload = getattr(event, "payload_json", None)
    if isinstance(payload, dict):
        explicit_exp = _coerce_utc(payload.get("capability_expires_at"))
        if explicit_exp is not None:
            return explicit_exp
    if retry_horizon_seconds is None:
        return None
    event_type = getattr(event, "event_type", None)
    has_cap_token = isinstance(payload, dict) and bool(payload.get("capability_token_str"))
    if event_type == DISPATCH_SEATUNNEL_JOB or has_cap_token:
        created_at = _coerce_utc(getattr(event, "created_at", None))
        if created_at is not None:
            return created_at + timedelta(seconds=retry_horizon_seconds)
    return None


@dataclass(frozen=True, slots=True)
class OutboxRelayReport:
    """一次 Relay 批次的结果统计。"""

    dispatched: int
    failed: int
    dead_lettered: int
    scanned: int


@dataclass(slots=True)
class OutboxService:
    """Outbox 写入与 Relay。"""

    max_retries: int = OUTBOX_MAX_RETRIES
    max_backoff_seconds: int = OUTBOX_RETRY_BACKOFF_CAP_SECONDS
    retry_horizon_seconds: int | None = OUTBOX_CAPABILITY_RETRY_HORIZON_SECONDS

    # ----------------------------------------------------------------- enqueue
    async def enqueue(
        self,
        db: HarnessStore,
        *,
        tenant_id: uuid.UUID,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        payload: dict[str, Any],
        created_at: datetime | None = None,
    ) -> Any:
        """在调用方事务内写入一条 ``PENDING`` 事件（**不 commit**）。"""
        if not aggregate_type or not event_type:
            raise ValueError("aggregate_type / event_type 不得为空")
        if not isinstance(payload, dict):
            raise TypeError("Outbox payload 必须是 dict")
        moment = created_at or datetime.now(UTC)
        event = TransactionalOutbox(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            aggregate_type=aggregate_type,
            aggregate_id=str(aggregate_id),
            event_type=event_type,
            payload_json=dict(payload),
            status=OutboxStatusEnum.PENDING,
            retry_count=0,
            next_retry_at=None,
            created_at=moment,
            processed_at=None,
        )
        return await db.add_outbox_event(event)

    # ------------------------------------------------------------------ relay
    async def fetch_pending(
        self,
        db: HarnessStore,
        *,
        limit: int = 50,
        now: datetime | None = None,
    ) -> list[Any]:
        moment = now or datetime.now(UTC)
        return list(await db.list_pending_outbox_events(now=moment, limit=limit))

    async def mark_dispatched(
        self,
        db: HarnessStore,
        event: Any,
        *,
        now: datetime | None = None,
    ) -> None:
        moment = now or datetime.now(UTC)
        event.status = OutboxStatusEnum.DISPATCHED
        event.processed_at = moment
        event.next_retry_at = None

    async def mark_failed(
        self,
        db: HarnessStore,
        event: Any,
        *,
        error: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        """记录失败；返回 ``True`` 表示已进入 ``FAILED_DEAD`` 死信。"""
        moment = _coerce_utc(now) or datetime.now(UTC)
        retry_count = int(getattr(event, "retry_count", 0) or 0) + 1
        event.retry_count = retry_count
        backoff_cap = max(1, int(self.max_backoff_seconds))
        backoff_seconds = min(compute_retry_backoff_seconds(retry_count), backoff_cap)
        candidate_next_retry = moment + timedelta(seconds=backoff_seconds)
        deadline = _resolve_capability_deadline(event, self.retry_horizon_seconds)

        if retry_count >= self.max_retries or (
            deadline is not None and candidate_next_retry >= deadline
        ):
            event.status = OutboxStatusEnum.FAILED_DEAD
            event.processed_at = moment
            event.next_retry_at = None
            logger.error(
                "outbox_event_dead_letter event_id=%s event_type=%s retry_count=%s",
                getattr(event, "id", None),
                getattr(event, "event_type", None),
                retry_count,
            )
            return True
        event.status = OutboxStatusEnum.PENDING
        event.next_retry_at = candidate_next_retry
        logger.warning(
            "outbox_event_dispatch_failed event_id=%s retry_count=%s error=%s",
            getattr(event, "id", None),
            retry_count,
            error if error else "UNKNOWN",
        )
        return False

    async def relay_once(
        self,
        db: HarnessStore,
        dispatcher: OutboxDispatcher,
        *,
        limit: int = 50,
        now: datetime | None = None,
    ) -> OutboxRelayReport:
        """投递一批待发送事件；异常事件进入退避重试或死信。"""
        moment = now or datetime.now(UTC)
        events = await self.fetch_pending(db, limit=limit, now=moment)
        dispatched = 0
        failed = 0
        dead = 0
        for candidate in events:
            event = await db.lock_outbox_event(_event_id(candidate)) or candidate
            try:
                await dispatcher(event)
            except Exception as exc:  # noqa: BLE001 —— 单条事件失败不得拖垮整批
                if await self.mark_failed(db, event, error=str(exc), now=moment):
                    dead += 1
                failed += 1
            else:
                await self.mark_dispatched(db, event, now=moment)
                dispatched += 1
        await db.commit()
        return OutboxRelayReport(
            dispatched=dispatched,
            failed=failed,
            dead_lettered=dead,
            scanned=len(events),
        )


def _event_id(event: Any) -> uuid.UUID:
    value = getattr(event, "id", None)
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(event, dict) and isinstance(event.get("id"), uuid.UUID):
        return event["id"]
    raise TypeError("Outbox 事件缺少 UUID 主键")
