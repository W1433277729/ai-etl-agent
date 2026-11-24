"""Celery 应用与 Beat 定时投递配置。

设计约定（对齐 ``Agent.md`` 红线第 1、6 条）：

- **控制面零阻塞**：API 路由只负责在同一个数据库事务内写入 ``transactional_outbox``，
  真正的作业投递与数据面执行全部由本模块装配的 Celery Worker / Beat 完成；
- **Outbox Relay 是唯一的调度入口**：Beat 每 5 秒触发一次 ``outbox_relay_task``，
  由它锁定 ``PENDING`` 事件、验签 Capability Token 并驱动数据面执行，成功才置
  ``DISPATCHED``（详见 ``app.worker.tasks.outbox_relay_workflow``）；
- **失败关闭**：Broker/Backend 统一使用受管 Redis；未安装 Celery 时
  :func:`build_celery_app` 会抛出 :class:`CeleryUnavailableError`，绝不静默降级为
  “无队列的假异步”。

本模块只做**装配**，不含任何业务逻辑，因此可以在未安装 Celery 的环境中安全导入
（``celery_app`` 为 ``None``），便于静态检查与纯异步测试。
"""

from __future__ import annotations

from typing import Any, Final

from app.core.config import Settings, get_settings
from app.worker.tasks import (
    AI_TASK_QUEUE,
    CELERY_TASK_REGISTRY,
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
)

__all__ = [
    "AI_TASK_QUEUE",
    "CELERY_BEAT_SCHEDULE",
    "CELERY_TASK_MODULES",
    "CELERY_TASK_ROUTES",
    "CeleryUnavailableError",
    "ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME",
    "OUTBOX_RELAY_INTERVAL_SECONDS",
    "OUTBOX_RELAY_TASK_NAME",
    "build_celery_app",
    "celery_app",
]

try:  # pragma: no cover - 取决于运行环境是否安装 celery
    from celery import Celery
    from celery.schedules import schedule as CelerySchedule
except ImportError:  # pragma: no cover - CI 精简环境
    Celery = None  # type: ignore[assignment]
    CelerySchedule = None  # type: ignore[assignment]

OUTBOX_RELAY_TASK_NAME: Final[str] = "app.worker.tasks.outbox_relay_task"
OUTBOX_RELAY_INTERVAL_SECONDS: Final[float] = 5.0
CELERY_TASK_MODULES: Final[tuple[str, ...]] = ("app.worker.tasks",)

#: Celery 队列路由表：数据面、控制面 Outbox Relay 与低优先级 AI 队列严格物理隔离。
CELERY_TASK_ROUTES: Final[dict[str, dict[str, str]]] = {
    "app.worker.tasks.execute_pipeline_task": {"queue": "etl_agent_data_plane"},
    "app.worker.tasks.rollback_execution_task": {"queue": "etl_agent_data_plane"},
    "app.worker.tasks.abort_execution_task": {"queue": "etl_agent_data_plane"},
    "app.worker.tasks.outbox_relay_task": {"queue": "etl_agent"},
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME: {"queue": AI_TASK_QUEUE},
}

#: Beat 定时任务：每 5 秒投递一批 Outbox 事件（幂等 + SKIP LOCKED 行锁）。
CELERY_BEAT_SCHEDULE: Final[dict[str, dict[str, Any]]] = {
    "outbox-relay-every-5s": {
        "task": OUTBOX_RELAY_TASK_NAME,
        "schedule": OUTBOX_RELAY_INTERVAL_SECONDS,
        "options": {"expires": OUTBOX_RELAY_INTERVAL_SECONDS * 4},
    },
}


class CeleryUnavailableError(RuntimeError):
    """运行环境未安装 Celery；生产部署必须安装 ``celery`` 与 ``redis``。"""

    code = "CELERY_UNAVAILABLE"

    def __init__(self, message: str | None = None) -> None:
        self.message = message or "未安装 celery，无法构建 Celery 应用（禁止伪异步降级）"
        super().__init__(f"{self.code}: {self.message}")


def build_celery_app(settings: Settings | None = None) -> Any:
    """按全局配置构造并注册任务的 Celery 应用。

    - ``broker`` / ``backend``：受管 Redis（与控制面 Replay Guard 复用同一实例）；
    - ``task_acks_late=True`` + ``worker_prefetch_multiplier=1``：避免 Worker 崩溃时
      任务被静默丢弃，也避免一个 Worker 预取过多事件；
    - ``task_time_limit``：数据面作业必须受运行时监督契约约束，超时由引擎侧强制中断。
    """
    if Celery is None:  # pragma: no cover - CI 精简环境
        raise CeleryUnavailableError()

    resolved = settings or get_settings()
    app = Celery(
        "etl_agent",
        broker=resolved.redis_url,
        backend=resolved.redis_url,
        include=list(CELERY_TASK_MODULES),
    )
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        worker_max_tasks_per_child=200,
        broker_connection_retry_on_startup=True,
        result_expires=3600,
        task_default_queue="etl_agent",
        task_routes=dict(CELERY_TASK_ROUTES),
        beat_schedule=dict(CELERY_BEAT_SCHEDULE),
    )
    if CelerySchedule is not None:  # pragma: no cover - 仅在安装 celery 时执行
        app.conf.beat_schedule["outbox-relay-every-5s"]["schedule"] = CelerySchedule(
            run_every=OUTBOX_RELAY_INTERVAL_SECONDS
        )

    for name, task_callable in CELERY_TASK_REGISTRY.items():
        app.task(name=name, bind=False)(task_callable)
    return app


celery_app = None if Celery is None else build_celery_app()
