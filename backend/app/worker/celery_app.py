"""Celery 应用与 Beat 定时兜底配置（执行队列 ``etl_agent`` 与 AI 队列 ``etl_ai`` 隔离）。

设计约定：
- **队列隔离**：常规执行、回滚/中断与定时兜底任务路由至 ``etl_agent``，异步 RCA 诊断
  任务路由至独立队列 ``etl_ai``，防止高并发长耗时 AI 调用挤占数据面执行槽位；
- **RCA 软超时保护**：``enrich_root_cause_diagnosis_task`` 配置 ``soft_time_limit=30``，
  超时后静默降级为 ``FAILED``，不阻塞常规数据面执行；
- **Beat 定时兜底**：每 60 秒触发 ``reconcile_stuck_runs``，扫描并收口超时卡在
  ``QUEUED`` / ``STARTING`` 状态的运行单（解决 ``T4-04``）。
"""

from __future__ import annotations

from typing import Any, Final

from app.core.config import Settings, get_settings
from app.worker.tasks import (
    AI_TASK_QUEUE,
    CELERY_TASK_REGISTRY,
    DEFAULT_TASK_QUEUE,
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME,
    RECONCILE_STUCK_RUNS_TASK_NAME,
)

__all__ = [
    "AI_TASK_QUEUE",
    "CELERY_BEAT_SCHEDULE",
    "CELERY_TASK_MODULES",
    "CELERY_TASK_ROUTES",
    "DEFAULT_TASK_QUEUE",
    "ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME",
    "RCA_SOFT_TIME_LIMIT_SECONDS",
    "RECONCILE_STUCK_RUNS_INTERVAL_SECONDS",
    "RECONCILE_STUCK_RUNS_TASK_NAME",
    "CeleryUnavailableError",
    "build_celery_app",
    "celery_app",
]

try:  # pragma: no cover - 取决于运行环境是否安装 celery
    from celery import Celery
    from celery.schedules import schedule as CelerySchedule
except ImportError:  # pragma: no cover - CI 精简环境
    Celery = None  # type: ignore[assignment]
    CelerySchedule = None  # type: ignore[assignment]

RECONCILE_STUCK_RUNS_INTERVAL_SECONDS: Final[float] = 60.0
RCA_SOFT_TIME_LIMIT_SECONDS: Final[int] = 30
RCA_HARD_TIME_LIMIT_SECONDS: Final[int] = 45
CELERY_TASK_MODULES: Final[tuple[str, ...]] = ("app.worker.tasks",)

#: 队列隔离路由表：执行/回滚/兜底走 ``etl_agent``，异步 RCA 走 ``etl_ai``。
CELERY_TASK_ROUTES: Final[dict[str, dict[str, str]]] = {
    "app.worker.tasks.execute_pipeline_task": {"queue": DEFAULT_TASK_QUEUE},
    "app.worker.tasks.rollback_execution_task": {"queue": DEFAULT_TASK_QUEUE},
    "app.worker.tasks.abort_execution_task": {"queue": DEFAULT_TASK_QUEUE},
    RECONCILE_STUCK_RUNS_TASK_NAME: {"queue": DEFAULT_TASK_QUEUE},
    ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME: {"queue": AI_TASK_QUEUE},
}

#: Beat 定时任务：每 60 秒扫描并标记超时卡死的 QUEUED/STARTING 运行单。
CELERY_BEAT_SCHEDULE: Final[dict[str, dict[str, Any]]] = {
    "reconcile-stuck-runs-every-60s": {
        "task": RECONCILE_STUCK_RUNS_TASK_NAME,
        "schedule": RECONCILE_STUCK_RUNS_INTERVAL_SECONDS,
        "options": {"expires": RECONCILE_STUCK_RUNS_INTERVAL_SECONDS - 5.0},
    },
}


class CeleryUnavailableError(RuntimeError):
    """运行环境未安装 Celery；生产部署必须安装 ``celery`` 与 ``redis``。"""

    code = "CELERY_UNAVAILABLE"

    def __init__(self, message: str | None = None) -> None:
        self.message = message or "未安装 celery，无法构建 Celery 应用（禁止伪异步降级）"
        super().__init__(f"{self.code}: {self.message}")


def build_celery_app(settings: Settings | None = None) -> Any:
    """按全局配置构造并注册任务的 Celery 应用。"""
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
        task_default_queue=DEFAULT_TASK_QUEUE,
        task_routes=dict(CELERY_TASK_ROUTES),
        beat_schedule=dict(CELERY_BEAT_SCHEDULE),
    )
    if CelerySchedule is not None:  # pragma: no cover - 仅在安装 celery 时执行
        app.conf.beat_schedule["reconcile-stuck-runs-every-60s"]["schedule"] = CelerySchedule(
            run_every=RECONCILE_STUCK_RUNS_INTERVAL_SECONDS
        )

    for name, task_callable in CELERY_TASK_REGISTRY.items():
        task_kwargs: dict[str, Any] = {"name": name, "bind": False}
        if name == ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME:
            task_kwargs["soft_time_limit"] = RCA_SOFT_TIME_LIMIT_SECONDS
            task_kwargs["time_limit"] = RCA_HARD_TIME_LIMIT_SECONDS
        app.task(**task_kwargs)(task_callable)
    return app


celery_app = None if Celery is None else build_celery_app()
