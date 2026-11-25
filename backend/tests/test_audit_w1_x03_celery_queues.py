"""Wave 1 X-03 回归测试：Celery `etl_agent_ai` 队列路由与 Worker 订阅装配校验。"""

from __future__ import annotations

import re
from pathlib import Path

from app.core.config import Settings
from app.scripts import dev_stack
from app.worker import celery_app as celery_app_module
from app.worker.tasks import AI_TASK_QUEUE, ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME

REPO_ROOT = Path(__file__).resolve().parents[2]
MAKEFILE_PATH = REPO_ROOT / "Makefile"


def _extract_makefile_recipe(makefile_text: str, target: str) -> str:
    """提取指定 Makefile target 的完整命令行配方（合并反斜杠续行）。"""
    lines = makefile_text.splitlines()
    collecting = False
    recipe_lines: list[str] = []
    target_prefix = f"{target}:"

    for line in lines:
        if not collecting:
            if line.startswith(target_prefix):
                collecting = True
            continue
        if line.startswith("\t"):
            recipe_lines.append(line.strip())
        elif line.strip() == "" or line.lstrip().startswith("#"):
            if recipe_lines and not recipe_lines[-1].endswith("\\"):
                break
        else:
            break

    joined = " ".join(recipe_lines)
    return re.sub(r"\s*\\\s*", " ", joined).strip()


def _extract_queues_from_cli(args_or_cmd: list[str] | str) -> set[str]:
    """从 Celery CLI 参数列表或命令字符串中解析 `-Q` / `--queues` 订阅队列集合。"""
    if isinstance(args_or_cmd, str):
        tokens = args_or_cmd.split()
    else:
        tokens = list(args_or_cmd)

    queues: set[str] = set()
    for idx, token in enumerate(tokens):
        if token in {"-Q", "--queues"} and idx + 1 < len(tokens):
            queues.update(q.strip() for q in tokens[idx + 1].split(",") if q.strip())
        elif token.startswith("--queues="):
            queues.update(q.strip() for q in token.split("=", 1)[1].split(",") if q.strip())
    return queues


def test_x03_celery_app_routes_rca_task_to_etl_agent_ai() -> None:
    """celery_app.py 必须将异步 RCA 诊断任务路由至独立队列 `etl_agent_ai`。"""
    assert AI_TASK_QUEUE == "etl_agent_ai"
    routes = celery_app_module.CELERY_TASK_ROUTES
    assert routes[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME] == {"queue": "etl_agent_ai"}
    assert routes["app.worker.tasks.outbox_relay_task"] == {"queue": "etl_agent"}
    assert routes["app.worker.tasks.execute_pipeline_task"] == {"queue": "etl_agent_data_plane"}

    built = celery_app_module.build_celery_app(Settings(_env_file=None, app_env="test"))
    assert built.conf.task_default_queue == "etl_agent"
    assert built.conf.task_routes[ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME] == {
        "queue": "etl_agent_ai"
    }
    assert ENRICH_ROOT_CAUSE_DIAGNOSIS_TASK_NAME in built.tasks


def test_x03_dev_stack_subscribes_all_routed_celery_queues() -> None:
    """dev_stack.py 启动的 Worker 必须消费 etl_agent / etl_agent_data_plane / etl_agent_ai。"""
    expected_queues = {route["queue"] for route in celery_app_module.CELERY_TASK_ROUTES.values()}
    assert expected_queues == {"etl_agent", "etl_agent_data_plane", "etl_agent_ai"}

    configured_queues = {q.strip() for q in dev_stack.CELERY_QUEUES.split(",") if q.strip()}
    assert expected_queues <= configured_queues

    commands = dev_stack.build_commands(
        python="python",
        worker_pool="solo",
        include_api=True,
        include_worker=True,
        include_beat=True,
    )
    assert "worker" in commands
    worker_queues = _extract_queues_from_cli(commands["worker"])
    assert expected_queues <= worker_queues


def test_x03_makefile_worker_target_subscribes_all_routed_celery_queues() -> None:
    """Makefile `worker` 目标必须订阅包含 `etl_agent_ai` 在内的全部路由队列。"""
    assert MAKEFILE_PATH.is_file(), f"未找到 Makefile: {MAKEFILE_PATH}"
    makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")

    worker_recipe = _extract_makefile_recipe(makefile_text, "worker")
    assert worker_recipe, "Makefile 缺少 worker 目标配方"
    worker_queues = _extract_queues_from_cli(worker_recipe)

    expected_queues = {route["queue"] for route in celery_app_module.CELERY_TASK_ROUTES.values()}
    assert expected_queues <= worker_queues

    worker_ai_recipe = _extract_makefile_recipe(makefile_text, "worker-ai")
    if worker_ai_recipe:
        assert "etl_agent_ai" in _extract_queues_from_cli(worker_ai_recipe)
