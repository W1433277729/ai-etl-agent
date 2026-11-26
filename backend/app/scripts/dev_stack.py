"""本地开发一键启动器：API + Celery Worker + Celery Beat。

设计目标
--------
本项目正常运行需要三个**独立进程**，它们职责不同、生命周期也不同：

1. ``app.serve``：FastAPI 控制面，处理 HTTP/SSE 请求；
2. ``celery worker``：默认同时消费 ``etl_agent,etl_ai``，执行 SeaTunnel 作业、回滚与异步 RCA；
   传递 ``--separate-ai-worker`` 时拆分为独立 ``worker``（``etl_agent``）
   与 ``worker_ai``（``etl_ai``）；
3. ``celery beat``：每 60 秒触发 ``reconcile_stuck_runs``，兜底收口超时卡死作业。

本脚本**不会**把 Worker/Beat 塞进 FastAPI 的 lifespan，也不会共享事件循环，而是用
``subprocess`` 拉起三个真实子进程，并在任一进程退出时统一回收其余进程。这样既保留
了生产环境的进程隔离语义，又能在本地做到「一条命令启动、一次 Ctrl+C 全部关闭」。

使用方式::

    cd backend
    ./.venv/Scripts/python.exe -m app.scripts.dev_stack

可选参数::

    --worker-pool solo|prefork   Worker 并发模型（Windows 默认 solo）
    --separate-ai-worker         拆分独立 AI Worker 消费 etl_ai 队列
    --no-beat                    只启动 API + Worker（适合手动触发 outbox 调试）
    --no-worker                  只启动 API + Beat
    --no-api                     只启动 Worker + Beat

注意事项
--------
- Windows 下 Celery 的默认 prefork/billiard 在受限环境可能触发共享内存权限错误，
  因此默认使用 ``--pool=solo``；生产/多核环境可显式传 ``--worker-pool prefork``。
- 修改 ``backend/.env``（尤其是 LLM / SeaTunnel）后必须重启 API；本脚本会一起重启。
- 日志直接继承当前终端输出，Ctrl+C 会先终止子进程，再退出本脚本。
- 本脚本只用于本地开发；生产部署应由进程管理器（systemd / supervisor / k8s）分别托管
  API、Worker、Beat，避免多 API 实例复制 Beat 导致 outbox 重复投递。
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import FrameType

__all__ = ["build_commands", "main"]

#: backend/ 目录：本文件位于 backend/app/scripts/dev_stack.py。
BACKEND_DIR = Path(__file__).resolve().parents[2]

#: Celery 应用入口（与 Makefile / 文档保持一致）。
CELERY_APP = "app.worker.celery_app:celery_app"

#: Worker 订阅的默认双队列。
CELERY_DEFAULT_QUEUE = "etl_agent"
CELERY_AI_QUEUE = "etl_ai"
CELERY_QUEUES = f"{CELERY_DEFAULT_QUEUE},{CELERY_AI_QUEUE}"

#: 子进程优雅退出等待秒数；超时后强制 kill。
SHUTDOWN_TIMEOUT_SECONDS = 8.0


def build_commands(
    *,
    python: str,
    worker_pool: str,
    include_api: bool,
    include_worker: bool,
    include_beat: bool,
    separate_ai_worker: bool = False,
) -> dict[str, list[str]]:
    """构造子进程的命令行（纯函数，便于测试与调试）。

    所有命令都使用当前解释器 ``sys.executable``，确保与 ``backend/.venv`` 一致；
    ``cwd`` 由调用方统一设置为 ``BACKEND_DIR``，因此 ``app.*`` 模块可正常导入。
    """
    commands: dict[str, list[str]] = {}
    if include_api:
        commands["api"] = [python, "-m", "app.serve"]
    if include_worker:
        worker_queues = CELERY_DEFAULT_QUEUE if separate_ai_worker else CELERY_QUEUES
        commands["worker"] = [
            python,
            "-m",
            "celery",
            "-A",
            CELERY_APP,
            "worker",
            "--loglevel=INFO",
            f"--pool={worker_pool}",
            "-Q",
            worker_queues,
        ]
        if separate_ai_worker:
            commands["worker_ai"] = [
                python,
                "-m",
                "celery",
                "-A",
                CELERY_APP,
                "worker",
                "--loglevel=INFO",
                f"--pool={worker_pool}",
                "-Q",
                CELERY_AI_QUEUE,
            ]
    if include_beat:
        commands["beat"] = [
            python,
            "-m",
            "celery",
            "-A",
            CELERY_APP,
            "beat",
            "--loglevel=INFO",
        ]
    return commands


def _terminate_processes(processes: dict[str, subprocess.Popen[bytes]]) -> None:
    """先 terminate，等待超时后再 kill，避免留下孤儿进程。"""
    for name, process in processes.items():
        if process.poll() is None:
            print(f"[dev_stack] 正在停止 {name} (pid={process.pid}) …", flush=True)
            process.terminate()

    deadline = time.monotonic() + SHUTDOWN_TIMEOUT_SECONDS
    for name, process in processes.items():
        remaining = max(0.0, deadline - time.monotonic())
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            print(f"[dev_stack] {name} 未在超时内退出，强制 kill", flush=True)
            process.kill()
            process.wait()


def _install_sigterm_handler(processes: dict[str, subprocess.Popen[bytes]]) -> None:
    """让 ``kill <pid>`` / 进程管理器发送的 SIGTERM 也走统一清理路径。

    Windows 上 SIGTERM 语义有限，这里只在支持该信号的平台注册；Ctrl+C 由
    ``KeyboardInterrupt`` 捕获，不依赖此处理器。
    """

    def _handler(signum: int, _frame: FrameType | None) -> None:
        print(f"[dev_stack] 收到信号 {signum}，开始关闭所有子进程", flush=True)
        _terminate_processes(processes)
        raise SystemExit(0)

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handler)


def _wait_for_any_exit(processes: dict[str, subprocess.Popen[bytes]]) -> int:
    """阻塞直到任一子进程退出，返回其退出码。

    采用短轮询而不是 ``wait()`` 单个进程，是为了在任意进程崩溃时立即发现并回收其余
    进程（例如 Worker 因配置错误退出时，不应继续留下 API/Beat）。
    """
    while True:
        for name, process in processes.items():
            code = process.poll()
            if code is not None:
                print(
                    f"[dev_stack] {name} 已退出 (code={code})，关闭其余进程",
                    flush=True,
                )
                return code
        time.sleep(0.5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="本地一键启动 API + Celery Worker + Celery Beat（三进程托管）",
    )
    parser.add_argument(
        "--worker-pool",
        choices=("solo", "prefork", "threads"),
        default="solo" if os.name == "nt" else "prefork",
        help="Celery Worker 并发模型；Windows 默认 solo",
    )
    parser.add_argument("--no-api", action="store_true", help="不启动 FastAPI")
    parser.add_argument("--no-worker", action="store_true", help="不启动 Celery Worker")
    parser.add_argument("--no-beat", action="store_true", help="不启动 Celery Beat")
    parser.add_argument(
        "--separate-ai-worker",
        action="store_true",
        help="额外拉起专职消费 etl_ai 队列的 AI Worker",
    )
    args = parser.parse_args(argv)

    commands = build_commands(
        python=sys.executable,
        worker_pool=args.worker_pool,
        include_api=not args.no_api,
        include_worker=not args.no_worker,
        include_beat=not args.no_beat,
        separate_ai_worker=args.separate_ai_worker,
    )
    if not commands:
        print("[dev_stack] 没有可启动的进程，请至少保留 api/worker/beat 之一", file=sys.stderr)
        return 2

    processes: dict[str, subprocess.Popen[bytes]] = {}
    try:
        print("[dev_stack] 工作目录:", BACKEND_DIR, flush=True)
        print(
            "[dev_stack] 启动顺序: "
            + " -> ".join(commands)
            + f"（worker pool={args.worker_pool}）",
            flush=True,
        )
        for name, command in commands.items():
            # 命令由 build_commands 内部构造（固定模块名 + 当前解释器），
            # 不包含用户输入，也不经过 shell，因此不存在命令注入面。
            processes[name] = subprocess.Popen(command, cwd=BACKEND_DIR)  # noqa: S603
            print(
                f"[dev_stack] 已启动 {name} (pid={processes[name].pid})",
                flush=True,
            )

        _install_sigterm_handler(processes)
        exit_code = _wait_for_any_exit(processes)
        return int(exit_code)
    except KeyboardInterrupt:
        print("\n[dev_stack] 收到 Ctrl+C，开始关闭所有子进程 …", flush=True)
        return 0
    finally:
        _terminate_processes(processes)


if __name__ == "__main__":
    raise SystemExit(main())
