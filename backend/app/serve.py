"""API 启动器：在 Windows 上强制使用 SelectorEventLoop。

为什么需要它：
- LangGraph 的 ``AsyncPostgresSaver`` 依赖 ``psycopg`` 异步模式；
- psycopg 明确拒绝 Windows 默认的 ``ProactorEventLoop``；
- ``python -m uvicorn app.main:app`` 在事件循环创建后才导入 ASGI 应用，此时再设置
  asyncio 策略已经太晚，仍会得到 ``Psycopg cannot use the 'ProactorEventLoop'``。

因此生产/本地统一使用本入口：先在主线程创建 SelectorEventLoop，再交给
``uvicorn.Server`` 运行，确保 Checkpoint 持久化可用。

用法（在 backend/ 下）：

    python -m app.serve
"""

from __future__ import annotations

import asyncio
import sys

import uvicorn

from app.core.config import get_settings
from app.main import app

__all__ = ["main"]


def main() -> None:
    settings = get_settings()
    config = uvicorn.Config(
        app,
        host=settings.api_host,
        port=settings.api_port,
        loop="asyncio",
        log_level=settings.log_level.lower(),
    )
    server = uvicorn.Server(config)
    if sys.platform == "win32":
        loop: asyncio.AbstractEventLoop = asyncio.SelectorEventLoop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(server.serve())
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            finally:
                loop.close()
    else:
        asyncio.run(server.serve())


if __name__ == "__main__":
    main()
