"""应用级 Checkpointer 连接池配置、生命周期与 LangGraphRunner 注入单测。"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.langgraph_agent import graph as graph_module
from app.langgraph_agent import runner as runner_module
from app.main import _lifespan, create_app
from app.schemas.etl_plan import EtlPlan  # noqa: F401
from conftest import TEST_AES_KEY_B64, TEST_JWT_SECRET


def test_settings_checkpointer_pool_defaults_and_validation() -> None:
    defaults = Settings(_env_file=None)
    assert defaults.checkpointer_pool_min_size == 2
    assert defaults.checkpointer_pool_max_size == 10

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            checkpointer_pool_min_size=12,
            checkpointer_pool_max_size=5,
        )


async def test_open_postgres_checkpointer_configures_pool_and_runs_setup_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool_calls: list[dict[str, Any]] = []
    lifecycle_events: list[tuple[str, Any]] = []

    class FakePool:
        def __init__(self, **kwargs: Any) -> None:
            pool_calls.append(kwargs)

        async def open(
            self,
            *,
            wait: bool = False,
            timeout: float | None = None,  # noqa: ASYNC109
        ) -> None:
            lifecycle_events.append(("pool.open", (wait, timeout)))

        async def close(self) -> None:
            lifecycle_events.append(("pool.close", None))

    class FakeSaver:
        def __init__(self, conn: Any) -> None:
            self.conn = conn
            lifecycle_events.append(("saver.init", conn))

        async def setup(self) -> None:
            lifecycle_events.append(("saver.setup", None))

    import langgraph.checkpoint.postgres.aio as pg_aio
    import psycopg_pool

    monkeypatch.setattr(psycopg_pool, "AsyncConnectionPool", FakePool)
    monkeypatch.setattr(pg_aio, "AsyncPostgresSaver", FakeSaver)

    pool, saver = await graph_module.open_postgres_checkpointer(
        "postgresql://user:pass@localhost:5432/control_db",
        min_size=3,
        max_size=12,
        pool_timeout=8.0,
    )

    assert isinstance(pool, FakePool)
    assert isinstance(saver, FakeSaver)
    assert saver.conn is pool
    assert pool_calls == [
        {
            "conninfo": "postgresql://user:pass@localhost:5432/control_db",
            "min_size": 3,
            "max_size": 12,
            "timeout": 8.0,
            "open": False,
            "kwargs": {
                "autocommit": True,
                "prepare_threshold": 0,
                "connect_timeout": 8,
            },
        }
    ]
    assert lifecycle_events == [
        ("pool.open", (True, 8.0)),
        ("saver.init", pool),
        ("saver.setup", None),
    ]


async def test_open_postgres_checkpointer_closes_pool_when_setup_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[bool] = []

    class FakePool:
        def __init__(self, **kwargs: Any) -> None:
            del kwargs

        async def open(
            self,
            *,
            wait: bool = False,
            timeout: float | None = None,  # noqa: ASYNC109
        ) -> None:
            del wait, timeout

        async def close(self) -> None:
            closed.append(True)

    class FailingSaver:
        def __init__(self, conn: Any) -> None:
            del conn

        async def setup(self) -> None:
            raise RuntimeError("setup failed")

    import langgraph.checkpoint.postgres.aio as pg_aio
    import psycopg_pool

    monkeypatch.setattr(psycopg_pool, "AsyncConnectionPool", FakePool)
    monkeypatch.setattr(pg_aio, "AsyncPostgresSaver", FailingSaver)

    with pytest.raises(RuntimeError, match="setup failed"):
        await graph_module.open_postgres_checkpointer(
            "postgresql://user:pass@localhost:5432/control_db"
        )

    assert closed == [True]


async def test_runner_uses_injected_checkpointer_and_falls_back_when_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    injected_saver = object()
    compiled_calls: list[Any] = []
    fallback_calls: list[str] = []

    class FakeCompiledGraph:
        async def ainvoke(self, payload: Any, config: dict[str, Any]) -> dict[str, Any]:
            return {"payload": payload, "config": config}

        async def aget_state(self, config: dict[str, Any]) -> Any:
            del config
            return SimpleNamespace(values={"workflow_status": "COMPLETED"}, interrupts=())

        async def astream_events(
            self,
            payload: Any,
            config: dict[str, Any],
            *,
            version: str,
        ) -> AsyncIterator[dict[str, Any]]:
            del payload, config, version
            yield {"event": "on_chain_start", "name": "intent_recall"}

    def fake_build_etl_graph(runtime: Any, *, checkpointer: Any | None = None) -> FakeCompiledGraph:
        del runtime
        compiled_calls.append(checkpointer)
        return FakeCompiledGraph()

    @asynccontextmanager
    async def fake_build_postgres_graph(
        runtime: Any, *, dsn: str
    ) -> AsyncIterator[FakeCompiledGraph]:
        del runtime
        fallback_calls.append(dsn)
        yield FakeCompiledGraph()

    monkeypatch.setattr(runner_module, "build_etl_graph", fake_build_etl_graph)
    monkeypatch.setattr(runner_module, "build_postgres_graph", fake_build_postgres_graph)

    pooled_runner = runner_module.LangGraphRunner(
        "postgresql://user:pass@localhost:5432/control_db",
        checkpointer=injected_saver,
    )
    start_res = await pooled_runner.start(thread_id="t1", state={"x": 1}, datasources={})  # type: ignore[arg-type]
    resume_res = await pooled_runner.resume(
        thread_id="t1",
        resume_value={"action": "RETRY"},
        datasources={},
    )
    state_res = await pooled_runner.load_state(thread_id="t1")
    events = [
        ev
        async for ev in pooled_runner.astream_events(
            thread_id="t1",
            state={"x": 1},  # type: ignore[arg-type]
            datasources={},
        )
    ]

    assert start_res["config"] == {"configurable": {"thread_id": "t1"}}
    assert "resume" in repr(resume_res["payload"])
    assert state_res == {"workflow_status": "COMPLETED"}
    assert events == [{"event": "on_chain_start", "name": "intent_recall"}]
    assert compiled_calls == [injected_saver, injected_saver, injected_saver, injected_saver]
    assert fallback_calls == []

    fallback_runner = runner_module.LangGraphRunner(
        "postgresql://user:pass@localhost:5432/control_db",
    )
    await fallback_runner.load_state(thread_id="t2")
    assert fallback_calls == ["postgresql://user:pass@localhost:5432/control_db"]


def test_get_graph_runner_injects_app_state_checkpointer() -> None:
    shared_saver = object()
    fake_request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                llm_router=None,
                llm_client=None,
                checkpointer=shared_saver,
            )
        )
    )
    settings = Settings(
        _env_file=None,
        app_env="test",
        control_database_url="postgresql+asyncpg://u:p@localhost:5432/db",
    )
    runner = runner_module.get_graph_runner(fake_request, settings)  # type: ignore[arg-type]
    assert runner._checkpointer is shared_saver


async def test_lifespan_checkpointer_pool_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.main as main_module

    events: list[str] = []

    class FakePool:
        async def close(self) -> None:
            events.append("pool.close")

    fake_saver = object()

    async def fake_open(dsn: str, *, min_size: int, max_size: int) -> tuple[FakePool, object]:
        del dsn, min_size, max_size
        events.append("pool.open")
        return FakePool(), fake_saver

    async def fake_dispose_engine() -> None:
        events.append("engine.dispose")

    monkeypatch.setattr(main_module, "open_postgres_checkpointer", fake_open)
    monkeypatch.setattr(main_module, "dispose_engine", fake_dispose_engine)

    # 1. test 环境跳过连接池初始化
    test_app = create_app(Settings(_env_file=None, app_env="test"))
    async with _lifespan(test_app):
        assert test_app.state.checkpointer_pool is None
        assert test_app.state.checkpointer is None
    assert events == ["engine.dispose"]

    # 2. development 环境成功初始化，并在 dispose_engine 之前关闭连接池
    events.clear()
    dev_app = create_app(Settings(_env_file=None, app_env="development"))
    async with _lifespan(dev_app):
        assert isinstance(dev_app.state.checkpointer_pool, FakePool)
        assert dev_app.state.checkpointer is fake_saver
    assert dev_app.state.checkpointer_pool is None
    assert dev_app.state.checkpointer is None
    assert events == ["pool.open", "pool.close", "engine.dispose"]

    # 3. development 环境初始化失败降级为 None
    async def failing_open(*args: Any, **kwargs: Any) -> tuple[Any, Any]:
        del args, kwargs
        raise RuntimeError("pg down")

    monkeypatch.setattr(main_module, "open_postgres_checkpointer", failing_open)
    dev_fallback_app = create_app(Settings(_env_file=None, app_env="development"))
    async with _lifespan(dev_fallback_app):
        assert dev_fallback_app.state.checkpointer_pool is None
        assert dev_fallback_app.state.checkpointer is None

    # 4. production 环境初始化失败直接 fail fast
    prod_app = create_app(
        Settings(
            _env_file=None,
            app_env="production",
            aes_gcm_master_key_b64=TEST_AES_KEY_B64,
            jwt_secret_key=TEST_JWT_SECRET,
        )
    )
    with pytest.raises(RuntimeError, match="pg down"):
        async with _lifespan(prod_app):
            pass
