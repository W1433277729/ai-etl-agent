"""pytest 公共夹具与测试基础设施。

提供：
1. ``settings`` / ``aes_gcm_envelope``：隔离宿主机环境变量的测试配置与 AES-256-GCM 夹具；
2. ``db_session``：本地 PostgreSQL 事务回滚会话（自动探测 PG 连通性，不可达时优雅跳过）；
3. ``sqlite_db``：无外置数据库的内存 SQLite 异步会话适配器（完整加载 ORM 表与 CHECK/FK 约束）；
4. ``async_client``：FastAPI ``httpx.AsyncClient``（挂载隔离配置、``sqlite_db`` 与内存 LangGraph）；
5. ``FakeLlmClient``：全测试套件唯一的公共假 LLM 客户端。
"""

from __future__ import annotations

import base64
import inspect
import socket
import sys
import uuid
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import sqlalchemy as sa
from httpx import ASGITransport
from langgraph.checkpoint.memory import InMemorySaver
from sqlalchemy import event
from sqlalchemy.dialects import sqlite
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.schema import CreateTable

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

TESTS_ROOT = Path(__file__).resolve().parent
if str(TESTS_ROOT) not in sys.path:
    sys.path.insert(0, str(TESTS_ROOT))

import app.models  # noqa: E402, F401
from app.api.v1.executions import (  # noqa: E402
    TableRowCounts,
    _get_redis_client,
    execution_table_row_counter,
)
from app.api.v1.studio import get_graph_runner, get_studio_event_bus, get_studio_stream_factory  # noqa: E402
from app.core.config import Settings, get_settings  # noqa: E402
from app.core.crypto_canonical import AesGcmEnvelope  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.security import UserContext, create_access_token  # noqa: E402
from app.langgraph_agent.graph import GraphRuntime, build_etl_graph  # noqa: E402
from app.langgraph_agent.llm_client import LlmProviderError, LlmRouter, SpecialistRole  # noqa: E402
from app.langgraph_agent.state import EtlGraphState  # noqa: E402
from app.main import create_app  # noqa: E402
from app.scripts.seed_control_plane import seed_control_plane  # noqa: E402
from app.services.studio_events import InMemoryStudioEventBus  # noqa: E402
from app.services.studio_service import StudioService  # noqa: E402

TEST_AES_KEY_BYTES = bytes(range(32))
TEST_AES_KEY_B64 = base64.urlsafe_b64encode(TEST_AES_KEY_BYTES).decode("ascii").rstrip("=")
TEST_JWT_SECRET = "test_jwt_secret_key_at_least_32_characters_long"


# ---------------------------------------------------------------------------
# SQLite 方言适配（仅作用于内存测试，不修改 ORM Base.metadata）
# ---------------------------------------------------------------------------
@compiles(PGUUID, "sqlite")
def _compile_pguuid_sqlite(type_: Any, compiler: Any, **kw: Any) -> str:
    del type_, compiler, kw
    return "CHAR(36)"


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(type_: Any, compiler: Any, **kw: Any) -> str:
    del type_, compiler, kw
    return "JSON"


def _sqlite_ddl_for_table(table: sa.Table) -> str:
    ddl = str(CreateTable(table).compile(dialect=sqlite.dialect()))
    ddl = ddl.replace("DEFAULT gen_random_uuid()", "")
    ddl = ddl.replace("DEFAULT now()", "DEFAULT CURRENT_TIMESTAMP")
    ddl = ddl.replace("'{}'::jsonb", "'{}'")
    ddl = ddl.replace("'[]'::jsonb", "'[]'")
    ddl = ddl.replace("DEFAULT true", "DEFAULT 1").replace("DEFAULT false", "DEFAULT 0")
    return ddl


class SqliteAsyncSessionAdapter:
    """将同步 SQLAlchemy ``Session`` 包装为兼容 ``AsyncSession`` 的轻量适配器。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, instance: Any) -> None:
        self._session.add(instance)

    def add_all(self, instances: Sequence[Any]) -> None:
        self._session.add_all(instances)

    async def get(self, entity: Any, ident: Any, **kwargs: Any) -> Any:
        return self._session.get(entity, ident, **kwargs)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._session.execute(statement, *args, **kwargs)

    async def scalar(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._session.scalar(statement, *args, **kwargs)

    async def scalars(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._session.scalars(statement, *args, **kwargs)

    async def flush(self) -> None:
        self._session.flush()

    async def commit(self) -> None:
        self._session.commit()

    async def rollback(self) -> None:
        self._session.rollback()

    async def refresh(self, instance: Any, **kwargs: Any) -> None:
        self._session.refresh(instance, **kwargs)

    async def delete(self, instance: Any) -> None:
        self._session.delete(instance)

    async def close(self) -> None:
        self._session.close()


def _populate_sqlite_defaults(session: Session, flush_context: Any, instances: Any) -> None:
    del flush_context, instances
    now = datetime.now(UTC)
    for obj in session.new:
        table = getattr(obj, "__table__", None)
        if table is None:
            continue
        if "id" in table.c and getattr(obj, "id", None) is None:
            obj.id = uuid.uuid4()
        if "created_at" in table.c and getattr(obj, "created_at", None) is None:
            obj.created_at = now
        if "updated_at" in table.c and getattr(obj, "updated_at", None) is None:
            obj.updated_at = now


def create_sqlite_async_session() -> tuple[sa.Engine, SqliteAsyncSessionAdapter]:
    """创建包含完整 15 张表与 CHECK/FK 约束的内存 SQLite 异步会话。"""
    engine = sa.create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as conn:
        conn.execute(sa.text("PRAGMA foreign_keys=ON"))
        for table in Base.metadata.sorted_tables:
            conn.execute(sa.text(_sqlite_ddl_for_table(table)))

    factory = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    sync_session = factory()
    sync_session.execute(sa.text("PRAGMA foreign_keys=ON"))
    event.listen(sync_session, "before_flush", _populate_sqlite_defaults)
    return engine, SqliteAsyncSessionAdapter(sync_session)


# ---------------------------------------------------------------------------
# 唯一公共 FakeLlmClient（供所有测试共用）
# ---------------------------------------------------------------------------
class FakeLlmClient:
    """公共受管假 LLM 客户端，支持预设队列、异常处理或回调生成。"""

    def __init__(
        self,
        responses: Sequence[Mapping[str, Any] | BaseException] | Callable[..., Any] | None = None,
        *,
        default_response: Mapping[str, Any] | None = None,
    ) -> None:
        self._queue: list[Mapping[str, Any] | BaseException] = (
            list(responses) if isinstance(responses, Sequence) else []
        )
        self._handler: Callable[..., Any] | None = responses if callable(responses) else None
        self._default = dict(default_response) if default_response is not None else None
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: Mapping[str, Any],
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "schema": dict(schema),
            }
        )
        if self._handler is not None:
            result = self._handler(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                schema=schema,
            )
            if inspect.isawaitable(result):
                result = await result
            if isinstance(result, BaseException):
                raise result
            return dict(result)
        if self._queue:
            nxt = self._queue.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return dict(nxt)
        if self._default is not None:
            return dict(self._default)
        raise LlmProviderError("FAKE_LLM_EMPTY", "FakeLlmClient 未配置响应")

    async def aclose(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# 内存 LangGraphRunner 与无操作 TableRowCounter（供离线 AsyncClient 使用）
# ---------------------------------------------------------------------------
class InMemoryLangGraphRunner:
    """使用 ``InMemorySaver`` 的 LangGraph 运行器，供离线 Studio API 测试复用。"""

    def __init__(self, llm_router: LlmRouter | None = None) -> None:
        self._checkpointer = InMemorySaver()
        self._llm_router = llm_router or LlmRouter()

    def _compile(self, datasources: Mapping[str, Any]) -> Any:
        mapping = {str(k): v for k, v in datasources.items()}
        runtime = GraphRuntime(
            datasource_resolver=lambda ds_id: mapping.get(ds_id),
            llm_client=self._llm_router.client_for(SpecialistRole.PLAN_SYNTHESIS),
            llm_router=self._llm_router,
        )
        return build_etl_graph(runtime, checkpointer=self._checkpointer)

    @staticmethod
    def _config(thread_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": thread_id}}

    async def start(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        graph = self._compile(datasources)
        return await graph.ainvoke(state, self._config(thread_id))

    async def resume(
        self,
        *,
        thread_id: str,
        resume_value: Mapping[str, Any],
        datasources: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        from langgraph.types import Command

        graph = self._compile(datasources)
        return await graph.ainvoke(Command(resume=dict(resume_value)), self._config(thread_id))

    async def load_state(self, *, thread_id: str) -> Mapping[str, Any]:
        graph = self._compile({})
        snapshot = await graph.aget_state(self._config(thread_id))
        values = dict(snapshot.values)
        interrupts = list(getattr(snapshot, "interrupts", ()) or ())
        if interrupts:
            values["__interrupt__"] = interrupts
        return values

    async def astream_events(
        self,
        *,
        thread_id: str,
        state: EtlGraphState,
        datasources: Mapping[str, Any],
    ) -> AsyncIterator[Mapping[str, Any]]:
        graph = self._compile(datasources)
        async for event_item in graph.astream_events(state, self._config(thread_id), version="v2"):
            yield event_item


class _NullRowCounter:
    async def count_tables(
        self,
        *,
        target_table: str,
        shadow_table: str,
        error_table: str,
        target_ds: Any | None = None,
    ) -> TableRowCounts:
        del target_table, shadow_table, error_table, target_ds
        return TableRowCounts()


# ---------------------------------------------------------------------------
# PostgreSQL 连通性探测
# ---------------------------------------------------------------------------
def _pg_port_reachable(database_url: str, timeout: float = 0.8) -> bool:
    parsed = urlsplit(database_url.replace("postgresql+asyncpg://", "postgresql://", 1))
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Pytest Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def backend_root() -> Path:
    return BACKEND_ROOT


@pytest.fixture(scope="session")
def pg_dsn_available() -> str | None:
    """会话级检测本地 PostgreSQL 是否可达；不可达返回 ``None``。"""
    raw = Settings().control_database_url
    if not _pg_port_reachable(raw):
        return None
    return raw


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    """完全隔离宿主机环境变量的测试配置。"""
    get_settings.cache_clear()
    allowed_root = tmp_path / "metadata_files"
    allowed_root.mkdir(parents=True, exist_ok=True)
    return Settings(
        _env_file=None,
        app_env="test",
        aes_gcm_master_key_b64=TEST_AES_KEY_B64,
        jwt_secret_key=TEST_JWT_SECRET,
        metadata_file_allowed_root=str(allowed_root),
        etl_llm_provider="DETERMINISTIC",
    )


@pytest.fixture()
def aes_gcm_key() -> bytes:
    return TEST_AES_KEY_BYTES


@pytest.fixture()
def aes_gcm_envelope(aes_gcm_key: bytes) -> AesGcmEnvelope:
    return AesGcmEnvelope(key=aes_gcm_key)


@pytest.fixture()
async def db_session(pg_dsn_available: str | None) -> AsyncIterator[AsyncSession]:
    """本地 PostgreSQL 事务回滚会话；PG 不可达或未建表时自动跳过。"""
    if not pg_dsn_available:
        pytest.skip("本地 PostgreSQL 不可达，跳过 PG 事务回滚用例")

    engine = create_async_engine(pg_dsn_available, pool_pre_ping=True)
    try:
        async with engine.connect() as probe_conn:
            has_tenants = await probe_conn.run_sync(
                lambda sync_conn: sa.inspect(sync_conn).has_table("tenants")
            )
        if not has_tenants:
            pytest.skip("本地 PostgreSQL 尚未执行 Alembic 迁移")

        async with engine.connect() as conn:
            trans = await conn.begin()
            session = AsyncSession(
                bind=conn,
                expire_on_commit=False,
                autoflush=False,
                join_transaction_mode="create_savepoint",
            )
            try:
                yield session
            finally:
                await session.close()
                await trans.rollback()
    finally:
        await engine.dispose()


@pytest.fixture()
async def sqlite_db() -> AsyncIterator[SqliteAsyncSessionAdapter]:
    """离线全量 ORM 内存 SQLite 异步会话（含 4 个演示角色种子数据）。"""
    engine, adapter = create_sqlite_async_session()
    try:
        await seed_control_plane(adapter)
        await adapter.commit()
        yield adapter
    finally:
        await adapter.close()
        engine.dispose()


@pytest.fixture()
def graph_runner() -> InMemoryLangGraphRunner:
    return InMemoryLangGraphRunner()


@pytest.fixture()
async def async_client(
    settings: Settings,
    sqlite_db: SqliteAsyncSessionAdapter,
    graph_runner: InMemoryLangGraphRunner,
) -> AsyncIterator[httpx.AsyncClient]:
    """FastAPI ``AsyncClient``，注入隔离配置、内存 SQLite 会话与内存 LangGraphRunner。"""
    application = create_app(settings=settings)
    event_bus = InMemoryStudioEventBus()

    async def _override_db() -> AsyncIterator[SqliteAsyncSessionAdapter]:
        yield sqlite_db

    def _override_stream_factory() -> Callable[[], Any]:
        @asynccontextmanager
        async def scope() -> AsyncIterator[StudioService]:
            yield StudioService(db=sqlite_db, runner=graph_runner, event_bus=event_bus)

        return scope

    application.dependency_overrides[get_settings] = lambda: settings
    application.dependency_overrides[get_db] = _override_db
    application.dependency_overrides[get_graph_runner] = lambda: graph_runner
    application.dependency_overrides[get_studio_event_bus] = lambda: event_bus
    application.dependency_overrides[get_studio_stream_factory] = _override_stream_factory
    application.dependency_overrides[execution_table_row_counter] = lambda: _NullRowCounter()
    application.dependency_overrides[_get_redis_client] = lambda: None

    transport = ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


def auth_headers_for(user: UserContext, settings: Settings) -> dict[str, str]:
    """为测试用户签发 Bearer Token 请求头。"""
    token = create_access_token(user, settings=settings)
    return {"Authorization": f"Bearer {token}"}
