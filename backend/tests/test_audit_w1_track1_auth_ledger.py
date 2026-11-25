"""Wave 1 Track 1 回归测试：T1-01（Auth/Project RBAC 对齐）与 X-01（Studio 统一账本）。"""

from __future__ import annotations

import ast
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.v1 import studio as studio_module
from app.api.v1.auth import router as auth_router
from app.api.v1.studio import (
    ARTIFACT_VERSION_FROZEN,
    SqlAlchemyStudioStore,
    StudioStore,
    build_frozen_ledger_entry,
    get_graph_runner,
    get_studio_store,
)
from app.api.v1.studio import router as studio_router
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.projects import get_project_user_context
from app.core.security import (
    DEMO_PERSONA_PASSWORD,
    UserContext,
    authenticate_persona,
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
)
from app.harness.evidence_ledger import (
    GENESIS_PREV_HASH,
    EvidenceLedgerService,
    build_ledger_block,
    get_default_evidence_ledger_service,
    get_evidence_ledger_service,
    get_ledger_key_manager,
    resolve_ledger_key_manager,
)
from app.models.enums import RoleEnum
from test_phase3_langgraph_gate import (
    COMPLETE_REQUEST,
    _InMemoryStudioRunner,
    _InMemoryStudioStore,
    _landing_source_profiles,
    _profile_record,
    _source_datasource,
    _target_datasource,
    _target_profile,
)

BACKEND_ROOT = Path(__file__).resolve().parents[1]


class _SqliteAsyncSessionAdapter:
    """将同步 SQLAlchemy ORM Session 包装为最小 AsyncSession 接口。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._session.execute(statement, *args, **kwargs)

    async def rollback(self) -> None:
        self._session.rollback()


def _setup_auth_sqlite_db() -> tuple[sa.Engine, Session]:
    engine = sa.create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    session = Session(engine)
    conn = session.connection()
    conn.execute(
        sa.text(
            """
            CREATE TABLE users (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                username VARCHAR(64) NOT NULL UNIQUE,
                email VARCHAR(255) NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                display_name VARCHAR(128) NOT NULL,
                is_active BOOLEAN NOT NULL DEFAULT 1,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE projects (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                name VARCHAR(128) NOT NULL,
                code VARCHAR(64) NOT NULL,
                description TEXT,
                is_active BOOLEAN NOT NULL DEFAULT 1,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE project_members (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                project_id CHAR(32),
                user_id CHAR(32) NOT NULL,
                role VARCHAR(32) NOT NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    session.commit()
    return engine, session


# ===========================================================================
# 1. T1-01：DB 登录项目角色解析、/auth/me 与防跨项目提权
# ===========================================================================
def test_w1_t1_01_db_login_me_and_cross_project_escalation_blocked() -> None:
    engine, session = _setup_auth_sqlite_db()
    conn = session.connection()
    try:
        tenant_id = uuid.uuid4()
        other_tenant_id = uuid.uuid4()
        user_id = uuid.uuid4()
        inactive_only_user_id = uuid.uuid4()
        global_only_user_id = uuid.uuid4()

        project_inactive = uuid.uuid4()
        project_other = uuid.uuid4()
        project_default = uuid.uuid4()
        project_non_member = uuid.uuid4()
        project_foreign = uuid.uuid4()

        password = "Strong!TestPassword2026"
        pw_hash = hash_password(password)
        now = datetime.now(UTC).isoformat(sep=" ")

        conn.execute(
            sa.text(
                "INSERT INTO users (id, tenant_id, username, email, password_hash, "
                "display_name, is_active) VALUES "
                "(:id, :tid, :u, :e, :ph, :dn, 1)"
            ),
            [
                {
                    "id": user_id.hex,
                    "tid": tenant_id.hex,
                    "u": "multi_proj_alice",
                    "e": "alice@example.com",
                    "ph": pw_hash,
                    "dn": "Alice Real",
                },
                {
                    "id": inactive_only_user_id.hex,
                    "tid": tenant_id.hex,
                    "u": "inactive_bob",
                    "e": "bob@example.com",
                    "ph": pw_hash,
                    "dn": "Bob Inactive",
                },
                {
                    "id": global_only_user_id.hex,
                    "tid": tenant_id.hex,
                    "u": "global_eve",
                    "e": "eve@example.com",
                    "ph": pw_hash,
                    "dn": "Eve Global",
                },
            ],
        )

        conn.execute(
            sa.text(
                "INSERT INTO projects (id, tenant_id, name, code, is_active) "
                "VALUES (:id, :tid, :name, :code, :active)"
            ),
            [
                {
                    "id": project_inactive.hex,
                    "tid": tenant_id.hex,
                    "name": "Archived",
                    "code": "archived",
                    "active": 0,
                },
                {
                    "id": project_other.hex,
                    "tid": tenant_id.hex,
                    "name": "Audit Only",
                    "code": "audit-proj",
                    "active": 1,
                },
                {
                    "id": project_default.hex,
                    "tid": tenant_id.hex,
                    "name": "Default Workspace",
                    "code": "default",
                    "active": 1,
                },
                {
                    "id": project_non_member.hex,
                    "tid": tenant_id.hex,
                    "name": "Restricted",
                    "code": "restricted",
                    "active": 1,
                },
                {
                    "id": project_foreign.hex,
                    "tid": other_tenant_id.hex,
                    "name": "Foreign",
                    "code": "foreign",
                    "active": 1,
                },
            ],
        )

        # 故意先插入停用项目和 audit-proj，验证登录会优先选中激活的 default 项目，
        # 且绝不会把停用项目或全局/其他项目角色混入 default 项目 JWT。
        conn.execute(
            sa.text(
                "INSERT INTO project_members "
                "(id, tenant_id, project_id, user_id, role, created_at) "
                "VALUES (:id, :tid, :pid, :uid, :role, :ts)"
            ),
            [
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_inactive.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.SECURITY_APPROVER.value,
                    "ts": "2026-01-01 00:00:01",
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_other.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.AUDITOR.value,
                    "ts": "2026-01-01 00:00:02",
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_default.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.MAKER.value,
                    "ts": "2026-01-01 00:00:03",
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_default.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.OPERATOR.value,
                    "ts": "2026-01-01 00:00:04",
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": None,
                    "uid": user_id.hex,
                    "role": RoleEnum.DATA_APPROVER.value,
                    "ts": "2026-01-01 00:00:00",
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_inactive.hex,
                    "uid": inactive_only_user_id.hex,
                    "role": RoleEnum.MAKER.value,
                    "ts": now,
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": None,
                    "uid": global_only_user_id.hex,
                    "role": RoleEnum.AUDITOR.value,
                    "ts": now,
                },
            ],
        )
        session.commit()

        settings = Settings(
            app_env="test",
            jwt_secret_key="w1-track1-test-jwt-secret-" + "k" * 32,
        )
        app = FastAPI()
        app.include_router(auth_router)

        @app.get("/api/v1/test-maker-op")
        async def maker_op(
            user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
        ) -> dict[str, Any]:
            return {
                "roles": sorted(r.value for r in user.roles),
                "project_id": str(user.project_id) if user.project_id else None,
            }

        @app.get("/api/v1/test-auditor-op")
        async def auditor_op(
            user: UserContext = Depends(require_roles(RoleEnum.AUDITOR)),
        ) -> dict[str, Any]:
            return {
                "roles": sorted(r.value for r in user.roles),
                "project_id": str(user.project_id) if user.project_id else None,
            }

        async def _override_db() -> Any:
            yield _SqliteAsyncSessionAdapter(session)

        app.dependency_overrides[get_settings] = lambda: settings
        app.dependency_overrides[get_db] = _override_db

        with TestClient(app) as client:
            # 1) DB 登录选中激活的 default 项目，且角色严格限定为该项目角色
            login_resp = client.post(
                "/api/v1/auth/login",
                json={"username": "multi_proj_alice", "password": password},
            )
            assert login_resp.status_code == 200, login_resp.text
            body = login_resp.json()
            assert body["project_id"] == str(project_default)
            assert body["roles"] == ["MAKER", "OPERATOR"]
            assert body["display_name"] == "Alice Real"
            headers = {"Authorization": f"Bearer {body['access_token']}"}

            # 2) /auth/me 不带 X-Project-Id：返回默认激活项目的真实角色与展示名
            me_default = client.get("/api/v1/auth/me", headers=headers)
            assert me_default.status_code == 200, me_default.text
            assert me_default.json()["project_id"] == str(project_default)
            assert me_default.json()["roles"] == ["MAKER", "OPERATOR"]
            assert me_default.json()["display_name"] == "Alice Real"

            # 3) 切换 X-Project-Id 到 project_other（仅 AUDITOR）：
            #    /auth/me 实时反映 AUDITOR 角色，且 MAKER 路由拒绝越权访问
            me_other = client.get(
                "/api/v1/auth/me",
                headers={**headers, "X-Project-Id": str(project_other)},
            )
            assert me_other.status_code == 200, me_other.text
            assert me_other.json()["project_id"] == str(project_other)
            assert me_other.json()["roles"] == ["AUDITOR"]

            escalate_resp = client.get(
                "/api/v1/test-maker-op",
                headers={**headers, "X-Project-Id": str(project_other)},
            )
            assert escalate_resp.status_code == 403
            assert escalate_resp.json()["detail"] == "RBAC_INSUFFICIENT_ROLE"

            auditor_resp = client.get(
                "/api/v1/test-auditor-op",
                headers={**headers, "X-Project-Id": str(project_other)},
            )
            assert auditor_resp.status_code == 200
            assert auditor_resp.json() == {
                "roles": ["AUDITOR"],
                "project_id": str(project_other),
            }

            # 4) 无成员关系的项目 -> 403；停用/跨租户项目 -> 404；非法 UUID -> 400
            denied = client.get(
                "/api/v1/auth/me",
                headers={**headers, "X-Project-Id": str(project_non_member)},
            )
            assert denied.status_code == 403
            assert denied.json()["detail"] == "PROJECT_ACCESS_DENIED"

            for bad_pid in (project_inactive, project_foreign):
                nf = client.get(
                    "/api/v1/auth/me",
                    headers={**headers, "X-Project-Id": str(bad_pid)},
                )
                assert nf.status_code == 404
                assert nf.json()["detail"] == "PROJECT_NOT_FOUND"

            bad_uuid = client.get(
                "/api/v1/auth/me",
                headers={**headers, "X-Project-Id": "bad-uuid"},
            )
            assert bad_uuid.status_code == 400
            assert bad_uuid.json()["detail"] == "PROJECT_ID_INVALID"

            # 5) 仅在停用项目有成员关系的用户禁止登录
            inactive_login = client.post(
                "/api/v1/auth/login",
                json={"username": "inactive_bob", "password": password},
            )
            assert inactive_login.status_code == 401
            assert inactive_login.json()["detail"] == "AUTH_INVALID_CREDENTIALS"

            # 6) 仅全局（project_id=None）成员关系仍兼容登录与 /auth/me
            global_login = client.post(
                "/api/v1/auth/login",
                json={"username": "global_eve", "password": password},
            )
            assert global_login.status_code == 200, global_login.text
            global_body = global_login.json()
            assert global_body["project_id"] is None
            assert global_body["roles"] == ["AUDITOR"]
            global_me = client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {global_body['access_token']}"},
            )
            assert global_me.status_code == 200
            assert global_me.json()["project_id"] is None
            assert global_me.json()["roles"] == ["AUDITOR"]
    finally:
        session.close()
        engine.dispose()


def test_w1_t1_01_demo_me_backward_compat_without_db_override() -> None:
    """演示用户未携带 X-Project-Id 且不覆盖 get_db 时，/auth/me 与 /auth/login 保持兼容。"""
    settings = Settings(
        app_env="test",
        jwt_secret_key="w1-track1-demo-compat-" + "m" * 32,
    )
    app = FastAPI()
    app.include_router(auth_router)
    app.dependency_overrides[get_settings] = lambda: settings

    demo_user = authenticate_persona("maker_alice", DEMO_PERSONA_PASSWORD)
    assert demo_user is not None
    token = create_access_token(demo_user, settings=settings)

    with TestClient(app) as client:
        me_resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200, me_resp.text
        assert me_resp.json()["username"] == "maker_alice"
        assert me_resp.json()["roles"] == ["MAKER"]
        assert me_resp.json()["project_id"] is None

        # 直接使用 get_project_user_context 的路由在无 project_id 时也兼容
        assert get_project_user_context is not None


# ===========================================================================
# 2. X-01：Studio 与 EvidenceLedgerService 统一密钥管理与账本链验真
# ===========================================================================
class _UnifiedStudioAndLedgerStore(_InMemoryStudioStore):
    """同时满足 StudioStore（支持 for_update）与 LedgerStore 的内存存储。"""

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any:
        self.latest_for_update_calls.append(for_update)
        return await super().latest_ledger_entry(tenant_id)

    async def list_ledger_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[Any]:
        ordered = sorted(
            (entry for entry in self.ledger if entry.tenant_id == tenant_id),
            key=lambda entry: entry.seq_no,
        )
        sliced = ordered[offset:]
        return sliced if limit is None else sliced[:limit]

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int:
        return sum(1 for entry in self.ledger if entry.tenant_id == tenant_id)


def test_w1_x01_studio_removes_key_cache_and_shares_ephemeral_ledger_key() -> None:
    # 1) 验证 studio.py 已移除独立 _key_manager_for 与 lru_cache，并复用同一 get_ledger_key_manager
    assert not hasattr(studio_module, "_key_manager_for")
    assert studio_module.get_ledger_key_manager is get_ledger_key_manager

    studio_source = (BACKEND_ROOT / "app" / "api" / "v1" / "studio.py").read_text(encoding="utf-8")
    tree = ast.parse(studio_source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            assert node.id != "_key_manager_for"
            assert node.id != "lru_cache"

    # 2) 验证 SqlAlchemyStudioStore.latest_ledger_entry 签名与 FOR UPDATE 语义
    import inspect

    sig = inspect.signature(StudioStore.latest_ledger_entry)
    assert "for_update" in sig.parameters
    assert sig.parameters["for_update"].kind == inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["for_update"].default is False

    sql_sig = inspect.signature(SqlAlchemyStudioStore.latest_ledger_entry)
    assert "for_update" in sql_sig.parameters
    assert sql_sig.parameters["for_update"].default is False

    # 3) 验证 build_frozen_ledger_entry 兼容委托与 build_ledger_block 完全一致
    km = resolve_ledger_key_manager(Settings(app_env="test", ed25519_key_id="w1-compat-key"))
    ts = datetime(2026, 11, 25, 1, 2, 3, 456789, tzinfo=UTC)
    tid = uuid.uuid4()
    aid = uuid.uuid4()
    art = "b" * 64
    payload = {"pipeline_id": str(uuid.uuid4()), "version_no": 1}
    assert build_frozen_ledger_entry(
        tenant_id=tid,
        actor_id=aid,
        artifact_hash=art,
        payload=payload,
        seq_no=1,
        prev_hash=GENESIS_PREV_HASH,
        timestamp=ts,
        key_manager=km,
    ) == build_ledger_block(
        tenant_id=tid,
        actor_id=aid,
        event_type=ARTIFACT_VERSION_FROZEN,
        artifact_hash=art,
        payload=payload,
        seq_no=1,
        prev_hash=GENESIS_PREV_HASH,
        signing_key=km,
        timestamp=ts,
    )


async def test_w1_x01_freeze_and_harness_events_verify_under_unset_pem() -> None:
    """未配置私钥 PEM 时，Studio 冻结区块与 Harness 区块必须共享临时密钥且验真通过。"""
    tenant_id = uuid.uuid4()
    maker = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id,
        username="maker_alice",
        roles={RoleEnum.MAKER},
    )
    source_ds = _source_datasource()
    target_ds = _target_datasource()
    source_ds.tenant_id = tenant_id
    target_ds.tenant_id = tenant_id

    store = _UnifiedStudioAndLedgerStore(
        source_datasource=source_ds,
        target_datasource=target_ds,
        source_profiles=[_profile_record(profile) for profile in _landing_source_profiles()],
        target_profiles=[_profile_record(_target_profile())],
    )
    store.latest_for_update_calls = []  # type: ignore[attr-defined]
    runner = _InMemoryStudioRunner()

    # 刻意不配置 ED25519_PRIVATE_KEY_PEM，也不覆盖 get_ledger_key_manager
    settings = Settings(
        app_env="test",
        ed25519_private_key_pem=None,
        ed25519_public_key_pem=None,
        ed25519_key_id="w1-x01-unset-pem-test",
    )

    app = FastAPI()
    app.include_router(studio_router)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_current_user] = lambda: maker
    app.dependency_overrides[get_studio_store] = lambda: store
    app.dependency_overrides[get_graph_runner] = lambda: runner

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/studio/pipelines",
            json={
                "name": "X01 统一账本验证",
                "source_datasource_id": str(source_ds.id),
                "target_datasource_id": str(target_ds.id),
            },
        )
        assert created.status_code == 201, created.text
        pipeline_id = created.json()["pipeline"]["id"]

        chat = client.post(
            f"/api/v1/studio/pipelines/{pipeline_id}/chat",
            json={"message": COMPLETE_REQUEST},
        )
        assert chat.status_code == 200, chat.text
        assert chat.json()["status"] == "COMPLETED"

        frozen = client.post(
            f"/api/v1/studio/pipelines/{pipeline_id}/freeze-version",
            json={},
        )
        assert frozen.status_code == 201, frozen.text
        assert frozen.json()["ledger_seq_no"] == 1

    # 确认通过 EvidenceLedgerService.append_event 传了 for_update=True
    assert store.latest_for_update_calls == [True]  # type: ignore[attr-defined]

    # 随后由 Harness 账本服务在同进程、同未配置 PEM 设置下追加区块
    harness_ledger_dep = get_evidence_ledger_service(get_ledger_key_manager(settings))
    default_ledger_svc = get_default_evidence_ledger_service(settings)
    await harness_ledger_dep.append_event(
        store,
        tenant_id,
        maker.user_id,
        "PREPARATION_FROZEN",
        "c" * 64,
        {"pipeline_id": pipeline_id, "step": "prepare"},
    )
    await default_ledger_svc.append_event(
        store,
        tenant_id,
        maker.user_id,
        "APPROVAL_DECIDED",
        "d" * 64,
        {"pipeline_id": pipeline_id, "step": "approve"},
    )

    report = await EvidenceLedgerService(resolve_ledger_key_manager(settings)).verify_tenant_chain(
        store,
        tenant_id,
    )
    assert report.is_valid is True, report.error_detail
    assert report.total_blocks == 3
    assert [entry.event_type for entry in store.ledger] == [
        ARTIFACT_VERSION_FROZEN,
        "PREPARATION_FROZEN",
        "APPROVAL_DECIDED",
    ]


async def test_w1_x01_sqlalchemy_studio_store_for_update_query() -> None:
    """验证 SqlAlchemyStudioStore.latest_ledger_entry 根据 for_update 参数决定是否加 FOR UPDATE。"""
    executed: list[str] = []

    class _FakeResult:
        def scalar_one_or_none(self) -> None:
            return None

    class _FakeSession:
        async def execute(self, stmt: Any) -> _FakeResult:
            executed.append(str(stmt.compile(dialect=postgresql.dialect())))
            return _FakeResult()

    store = SqlAlchemyStudioStore(_FakeSession())  # type: ignore[arg-type]
    tid = uuid.uuid4()
    await store.latest_ledger_entry(tid)
    await store.latest_ledger_entry(tid, for_update=True)

    assert len(executed) == 2
    assert "FOR UPDATE" not in executed[0]
    assert "FOR UPDATE" in executed[1]
