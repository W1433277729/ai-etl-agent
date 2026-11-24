"""Wave 0 基础底座回归测试：

1. T1-01：项目级统一鉴权与角色加载（``get_project_user_context`` / ``require_roles``）；
2. X-01 ：``EvidenceLedgerService`` 进程内共享临时密钥与零 AI 红线；
3. 0004 ：Alembic 迁移与 ORM 元数据一致性（T1-05 / X-02 / T3-04 / T1-02）；
4. T2-01/T2-03：``Settings`` 新增的元数据文件根目录、超时与字节上限配置。
"""

from __future__ import annotations

import ast
import importlib.util
import io
import uuid
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateIndex, CreateTable

import app.models.benchmark  # noqa: F401
import app.models.datasource  # noqa: F401
import app.models.execution  # noqa: F401
import app.models.harness  # noqa: F401
import app.models.pipeline  # noqa: F401
import app.models.tenant_user  # noqa: F401
from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.core.projects import (
    get_current_project_id,
    get_project_user_context,
    require_project_roles,
    resolve_project_id,
    resolve_project_user_context,
)
from app.core.security import (
    UserContext,
    create_access_token,
    get_current_user,
    require_roles,
)
from app.harness.evidence_ledger import (
    GENESIS_PREV_HASH,
    EvidenceLedgerService,
    get_default_evidence_ledger_service,
    get_evidence_ledger_service,
    get_ledger_key_manager,
    resolve_ledger_key_manager,
)
from app.models.enums import DataSourceTypeEnum, RoleEnum

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_0004_PATH = BACKEND_ROOT / "alembic" / "versions" / "0004_audit_schema_fixes.py"


def _load_migration_0004() -> Any:
    spec = importlib.util.spec_from_file_location("migration_0004", MIGRATION_0004_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _SqliteAsyncSessionAdapter:
    """将同步 SQLite 连接包装为最小 AsyncSession 接口，用于真实 SQL 查询测试。"""

    def __init__(self, conn: sa.Connection) -> None:
        self._conn = conn

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._conn.execute(statement, *args, **kwargs)


def _setup_sqlite_project_db() -> tuple[sa.Engine, sa.Connection]:
    engine = sa.create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    conn = engine.connect()
    conn.execute(
        sa.text(
            """
            CREATE TABLE projects (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                name VARCHAR(128) NOT NULL,
                code VARCHAR(64) NOT NULL,
                description TEXT,
                is_active BOOLEAN NOT NULL DEFAULT 1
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
                role VARCHAR(32) NOT NULL
            )
            """
        )
    )
    conn.commit()
    return engine, conn


# ===========================================================================
# 1. T1-01：项目级鉴权与跨项目角色切换
# ===========================================================================
def test_wave0_t1_01_project_user_context_switches_roles_and_blocks_escalation() -> None:
    engine, conn = _setup_sqlite_project_db()
    try:
        tenant_id = uuid.uuid4()
        other_tenant_id = uuid.uuid4()
        user_id = uuid.uuid4()
        project_a = uuid.uuid4()
        project_b = uuid.uuid4()
        project_c = uuid.uuid4()
        inactive_project = uuid.uuid4()
        foreign_project = uuid.uuid4()

        conn.execute(
            sa.text(
                "INSERT INTO projects (id, tenant_id, name, code, is_active) "
                "VALUES (:id, :tid, :name, :code, :active)"
            ),
            [
                {
                    "id": project_a.hex,
                    "tid": tenant_id.hex,
                    "name": "Project A",
                    "code": "proj-a",
                    "active": 1,
                },
                {
                    "id": project_b.hex,
                    "tid": tenant_id.hex,
                    "name": "Project B",
                    "code": "proj-b",
                    "active": 1,
                },
                {
                    "id": project_c.hex,
                    "tid": tenant_id.hex,
                    "name": "Project C",
                    "code": "proj-c",
                    "active": 1,
                },
                {
                    "id": inactive_project.hex,
                    "tid": tenant_id.hex,
                    "name": "Inactive",
                    "code": "proj-off",
                    "active": 0,
                },
                {
                    "id": foreign_project.hex,
                    "tid": other_tenant_id.hex,
                    "name": "Foreign",
                    "code": "proj-foreign",
                    "active": 1,
                },
            ],
        )
        conn.execute(
            sa.text(
                "INSERT INTO project_members (id, tenant_id, project_id, user_id, role) "
                "VALUES (:id, :tid, :pid, :uid, :role)"
            ),
            [
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_a.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.MAKER.value,
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_a.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.OPERATOR.value,
                },
                {
                    "id": uuid.uuid4().hex,
                    "tid": tenant_id.hex,
                    "pid": project_b.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.AUDITOR.value,
                },
                # 脏/跨租户成员记录不得越权放行
                {
                    "id": uuid.uuid4().hex,
                    "tid": other_tenant_id.hex,
                    "pid": project_c.hex,
                    "uid": user_id.hex,
                    "role": RoleEnum.MAKER.value,
                },
            ],
        )
        conn.commit()

        settings = Settings(
            app_env="test",
            jwt_secret_key="wave0-test-secret-key-" + "x" * 32,
        )
        jwt_user = UserContext(
            user_id=user_id,
            tenant_id=tenant_id,
            username="alice",
            roles={RoleEnum.MAKER, RoleEnum.OPERATOR},
            project_id=project_a,
        )
        token = create_access_token(jwt_user, settings=settings)

        app = FastAPI()

        @app.get("/maker-only")
        async def maker_only(
            user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
            pid: uuid.UUID | None = Depends(get_current_project_id),
        ) -> dict[str, Any]:
            return {
                "roles": sorted(role.value for role in user.roles),
                "user_project_id": str(user.project_id) if user.project_id else None,
                "resolved_project_id": str(pid) if pid else None,
            }

        @app.get("/auditor-only")
        async def auditor_only(
            user: UserContext = Depends(require_project_roles(RoleEnum.AUDITOR)),
        ) -> dict[str, Any]:
            return {
                "roles": sorted(role.value for role in user.roles),
                "project_id": str(user.project_id) if user.project_id else None,
            }

        @app.get("/context-only")
        async def context_only(
            user: UserContext = Depends(get_project_user_context),
        ) -> dict[str, Any]:
            return {
                "roles": sorted(role.value for role in user.roles),
                "project_id": str(user.project_id) if user.project_id else None,
            }

        async def _override_db() -> Any:
            yield _SqliteAsyncSessionAdapter(conn)

        app.dependency_overrides[get_settings] = lambda: settings
        app.dependency_overrides[get_db] = _override_db

        headers = {"Authorization": f"Bearer {token}"}
        with TestClient(app) as client:
            # 1) 未传 X-Project-Id：使用 token 默认项目 project_a 并加载项目 A 角色
            resp_a = client.get("/maker-only", headers=headers)
            assert resp_a.status_code == 200, resp_a.text
            assert resp_a.json() == {
                "roles": ["MAKER", "OPERATOR"],
                "user_project_id": str(project_a),
                "resolved_project_id": str(project_a),
            }

            # 2) 切换到仅持有 AUDITOR 的项目 B：禁止使用 JWT 中的 MAKER 权限越权
            resp_b_denied = client.get(
                "/maker-only",
                headers={**headers, "X-Project-Id": str(project_b)},
            )
            assert resp_b_denied.status_code == 403
            assert resp_b_denied.json()["detail"] == "RBAC_INSUFFICIENT_ROLE"

            # 3) 切换到项目 B 后可访问 AUDITOR 端点，且 UserContext.roles 被替换为 AUDITOR
            resp_b_ok = client.get(
                "/auditor-only",
                headers={**headers, "X-Project-Id": str(project_b)},
            )
            assert resp_b_ok.status_code == 200
            assert resp_b_ok.json() == {
                "roles": ["AUDITOR"],
                "project_id": str(project_b),
            }

            # 4) 非项目成员（或成员记录 tenant_id 不匹配）-> 403 PROJECT_ACCESS_DENIED
            resp_c = client.get(
                "/context-only",
                headers={**headers, "X-Project-Id": str(project_c)},
            )
            assert resp_c.status_code == 403
            assert resp_c.json()["detail"] == "PROJECT_ACCESS_DENIED"

            # 5) 跨租户或停用项目 -> 404 PROJECT_NOT_FOUND
            for bad_pid in (inactive_project, foreign_project, uuid.uuid4()):
                resp_nf = client.get(
                    "/context-only",
                    headers={**headers, "X-Project-Id": str(bad_pid)},
                )
                assert resp_nf.status_code == 404
                assert resp_nf.json()["detail"] == "PROJECT_NOT_FOUND"

            # 6) 非法 UUID -> 400 PROJECT_ID_INVALID
            resp_bad = client.get(
                "/context-only",
                headers={**headers, "X-Project-Id": "not-a-uuid"},
            )
            assert resp_bad.status_code == 400
            assert resp_bad.json()["detail"] == "PROJECT_ID_INVALID"
    finally:
        conn.close()
        engine.dispose()


async def test_wave0_t1_01_backward_compat_without_project_id() -> None:
    """未携带 X-Project-Id 且 token 无 project_id 时，兼容全局/演示上下文且不查库。"""

    class _FailIfQueriedSession:
        async def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("project_id 为 None 时不应查询数据库")

    user = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        username="demo_maker",
        roles={RoleEnum.MAKER},
        project_id=None,
    )
    resolved = await resolve_project_user_context(_FailIfQueriedSession(), user, None)
    assert resolved == user
    assert await resolve_project_id(_FailIfQueriedSession(), user, None) is None

    app = FastAPI()

    @app.get("/compat")
    async def compat(
        current: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    ) -> dict[str, Any]:
        return {"username": current.username, "project_id": current.project_id}

    app.dependency_overrides[get_current_user] = lambda: user
    with TestClient(app) as client:
        resp = client.get("/compat")
        assert resp.status_code == 200
        assert resp.json() == {"username": "demo_maker", "project_id": None}


# ===========================================================================
# 2. X-01：EvidenceLedgerService 进程内共享临时密钥与零 AI 红线
# ===========================================================================
async def test_wave0_x01_shared_ledger_key_manager_and_zero_ai() -> None:
    class _MemStore:
        def __init__(self) -> None:
            self.rows: list[dict[str, Any]] = []

        async def latest_ledger_entry(
            self, tenant_id: uuid.UUID, *, for_update: bool = False
        ) -> Any | None:
            matched = [row for row in self.rows if row["tenant_id"] == tenant_id]
            return matched[-1] if matched else None

        async def add_ledger_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
            saved = {"id": uuid.uuid4(), **entry}
            self.rows.append(saved)
            return saved

        async def list_ledger_entries(
            self, tenant_id: uuid.UUID, *, limit: int | None = None, offset: int = 0
        ) -> list[dict[str, Any]]:
            matched = sorted(
                (row for row in self.rows if row["tenant_id"] == tenant_id),
                key=lambda r: r["seq_no"],
            )
            sliced = matched[offset:]
            return sliced if limit is None else sliced[:limit]

        async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int:
            return sum(1 for row in self.rows if row["tenant_id"] == tenant_id)

    settings = Settings(
        app_env="test",
        ed25519_private_key_pem=None,
        ed25519_public_key_pem=None,
        ed25519_key_id="wave0-shared-ephemeral-key",
    )
    km_direct = resolve_ledger_key_manager(settings)
    km_dep = get_ledger_key_manager(settings)
    default_svc = get_default_evidence_ledger_service(settings)
    dep_svc = get_evidence_ledger_service(km_dep)

    assert km_direct is km_dep
    assert default_svc.signing_key is km_direct
    assert dep_svc.signing_key is km_direct
    assert km_direct.export_public_key_pem() == default_svc.signing_key.export_public_key_pem()

    store = _MemStore()
    tenant_id = uuid.uuid4()
    actor_id = uuid.uuid4()
    await dep_svc.append_event(
        store,
        tenant_id,
        actor_id,
        "ARTIFACT_VERSION_FROZEN",
        GENESIS_PREV_HASH,
        {"version": 1},
    )
    await default_svc.append_event(
        store,
        tenant_id,
        actor_id,
        "PREPARATION_FROZEN",
        "a" * 64,
        {"prep": 1},
    )
    report = await EvidenceLedgerService(resolve_ledger_key_manager(settings)).verify_tenant_chain(
        store, tenant_id
    )
    assert report.is_valid is True
    assert report.total_blocks == 2

    # 零 AI 红线检查：harness/evidence_ledger.py 严禁导入 LLM 模块
    ledger_source = (BACKEND_ROOT / "app" / "harness" / "evidence_ledger.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(ledger_source)
    imported_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.append(node.module)
    for mod in imported_modules:
        lowered = mod.lower()
        assert "llm" not in lowered
        assert "openai" not in lowered
        assert "anthropic" not in lowered
        assert "langchain" not in lowered


# ===========================================================================
# 3. Alembic 0004 & ORM 元数据一致性（T1-05 / X-02 / T3-04 / T1-02）
# ===========================================================================
def test_wave0_0004_migration_metadata_and_pg_ddl() -> None:
    migration = _load_migration_0004()
    assert migration.revision == "0004_audit_schema_fixes"
    assert migration.down_revision == "0003_ops_control_and_schedules"
    assert set(migration.UPDATED_DATASOURCE_TYPE_VALUES) == {e.value for e in DataSourceTypeEnum}
    assert "JSON" in migration.UPDATED_DATASOURCE_TYPE_VALUES
    assert "EXCEL" in migration.UPDATED_DATASOURCE_TYPE_VALUES

    # 验证 ORM 索引定义可在 PG 与 SQLite 方言下编译
    for dialect in (postgresql.dialect(), sqlite.dialect()):
        for table_name in ("preparations", "capability_tokens", "security_policy_rules"):
            table = Base.metadata.tables[table_name]
            ddl = str(CreateTable(table).compile(dialect=dialect))
            assert f"CREATE TABLE {table_name}" in ddl
            for idx in table.indexes:
                idx_ddl = str(CreateIndex(idx).compile(dialect=dialect))
                assert "CREATE" in idx_ddl

    # 验证 ORM 索引名称对齐 0004
    cap_indexes = {idx.name: idx for idx in Base.metadata.tables["capability_tokens"].indexes}
    assert "uq_capability_tokens_submit_preparation_id" in cap_indexes
    assert cap_indexes["uq_capability_tokens_submit_preparation_id"].unique is True

    prep_indexes = {idx.name: idx for idx in Base.metadata.tables["preparations"].indexes}
    assert "uq_preparations_active_fingerprint" in prep_indexes
    assert prep_indexes["uq_preparations_active_fingerprint"].unique is True

    policy_indexes = {
        idx.name: idx for idx in Base.metadata.tables["security_policy_rules"].indexes
    }
    assert "uq_security_policy_rules_tenant_rule_code" in policy_indexes
    assert "uq_security_policy_rules_global_rule_code" in policy_indexes
    assert policy_indexes["ix_security_policy_rules_rule_code"].unique is False

    # 离线 PG upgrade/downgrade SQL 验证
    up_buf = io.StringIO()
    up_ctx = MigrationContext.configure(
        url="postgresql://", opts={"as_sql": True, "output_buffer": up_buf}
    )
    migration.op = Operations(up_ctx)
    migration.upgrade()
    up_sql = up_buf.getvalue()
    assert "'JSON'" in up_sql and "'EXCEL'" in up_sql
    assert "DROP CONSTRAINT uq_capability_tokens_preparation_id" in up_sql
    assert "uq_capability_tokens_submit_preparation_id" in up_sql
    assert "DROP CONSTRAINT uq_preparations_preparation_fingerprint" in up_sql
    assert "uq_preparations_active_fingerprint" in up_sql
    assert "uq_security_policy_rules_tenant_rule_code" in up_sql
    assert "uq_security_policy_rules_global_rule_code" in up_sql

    down_buf = io.StringIO()
    down_ctx = MigrationContext.configure(
        url="postgresql://", opts={"as_sql": True, "output_buffer": down_buf}
    )
    migration.op = Operations(down_ctx)
    migration.downgrade()
    down_sql = down_buf.getvalue()
    assert "ADD CONSTRAINT uq_capability_tokens_preparation_id" in down_sql
    assert "ADD CONSTRAINT uq_preparations_preparation_fingerprint" in down_sql
    assert "CREATE UNIQUE INDEX ix_security_policy_rules_rule_code" in down_sql


def test_wave0_0004_live_sqlite_constraints_behavior() -> None:
    """在真实 SQLite 引擎上验证 0004 升级后的全部约束行为与回滚。"""
    migration = _load_migration_0004()
    engine = sa.create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "CREATE TABLE datasources (id TEXT PRIMARY KEY, ds_type VARCHAR(10) NOT NULL)"
            )
        )
        conn.execute(
            sa.text(
                "CREATE TABLE capability_tokens ("
                "jti TEXT PRIMARY KEY, preparation_id TEXT NOT NULL, "
                "tool_name VARCHAR(128) NOT NULL, "
                "CONSTRAINT uq_capability_tokens_preparation_id UNIQUE (preparation_id))"
            )
        )
        conn.execute(
            sa.text(
                "CREATE TABLE preparations ("
                "id TEXT PRIMARY KEY, preparation_fingerprint VARCHAR(64) NOT NULL, "
                "status VARCHAR(32) NOT NULL, "
                "CONSTRAINT uq_preparations_preparation_fingerprint "
                "UNIQUE (preparation_fingerprint))"
            )
        )
        conn.execute(
            sa.text(
                "CREATE TABLE security_policy_rules ("
                "id TEXT PRIMARY KEY, tenant_id TEXT, rule_code VARCHAR(64) NOT NULL)"
            )
        )
        conn.execute(
            sa.text(
                "CREATE UNIQUE INDEX ix_security_policy_rules_rule_code "
                "ON security_policy_rules (rule_code)"
            )
        )

        ctx = MigrationContext.configure(conn)
        migration.op = Operations(ctx)
        migration.upgrade()

        # T1-05: JSON / EXCEL 允许插入；未知类型拒绝
        conn.execute(
            sa.text("INSERT INTO datasources (id, ds_type) VALUES ('d1', 'JSON'), ('d2', 'EXCEL')")
        )
        with pytest.raises(IntegrityError):
            with conn.begin_nested():
                conn.execute(
                    sa.text("INSERT INTO datasources (id, ds_type) VALUES ('d3', 'UNKNOWN_DB')")
                )

        # X-02: 同一 preparation_id 允许 1 枚 execute + 多枚 rollback，但禁止第 2 枚 execute
        conn.execute(
            sa.text(
                "INSERT INTO capability_tokens (jti, preparation_id, tool_name) VALUES "
                "('j1', 'prep-1', 'seatunnel.execute_pipeline'), "
                "('j2', 'prep-1', 'seatunnel.rollback_pipeline'), "
                "('j3', 'prep-1', 'seatunnel.rollback_pipeline')"
            )
        )
        with pytest.raises(IntegrityError):
            with conn.begin_nested():
                conn.execute(
                    sa.text(
                        "INSERT INTO capability_tokens (jti, preparation_id, tool_name) VALUES "
                        "('j4', 'prep-1', 'seatunnel.execute_pipeline')"
                    )
                )

        # T3-04: 终态不阻塞重发，但活跃态不允许同指纹并发
        conn.execute(
            sa.text(
                "INSERT INTO preparations (id, preparation_fingerprint, status) VALUES "
                "('p1', 'fp-1', 'EXPIRED'), "
                "('p2', 'fp-1', 'REJECTED'), "
                "('p3', 'fp-1', 'COMMITTED'), "
                "('p4', 'fp-1', 'FROZEN_PENDING_APPROVAL')"
            )
        )
        with pytest.raises(IntegrityError):
            with conn.begin_nested():
                conn.execute(
                    sa.text(
                        "INSERT INTO preparations (id, preparation_fingerprint, status) VALUES "
                        "('p5', 'fp-1', 'PARTIALLY_APPROVED')"
                    )
                )

        # T1-02: 跨租户与全局允许同 rule_code，但同租户内或全局内禁止重复
        conn.execute(
            sa.text(
                "INSERT INTO security_policy_rules (id, tenant_id, rule_code) VALUES "
                "('r1', 'tenant-a', 'RULE_1'), "
                "('r2', 'tenant-b', 'RULE_1'), "
                "('r3', NULL, 'RULE_1')"
            )
        )
        with pytest.raises(IntegrityError):
            with conn.begin_nested():
                conn.execute(
                    sa.text(
                        "INSERT INTO security_policy_rules (id, tenant_id, rule_code) VALUES "
                        "('r4', 'tenant-a', 'RULE_1')"
                    )
                )
        with pytest.raises(IntegrityError):
            with conn.begin_nested():
                conn.execute(
                    sa.text(
                        "INSERT INTO security_policy_rules (id, tenant_id, rule_code) VALUES "
                        "('r5', NULL, 'RULE_1')"
                    )
                )

        # 验证 downgrade 对称性
        conn.execute(sa.text("DELETE FROM datasources"))
        conn.execute(sa.text("DELETE FROM capability_tokens"))
        conn.execute(sa.text("DELETE FROM preparations"))
        conn.execute(sa.text("DELETE FROM security_policy_rules"))
        migration.downgrade()
    engine.dispose()


# ===========================================================================
# 4. Settings 新增元数据探查限制配置（T2-01 / T2-03）
# ===========================================================================
def test_wave0_settings_metadata_explorer_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    test_settings = Settings(app_env="test")
    assert Path(test_settings.metadata_file_allowed_root) == (
        BACKEND_ROOT / ".pytest-artifacts"
    ).resolve()
    assert test_settings.metadata_fetch_timeout_seconds == 10.0
    assert test_settings.metadata_max_file_bytes == 64 * 1024 * 1024

    dev_settings = Settings(app_env="development")
    assert Path(dev_settings.metadata_file_allowed_root) == (
        BACKEND_ROOT / "data" / "metadata_files"
    ).resolve()
    # 默认根目录绝不能直接暴露 backend/（防止读取 .env）
    assert Path(dev_settings.metadata_file_allowed_root) != BACKEND_ROOT.resolve()

    monkeypatch.setenv("METADATA_FILE_ALLOWED_ROOT", str(tmp_path))
    monkeypatch.setenv("METADATA_FETCH_TIMEOUT_SECONDS", "15")
    monkeypatch.setenv("METADATA_MAX_FILE_BYTES", "1048576")
    get_settings.cache_clear()
    try:
        env_settings = get_settings()
        assert Path(env_settings.metadata_file_allowed_root) == tmp_path.resolve()
        assert env_settings.metadata_fetch_timeout_seconds == 15.0
        assert env_settings.metadata_max_file_bytes == 1048576
    finally:
        get_settings.cache_clear()

    with pytest.raises(ValidationError):
        Settings(app_env="test", metadata_fetch_timeout_seconds=0)
    with pytest.raises(ValidationError):
        Settings(app_env="test", metadata_fetch_timeout_seconds=120)
    with pytest.raises(ValidationError):
        Settings(app_env="test", metadata_max_file_bytes=100)
