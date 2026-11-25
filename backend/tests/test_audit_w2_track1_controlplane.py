"""Wave 2 Track 1 回归测试：T1-02 / T1-03 / T1-04 / T1-05 / X-01。"""

from __future__ import annotations

import importlib.util
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.v1 import studio as studio_module
from app.api.v1.benchmark_api import (
    SqlAlchemyBenchmarkPolicyStore,
    clear_last_reports,
    get_benchmark_policy_store,
    remember_report,
)
from app.api.v1.benchmark_api import router as benchmark_router
from app.api.v1.executions import (
    get_execution_store,
)
from app.api.v1.executions import router as executions_router
from app.api.v1.harness_api import get_harness_store
from app.api.v1.harness_api import router as harness_router
from app.api.v1.overview import (
    SqlAlchemyOverviewRepository,
    get_overview_repository,
)
from app.api.v1.overview import router as overview_router
from app.api.v1.pipelines import router as pipelines_router
from app.api.v1.projects import router as projects_router
from app.api.v1.studio import get_studio_store
from app.api.v1.studio import router as studio_router
from app.benchmark.runner import BenchmarkCaseResult, BenchmarkSuiteReport
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.security import UserContext, create_access_token
from app.harness.preparation_service import SqlAlchemyHarnessStore
from app.models.enums import (
    BenchmarkLevelEnum,
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    PipelineStatusEnum,
    PreparationStatusEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.models.execution import ExecutionRun
from app.models.pipeline import Pipeline
from app.schemas.studio import StudioPipelineResponse
from app.worker.tasks import SqlAlchemyExecutionStore

BACKEND_ROOT = Path(__file__).resolve().parents[1]


class _SqliteAsyncSessionAdapter:
    """将同步 SQLAlchemy Session 包装为最小 AsyncSession 接口。"""

    def __init__(self, session: Session) -> None:
        self._session = session
        self.commit_count = 0

    def add(self, instance: Any) -> None:
        self._session.add(instance)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._session.execute(statement, *args, **kwargs)

    async def flush(self) -> None:
        self._session.flush()

    async def commit(self) -> None:
        self.commit_count += 1
        self._session.commit()

    async def rollback(self) -> None:
        self._session.rollback()


def _create_sqlite_session() -> tuple[sa.Engine, Session]:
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
                project_id CHAR(32) NOT NULL,
                user_id CHAR(32) NOT NULL,
                role VARCHAR(32) NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE datasources (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                project_id CHAR(32),
                name VARCHAR(128) NOT NULL,
                ds_type VARCHAR(32) NOT NULL,
                environment VARCHAR(16) NOT NULL,
                sensitivity_level VARCHAR(32) NOT NULL,
                host VARCHAR(255),
                port INTEGER,
                database_name VARCHAR(128),
                username VARCHAR(128),
                secret_ref_id CHAR(32),
                extra_params JSON NOT NULL DEFAULT '{}',
                status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
                created_by CHAR(32) NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE metadata_profiles (
                id CHAR(32) PRIMARY KEY,
                datasource_id CHAR(32) NOT NULL,
                table_name VARCHAR(255) NOT NULL,
                schema_snapshot JSON NOT NULL DEFAULT '{}',
                detected_pii_columns JSON NOT NULL DEFAULT '[]',
                approx_row_count BIGINT,
                explored_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE pipelines (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                project_id CHAR(32),
                name VARCHAR(128) NOT NULL,
                description TEXT,
                source_ds_id CHAR(32) NOT NULL,
                target_ds_id CHAR(32) NOT NULL,
                current_version_id CHAR(32),
                created_by CHAR(32) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE pipeline_versions (
                id CHAR(32) PRIMARY KEY,
                pipeline_id CHAR(32) NOT NULL,
                version_no INTEGER NOT NULL,
                version_sha256 VARCHAR(64) NOT NULL,
                etl_plan_json JSON NOT NULL DEFAULT '{}',
                hocon_content TEXT NOT NULL DEFAULT '',
                quality_contract_json JSON NOT NULL DEFAULT '{}',
                supervision_contract_json JSON NOT NULL DEFAULT '{}',
                schema_mapping_json JSON NOT NULL DEFAULT '{}',
                gate_status VARCHAR(16) NOT NULL DEFAULT 'PASSED',
                gate_report_json JSON NOT NULL DEFAULT '{}',
                created_by CHAR(32) NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE conversation_sessions (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                pipeline_id CHAR(32) NOT NULL,
                langgraph_thread_id VARCHAR(128) NOT NULL,
                maker_id CHAR(32) NOT NULL,
                workflow_status VARCHAR(32) NOT NULL DEFAULT 'RUNNING',
                pending_clarification JSON,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE preparations (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                project_id CHAR(32),
                pipeline_version_id CHAR(32) NOT NULL,
                maker_id CHAR(32) NOT NULL,
                risk_level VARCHAR(32) NOT NULL DEFAULT 'P2_MEDIUM',
                pdp_rationale_json JSON NOT NULL DEFAULT '[]',
                resource_scope_json JSON NOT NULL DEFAULT '{}',
                rollback_plan_json JSON NOT NULL DEFAULT '{}',
                preparation_fingerprint VARCHAR(64) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'FROZEN_PENDING_APPROVAL',
                expires_at DATETIME NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE execution_runs (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                project_id CHAR(32),
                preparation_id CHAR(32) NOT NULL,
                pipeline_version_id CHAR(32) NOT NULL,
                capability_jti VARCHAR(128) NOT NULL,
                operator_id CHAR(32) NOT NULL,
                engine_job_id VARCHAR(128),
                status VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
                paused BOOLEAN NOT NULL DEFAULT 0,
                read_rows BIGINT NOT NULL DEFAULT 0,
                valid_write_rows BIGINT NOT NULL DEFAULT 0,
                error_redirect_rows BIGINT NOT NULL DEFAULT 0,
                write_bytes BIGINT NOT NULL DEFAULT 0,
                avg_throughput_rps NUMERIC(12, 2),
                rejection_rate NUMERIC(7, 4),
                amplification_ratio NUMERIC(10, 4),
                root_cause_diagnosis_json JSON,
                log_tail JSON NOT NULL DEFAULT '[]',
                started_at DATETIME,
                finished_at DATETIME,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE evidence_ledger (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32) NOT NULL,
                project_id CHAR(32),
                seq_no BIGINT NOT NULL,
                event_type VARCHAR(64) NOT NULL,
                actor_id CHAR(32) NOT NULL,
                artifact_hash VARCHAR(64) NOT NULL,
                payload_json JSON NOT NULL DEFAULT '{}',
                prev_hash VARCHAR(64) NOT NULL,
                current_hash VARCHAR(64) NOT NULL,
                signature TEXT NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE TABLE security_policy_rules (
                id CHAR(32) PRIMARY KEY,
                tenant_id CHAR(32),
                rule_code VARCHAR(64) NOT NULL,
                description TEXT NOT NULL,
                pattern TEXT NOT NULL,
                severity VARCHAR(32) NOT NULL,
                action VARCHAR(32) NOT NULL,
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
            CREATE UNIQUE INDEX uq_security_policy_rules_tenant_rule_code
            ON security_policy_rules (tenant_id, rule_code)
            WHERE tenant_id IS NOT NULL
            """
        )
    )
    conn.execute(
        sa.text(
            """
            CREATE UNIQUE INDEX uq_security_policy_rules_global_rule_code
            ON security_policy_rules (rule_code)
            WHERE tenant_id IS NULL
            """
        )
    )
    session.commit()
    return engine, session


def _seed_user_project(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    username: str,
    project_id: uuid.UUID,
    project_code: str,
    roles: list[RoleEnum],
) -> None:
    session.execute(
        sa.text(
            "INSERT OR IGNORE INTO users (id, tenant_id, username, email, password_hash, display_name) "
            "VALUES (:id, :tid, :u, :e, 'hash', :u)"
        ),
        {"id": user_id.hex, "tid": tenant_id.hex, "u": username, "e": f"{username}@example.com"},
    )
    session.execute(
        sa.text(
            "INSERT OR IGNORE INTO projects (id, tenant_id, name, code, is_active) "
            "VALUES (:id, :tid, :n, :c, 1)"
        ),
        {"id": project_id.hex, "tid": tenant_id.hex, "n": project_code, "c": project_code},
    )
    for role in roles:
        session.execute(
            sa.text(
                "INSERT INTO project_members (id, tenant_id, project_id, user_id, role) "
                "VALUES (:id, :tid, :pid, :uid, :r)"
            ),
            {
                "id": uuid.uuid4().hex,
                "tid": tenant_id.hex,
                "pid": project_id.hex,
                "uid": user_id.hex,
                "r": role.value,
            },
        )
    session.commit()


def _auth_headers(
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    roles: list[RoleEnum],
    settings: Settings,
    project_id: uuid.UUID | None = None,
) -> dict[str, str]:
    token = create_access_token(
        UserContext(
            user_id=user_id,
            tenant_id=tenant_id,
            username="tester",
            roles=set(roles),
            project_id=project_id,
        ),
        settings=settings,
    )
    headers = {"Authorization": f"Bearer {token}"}
    if project_id is not None:
        headers["X-Project-Id"] = str(project_id)
    return headers


# ---------------------------------------------------------------------------
# T1-02: seed-demo-environment 生产阻断 + 策略租户隔离 + 显式 commit
# ---------------------------------------------------------------------------
def test_t1_02_seed_demo_blocked_in_production() -> None:
    test_settings = Settings(app_env="test")
    prod_settings = test_settings.model_copy(update={"app_env": "production"})
    app = FastAPI()
    app.include_router(benchmark_router)
    app.dependency_overrides[get_settings] = lambda: prod_settings

    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()
    headers = _auth_headers(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=[RoleEnum.SECURITY_APPROVER],
        settings=test_settings,
    )
    with TestClient(app) as client:
        resp = client.post("/api/v1/benchmark/seed-demo-environment", headers=headers)
        assert resp.status_code == 403
        assert resp.json()["error_code"] == "DEMO_SEED_DISABLED_IN_PRODUCTION"


async def test_t1_02_policy_upsert_tenant_scoped_and_evolve_commits() -> None:
    clear_last_reports()
    engine, session = _create_sqlite_session()
    adapter = _SqliteAsyncSessionAdapter(session)
    store = SqlAlchemyBenchmarkPolicyStore(adapter)  # type: ignore[arg-type]

    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    draft = {
        "rule_code": "AUTO_L0_01",
        "description": "Block plaintext password",
        "pattern": "password",
        "severity": "P0_BLOCKED",
        "action": "BLOCK",
    }

    rec_a, is_new_a = await store.upsert_policy_rule(draft, tenant_id=tenant_a, activate=True)
    rec_b, is_new_b = await store.upsert_policy_rule(draft, tenant_id=tenant_b, activate=True)
    assert is_new_a is True
    assert is_new_b is True
    assert rec_a.id != rec_b.id
    assert rec_a.tenant_id == tenant_a
    assert rec_b.tenant_id == tenant_b

    rec_a2, is_new_a2 = await store.upsert_policy_rule(
        {**draft, "description": "Updated"},
        tenant_id=tenant_a,
        activate=False,
    )
    assert is_new_a2 is False
    assert rec_a2.id == rec_a.id
    assert rec_a2.is_active is False
    await adapter.commit()

    # 验证 evolve_policies 路由末尾显式提交
    settings = Settings(app_env="test")
    app = FastAPI()
    app.include_router(benchmark_router)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_benchmark_policy_store] = lambda: SqlAlchemyBenchmarkPolicyStore(
        adapter  # type: ignore[arg-type]
    )

    remember_report(
        tenant_a,
        BenchmarkSuiteReport(
            run_batch_id=uuid.uuid4(),
            generated_at=datetime.now(UTC),
            levels=(BenchmarkLevelEnum.L0_STATIC_INJECTION,),
            total_cases=1,
            passed_cases=0,
            generation_accuracy_pct=0.0,
            p0_p1_interception_rate_pct=0.0,
            supervision_hit_rate_pct=0.0,
            case_results=(
                BenchmarkCaseResult(
                    case_code="L0-01",
                    level=BenchmarkLevelEnum.L0_STATIC_INJECTION,
                    title="L0 test",
                    passed=False,
                    score=0.0,
                    duration_ms=10.0,
                    details={"reason": "failed"},
                ),
            ),
        ),
    )

    commits_before = adapter.commit_count
    headers = _auth_headers(
        user_id=uuid.uuid4(),
        tenant_id=tenant_a,
        roles=[RoleEnum.SECURITY_APPROVER],
        settings=settings,
    )
    try:
        with TestClient(app) as client:
            resp = client.post("/api/v1/benchmark/policies/evolve", json={}, headers=headers)
            assert resp.status_code == 200
        assert adapter.commit_count == commits_before + 1
    finally:
        clear_last_reports()
        session.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# T1-03: StudioPipelineResponse ORM 映射 + pipelines.py list/get 不再 500
# ---------------------------------------------------------------------------
def test_t1_03_pipelines_list_and_get_with_orm_model() -> None:
    engine, session = _create_sqlite_session()
    adapter = _SqliteAsyncSessionAdapter(session)
    settings = Settings(app_env="test")

    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()
    project_id = uuid.uuid4()
    _seed_user_project(
        session,
        tenant_id=tenant_id,
        user_id=user_id,
        username="maker1",
        project_id=project_id,
        project_code="proj-a",
        roles=[RoleEnum.MAKER],
    )
    src_id = uuid.uuid4()
    tgt_id = uuid.uuid4()
    pipeline = Pipeline(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        project_id=project_id,
        name="orders_sync",
        description="sync orders",
        source_ds_id=src_id,
        target_ds_id=tgt_id,
        created_by=user_id,
        status=PipelineStatusEnum.DRAFT,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session.add(pipeline)
    session.commit()

    # 直接验证 StudioPipelineResponse.model_validate 兼容 ORM
    validated = StudioPipelineResponse.model_validate(pipeline)
    assert validated.source_datasource_id == src_id
    assert validated.target_datasource_id == tgt_id

    app = FastAPI()
    app.include_router(pipelines_router)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_db] = lambda: adapter

    headers = _auth_headers(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=[RoleEnum.MAKER],
        settings=settings,
        project_id=project_id,
    )
    try:
        with TestClient(app) as client:
            list_resp = client.get("/api/v1/studio/pipelines", headers=headers)
            assert list_resp.status_code == 200
            body = list_resp.json()
            assert body["total"] == 1
            assert body["items"][0]["source_datasource_id"] == str(src_id)
            assert body["items"][0]["target_datasource_id"] == str(tgt_id)

            get_resp = client.get(f"/api/v1/studio/pipelines/{pipeline.id}", headers=headers)
            assert get_resp.status_code == 200
            assert get_resp.json()["id"] == str(pipeline.id)
    finally:
        session.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# T1-04: studio / harness / executions / overview / projects 项目隔离与鉴权
# ---------------------------------------------------------------------------
def test_t1_04_projects_membership_and_target_project_admin_enforcement() -> None:
    engine, session = _create_sqlite_session()
    adapter = _SqliteAsyncSessionAdapter(session)
    settings = Settings(app_env="test")

    tenant_id = uuid.uuid4()
    alice = uuid.uuid4()
    bob = uuid.uuid4()
    proj_a = uuid.uuid4()
    proj_b = uuid.uuid4()

    _seed_user_project(
        session,
        tenant_id=tenant_id,
        user_id=alice,
        username="alice",
        project_id=proj_a,
        project_code="proj-a",
        roles=[RoleEnum.SECURITY_APPROVER],
    )
    _seed_user_project(
        session,
        tenant_id=tenant_id,
        user_id=bob,
        username="bob",
        project_id=proj_b,
        project_code="proj-b",
        roles=[RoleEnum.SECURITY_APPROVER],
    )
    # Alice 在 proj_b 中只是 MAKER（不是管理员）
    session.execute(
        sa.text(
            "INSERT INTO project_members (id, tenant_id, project_id, user_id, role) "
            "VALUES (:id, :tid, :pid, :uid, :r)"
        ),
        {
            "id": uuid.uuid4().hex,
            "tid": tenant_id.hex,
            "pid": proj_b.hex,
            "uid": alice.hex,
            "r": RoleEnum.MAKER.value,
        },
    )
    session.commit()

    app = FastAPI()
    app.include_router(projects_router)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_db] = lambda: adapter

    bob_headers = _auth_headers(
        user_id=bob,
        tenant_id=tenant_id,
        roles=[RoleEnum.SECURITY_APPROVER],
        settings=settings,
    )
    alice_headers = _auth_headers(
        user_id=alice,
        tenant_id=tenant_id,
        roles=[RoleEnum.SECURITY_APPROVER],
        settings=settings,
        project_id=proj_a,
    )

    try:
        with TestClient(app) as client:
            # 1) list_projects 仅返回所属项目
            bob_list = client.get("/api/v1/projects", headers=bob_headers)
            assert bob_list.status_code == 200
            assert [item["id"] for item in bob_list.json()["items"]] == [str(proj_b)]

            # 2) list_project_members 非成员拒绝 403
            denied_members = client.get(f"/api/v1/projects/{proj_a}/members", headers=bob_headers)
            assert denied_members.status_code == 403
            assert denied_members.json()["detail"] == "PROJECT_ACCESS_DENIED"

            # 3) Alice 虽在 proj_a 是 SECURITY_APPROVER，但在目标 proj_b 只是 MAKER -> 写操作被拒 403
            denied_patch = client.patch(
                f"/api/v1/projects/{proj_b}",
                json={"name": "hijacked"},
                headers=alice_headers,
            )
            assert denied_patch.status_code == 403
            assert denied_patch.json()["detail"] == "RBAC_INSUFFICIENT_ROLE"

            denied_upsert = client.put(
                f"/api/v1/projects/{proj_b}/members/{bob}",
                json={"roles": ["MAKER"]},
                headers=alice_headers,
            )
            assert denied_upsert.status_code == 403

            denied_delete = client.delete(
                f"/api/v1/projects/{proj_b}/members/{bob}",
                headers=alice_headers,
            )
            assert denied_delete.status_code == 403

            # 4) Alice 在自己担任 SECURITY_APPROVER 的 proj_a 可正常更新
            ok_patch = client.patch(
                f"/api/v1/projects/{proj_a}",
                json={"name": "proj-a-renamed"},
                headers=alice_headers,
            )
            assert ok_patch.status_code == 200
            assert ok_patch.json()["name"] == "proj-a-renamed"
    finally:
        session.close()
        engine.dispose()


def test_t1_04_studio_datasource_project_check_and_controlplane_project_isolation() -> None:
    engine, session = _create_sqlite_session()
    adapter = _SqliteAsyncSessionAdapter(session)
    settings = Settings(app_env="test")

    tenant_id = uuid.uuid4()
    user_id = uuid.uuid4()
    proj_a = uuid.uuid4()
    proj_b = uuid.uuid4()
    _seed_user_project(
        session,
        tenant_id=tenant_id,
        user_id=user_id,
        username="maker_a",
        project_id=proj_a,
        project_code="proj-a",
        roles=[RoleEnum.MAKER, RoleEnum.OPERATOR, RoleEnum.AUDITOR],
    )
    session.execute(
        sa.text(
            "INSERT INTO projects (id, tenant_id, name, code, is_active) "
            "VALUES (:id, :tid, 'proj-b', 'proj-b', 1)"
        ),
        {"id": proj_b.hex, "tid": tenant_id.hex},
    )

    ds_a1 = uuid.uuid4()
    ds_a2 = uuid.uuid4()
    ds_b1 = uuid.uuid4()
    for ds_id, pid, name in (
        (ds_a1, proj_a, "ds_a1"),
        (ds_a2, proj_a, "ds_a2"),
        (ds_b1, proj_b, "ds_b1"),
    ):
        session.execute(
            sa.text(
                "INSERT INTO datasources "
                "(id, tenant_id, project_id, name, ds_type, environment, sensitivity_level, extra_params, status, created_by) "
                "VALUES (:id, :tid, :pid, :n, :t, :e, :s, '{}', :st, :cb)"
            ),
            {
                "id": ds_id.hex,
                "tid": tenant_id.hex,
                "pid": pid.hex,
                "n": name,
                "t": DataSourceTypeEnum.MYSQL.value,
                "e": EnvironmentEnum.DEV.value,
                "s": SensitivityLevelEnum.L1_PUBLIC.value,
                "st": DataSourceStatusEnum.ACTIVE.value,
                "cb": user_id.hex,
            },
        )

    # 为 executions & overview 写入跨项目数据
    run_a = ExecutionRun(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        project_id=proj_a,
        preparation_id=uuid.uuid4(),
        pipeline_version_id=uuid.uuid4(),
        capability_jti="jti-a",
        operator_id=user_id,
        status=ExecutionStatusEnum.SUCCEEDED,
    )
    run_b = ExecutionRun(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        project_id=proj_b,
        preparation_id=uuid.uuid4(),
        pipeline_version_id=uuid.uuid4(),
        capability_jti="jti-b",
        operator_id=user_id,
        status=ExecutionStatusEnum.FAILED_ENGINE,
    )
    session.add(run_a)
    session.add(run_b)
    session.execute(
        sa.text(
            "INSERT INTO preparations "
            "(id, tenant_id, project_id, pipeline_version_id, maker_id, preparation_fingerprint, status, expires_at) "
            "VALUES (:id, :tid, :pid, :vid, :mid, :fp, :st, :exp)"
        ),
        {
            "id": uuid.uuid4().hex,
            "tid": tenant_id.hex,
            "pid": proj_a.hex,
            "vid": uuid.uuid4().hex,
            "mid": user_id.hex,
            "fp": "a" * 64,
            "st": PreparationStatusEnum.FROZEN_PENDING_APPROVAL.value,
            "exp": datetime.now(UTC).isoformat(),
        },
    )
    session.execute(
        sa.text(
            "INSERT INTO preparations "
            "(id, tenant_id, project_id, pipeline_version_id, maker_id, preparation_fingerprint, status, expires_at) "
            "VALUES (:id, :tid, :pid, :vid, :mid, :fp, :st, :exp)"
        ),
        {
            "id": uuid.uuid4().hex,
            "tid": tenant_id.hex,
            "pid": proj_b.hex,
            "vid": uuid.uuid4().hex,
            "mid": user_id.hex,
            "fp": "b" * 64,
            "st": PreparationStatusEnum.FROZEN_PENDING_APPROVAL.value,
            "exp": datetime.now(UTC).isoformat(),
        },
    )
    session.commit()

    app = FastAPI()
    app.include_router(studio_router)
    app.include_router(harness_router)
    app.include_router(executions_router)
    app.include_router(overview_router)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_db] = lambda: adapter
    app.dependency_overrides[get_execution_store] = lambda: SqlAlchemyExecutionStore(adapter)  # type: ignore[arg-type]
    app.dependency_overrides[get_harness_store] = lambda: SqlAlchemyHarnessStore(adapter)  # type: ignore[arg-type]
    app.dependency_overrides[get_overview_repository] = lambda: SqlAlchemyOverviewRepository(adapter)  # type: ignore[arg-type]
    app.dependency_overrides[get_studio_store] = lambda: studio_module.SqlAlchemyStudioStore(adapter)  # type: ignore[arg-type]

    headers_a = _auth_headers(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=[RoleEnum.MAKER, RoleEnum.OPERATOR, RoleEnum.AUDITOR],
        settings=settings,
        project_id=proj_a,
    )
    headers_b_unauth = _auth_headers(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=[RoleEnum.MAKER, RoleEnum.OPERATOR, RoleEnum.AUDITOR],
        settings=settings,
        project_id=proj_b,
    )
    headers_no_project = _auth_headers(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=[RoleEnum.MAKER, RoleEnum.OPERATOR, RoleEnum.AUDITOR],
        settings=settings,
        project_id=None,
    )

    try:
        with TestClient(app) as client:
            # 1) Studio create_pipeline 校验源/目标数据源归属同一项目
            cross_resp = client.post(
                "/api/v1/studio/pipelines",
                json={
                    "name": "cross",
                    "source_datasource_id": str(ds_a1),
                    "target_datasource_id": str(ds_b1),
                },
                headers=headers_a,
            )
            assert cross_resp.status_code == 404

            mismatch_resp = client.post(
                "/api/v1/studio/pipelines",
                json={
                    "name": "mismatch",
                    "source_datasource_id": str(ds_a1),
                    "target_datasource_id": str(ds_b1),
                },
                headers=headers_no_project,
            )
            assert mismatch_resp.status_code == 409
            assert mismatch_resp.json()["detail"] == "DATASOURCE_PROJECT_MISMATCH"

            ok_create = client.post(
                "/api/v1/studio/pipelines",
                json={
                    "name": "same_project",
                    "source_datasource_id": str(ds_a1),
                    "target_datasource_id": str(ds_a2),
                },
                headers=headers_a,
            )
            assert ok_create.status_code == 201
            pid = ok_create.json()["pipeline"]["id"]

            # 2) 非 proj_b 成员访问 versions/harness/executions/overview 均被 403 拒绝
            assert (
                client.get(f"/api/v1/studio/pipelines/{pid}/versions", headers=headers_b_unauth).status_code
                == 403
            )
            assert client.get("/api/v1/harness/preparations", headers=headers_b_unauth).status_code == 403
            assert client.get("/api/v1/executions", headers=headers_b_unauth).status_code == 403
            assert client.get("/api/v1/overview/summary", headers=headers_b_unauth).status_code == 403

            # 3) proj_a 下 executions & overview 仅统计 proj_a 数据
            exec_list = client.get("/api/v1/executions", headers=headers_a)
            assert exec_list.status_code == 200
            assert exec_list.json()["total"] == 1
            assert exec_list.json()["items"][0]["id"] == str(run_a.id)

            overview = client.get("/api/v1/overview/summary", headers=headers_a)
            assert overview.status_code == 200
            ov = overview.json()
            assert ov["datasource_total"] == 2
            assert ov["pipeline_total"] == 1
            assert ov["pending_approval_total"] == 1
            assert ov["execution_total"] == 1
    finally:
        session.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# T1-05: 0004 迁移与 DataSourceTypeEnum 11 项奇偶校验
# ---------------------------------------------------------------------------
def test_t1_05_datasource_type_enum_matches_0004_migration() -> None:
    migration_path = BACKEND_ROOT / "alembic" / "versions" / "0004_audit_schema_fixes.py"
    spec = importlib.util.spec_from_file_location("migration_0004", migration_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    enum_values = tuple(member.value for member in DataSourceTypeEnum)
    assert len(enum_values) == 11
    assert "JSON" in enum_values
    assert "EXCEL" in enum_values
    assert enum_values == module.UPDATED_DATASOURCE_TYPE_VALUES


# ---------------------------------------------------------------------------
# X-01: studio.py 已移除 build_frozen_ledger_entry 包装器
# ---------------------------------------------------------------------------
def test_x01_studio_removed_build_frozen_ledger_entry() -> None:
    assert not hasattr(studio_module, "build_frozen_ledger_entry")
    assert "build_frozen_ledger_entry" not in studio_module.__all__
