"""Phase 1 验收测试。

T1.2 只覆盖 Canonical JSON / SHA256 / Ed25519 / AES-256-GCM 密码学原语；
RBAC 五角色与四眼职责分离（SoD）用例在 T1.4 继续追加到本文件。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
from datetime import timedelta
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel, ValidationError

from app.api.v1.auth import router as auth_router
from app.core.config import Settings, get_settings
from app.core.crypto_canonical import (
    AesGcmEnvelope,
    Ed25519KeyManager,
    canonical_json_bytes,
    compute_sha256_hex,
)
from app.core.security import (
    DEMO_PERSONA_PASSWORD,
    UserContext,
    authenticate_persona,
    create_access_token,
    decode_access_token,
    enforce_separation_of_duties,
    get_current_user_context,
    hash_password,
    require_roles,
    verify_password,
)
from app.models.enums import RoleEnum
from app.models.harness import ApprovalSlot


# ===========================================================================
# Canonical JSON + SHA256
# ===========================================================================
def test_crypto_and_canonical_json() -> None:
    # 1) 任务卡硬性契约
    assert canonical_json_bytes({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'

    # 2) 字典插入顺序无关
    left = {"z": 1, "a": {"y": 2, "x": 3}, "m": [{"b": 1, "a": 2}]}
    right = {"m": [{"a": 2, "b": 1}], "a": {"x": 3, "y": 2}, "z": 1}
    assert canonical_json_bytes(left) == canonical_json_bytes(right)

    # 3) 无空白分隔符、UTF-8 保留非 ASCII
    payload = {"名称": "张三", "金额": 12.5, "ok": True}
    encoded = canonical_json_bytes(payload)
    assert encoded == '{"ok":true,"名称":"张三","金额":12.5}'.encode()
    assert b" " not in encoded

    # 4) SHA256 稳定且与标准库一致
    digest = compute_sha256_hex(payload)
    assert digest == compute_sha256_hex(dict(reversed(list(payload.items()))))
    assert digest == hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    assert len(digest) == 64
    assert all(ch in "0123456789abcdef" for ch in digest)


def test_crypto_and_canonical_json_rejects_nan_and_infinity() -> None:
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_json_bytes({"bad": bad})


def test_crypto_and_canonical_json_supports_pydantic_models() -> None:
    class Example(BaseModel):
        b: int
        a: list[int]

    assert canonical_json_bytes(Example(b=1, a=[2, 3])) == b'{"a":[2,3],"b":1}'


# ===========================================================================
# Ed25519
# ===========================================================================
def test_crypto_and_canonical_json_ed25519_sign_verify(
    ed25519_manager: Ed25519KeyManager,
) -> None:
    message = canonical_json_bytes({"op": "commit", "run": 42})
    signature = ed25519_manager.sign_detached(message)

    assert isinstance(signature, str)
    assert "=" not in signature
    assert "+" not in signature
    assert "/" not in signature

    raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    assert len(raw) == 64

    # 真实 Ed25519：同一消息签名确定，且可被真实 verify 通过
    assert ed25519_manager.verify_detached(message, signature) is True
    assert ed25519_manager.sign_detached(message) == signature

    # 消息被篡改
    assert ed25519_manager.verify_detached(message + b"x", signature) is False

    # 签名被篡改
    tampered = bytearray(raw)
    tampered[0] ^= 0xFF
    tampered_b64 = base64.urlsafe_b64encode(bytes(tampered)).decode("ascii").rstrip("=")
    assert ed25519_manager.verify_detached(message, tampered_b64) is False

    # 非法编码 / 长度错误
    assert ed25519_manager.verify_detached(message, "not-base64!!!") is False
    assert ed25519_manager.verify_detached(message, "") is False
    assert ed25519_manager.verify_detached(message, "AAAA") is False

    # 其他密钥签发的签名不能通过
    other = Ed25519KeyManager()
    assert ed25519_manager.verify_detached(message, other.sign_detached(message)) is False


def test_crypto_and_canonical_json_ed25519_pem_roundtrip(
    ed25519_manager: Ed25519KeyManager,
    ed25519_public_only_manager: Ed25519KeyManager,
) -> None:
    private_pem = ed25519_manager.export_private_key_pem()
    public_pem = ed25519_manager.export_public_key_pem()
    assert "BEGIN PRIVATE KEY" in private_pem
    assert "BEGIN PUBLIC KEY" in public_pem

    message = b"pem-roundtrip-message"
    signature = ed25519_manager.sign_detached(message)

    reloaded = Ed25519KeyManager(
        private_key_pem=private_pem,
        public_key_pem=public_pem,
        key_id="reloaded",
    )
    assert reloaded.key_id == "reloaded"
    assert reloaded.has_private_key is True
    assert reloaded.verify_detached(message, signature) is True

    assert ed25519_public_only_manager.has_private_key is False
    assert ed25519_public_only_manager.verify_detached(message, signature) is True
    with pytest.raises(RuntimeError):
        ed25519_public_only_manager.sign_detached(message)

    # 公私钥不匹配必须拒绝
    other = Ed25519KeyManager()
    with pytest.raises(ValueError):
        Ed25519KeyManager(
            private_key_pem=private_pem,
            public_key_pem=other.export_public_key_pem(),
        )


def test_crypto_and_canonical_json_ed25519_from_env(
    monkeypatch: pytest.MonkeyPatch,
    ed25519_manager: Ed25519KeyManager,
) -> None:
    monkeypatch.setenv("ED25519_PRIVATE_KEY_PEM", ed25519_manager.export_private_key_pem())
    monkeypatch.setenv("ED25519_PUBLIC_KEY_PEM", ed25519_manager.export_public_key_pem())
    monkeypatch.setenv("ED25519_KEY_ID", "env-loaded-key")

    manager = Ed25519KeyManager.from_env()
    assert manager.key_id == "env-loaded-key"
    assert manager.has_private_key is True

    message = b"env-loaded"
    assert manager.verify_detached(message, manager.sign_detached(message)) is True


# ===========================================================================
# AES-256-GCM
# ===========================================================================
def test_crypto_and_canonical_json_aes_gcm_roundtrip(
    aes_gcm_envelope: AesGcmEnvelope,
) -> None:
    plaintext = "vault://kv/data/tenant_1/mysql_prod?password=密文"
    ciphertext, nonce = aes_gcm_envelope.encrypt_secret(plaintext)

    assert isinstance(ciphertext, bytes)
    assert isinstance(nonce, bytes)
    assert len(nonce) == 12
    assert ciphertext != plaintext.encode("utf-8")
    assert aes_gcm_envelope.decrypt_secret(ciphertext, nonce) == plaintext

    # 每次加密使用独立随机 nonce，密文不同但都能解密
    ciphertext2, nonce2 = aes_gcm_envelope.encrypt_secret(plaintext)
    assert nonce2 != nonce
    assert ciphertext2 != ciphertext
    assert aes_gcm_envelope.decrypt_secret(ciphertext2, nonce2) == plaintext

    # 指纹可复现且不泄露密钥
    assert aes_gcm_envelope.key_fingerprint == aes_gcm_envelope.key_fingerprint
    assert len(aes_gcm_envelope.key_fingerprint) == 16


def test_crypto_and_canonical_json_aes_gcm_tamper_detection(
    aes_gcm_envelope: AesGcmEnvelope,
) -> None:
    ciphertext, nonce = aes_gcm_envelope.encrypt_secret("s3cr3t-value")

    tampered = bytearray(ciphertext)
    tampered[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        aes_gcm_envelope.decrypt_secret(bytes(tampered), nonce)

    with pytest.raises(InvalidTag):
        aes_gcm_envelope.decrypt_secret(ciphertext, b"\x00" * 12)

    wrong_key = AesGcmEnvelope(key=b"\x01" * 32)
    with pytest.raises(InvalidTag):
        wrong_key.decrypt_secret(ciphertext, nonce)

    with pytest.raises(ValueError):
        aes_gcm_envelope.decrypt_secret(ciphertext, b"\x00" * 11)


def test_crypto_and_canonical_json_aes_gcm_key_validation() -> None:
    with pytest.raises(ValueError):
        AesGcmEnvelope(key=b"short-key")

    with pytest.raises(TypeError):
        AesGcmEnvelope(key="not-bytes")  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        AesGcmEnvelope(key=bytes(range(32)), key_b64="AAAA")

    envelope = AesGcmEnvelope(key=bytes(range(32)))
    assert envelope.key_fingerprint == hashlib.sha256(bytes(range(32))).hexdigest()[:16]


# ===========================================================================
# Settings 安全约束
# ===========================================================================
def test_crypto_and_canonical_json_settings_ttl_guard() -> None:
    with pytest.raises(ValidationError):
        Settings(app_env="test", capability_token_ttl_seconds=301)
    with pytest.raises(ValidationError):
        Settings(app_env="test", capability_token_ttl_seconds=299)

    settings = Settings(app_env="test", capability_token_ttl_seconds=300)
    assert settings.capability_token_ttl_seconds == 300
    assert settings.capability_replay_ttl_seconds >= settings.capability_token_ttl_seconds


def test_crypto_and_canonical_json_settings_production_requires_keys() -> None:
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            ed25519_private_key_pem=None,
            ed25519_public_key_pem=None,
            aes_gcm_master_key_b64=None,
        )

    signing = Ed25519KeyManager()
    aes_key_b64 = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
    settings = Settings(
        app_env="production",
        ed25519_private_key_pem=signing.export_private_key_pem(),
        ed25519_public_key_pem=signing.export_public_key_pem(),
        aes_gcm_master_key_b64=aes_key_b64,
        jwt_secret_key="a" * 64,
    )
    assert settings.is_production is True


# ===========================================================================
# T1.3 模型与不可篡改触发器
# ===========================================================================
def test_models_and_immutability_triggers() -> None:
    import importlib.util
    import io
    import re
    from pathlib import Path

    from sqlalchemy import UniqueConstraint
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.ext.asyncio import AsyncEngine
    from sqlalchemy.orm import configure_mappers
    from sqlalchemy.schema import CreateTable

    import app.models.benchmark  # noqa: F401
    import app.models.datasource  # noqa: F401
    import app.models.execution  # noqa: F401
    import app.models.harness  # noqa: F401
    import app.models.pipeline  # noqa: F401
    import app.models.tenant_user  # noqa: F401
    from app.core.database import (
        Base,
        create_engine_from_settings,
        get_session_factory,
    )
    from app.models.enums import (
        ExecutionStatusEnum,
        PreparationStatusEnum,
        RiskLevelEnum,
        RoleEnum,
    )

    configure_mappers()

    expected_tables = {
        "tenants",
        "users",
        "projects",
        "project_members",
        "secret_references",
        "datasources",
        "metadata_profiles",
        "pipelines",
        "pipeline_versions",
        "conversation_sessions",
        "conversation_messages",
        "preparations",
        "approval_slots",
        "capability_tokens",
        "transactional_outbox",
        "evidence_ledger",
        "execution_runs",
        "quality_reports",
        "benchmark_cases",
        "benchmark_runs",
        "security_policy_rules",
        "pipeline_schedules",
    }
    assert set(Base.metadata.tables) == expected_tables
    assert len(Base.metadata.tables) == 22

    # 枚举契约
    assert {item.value for item in RoleEnum} == {
        "MAKER",
        "DATA_APPROVER",
        "SECURITY_APPROVER",
        "OPERATOR",
        "AUDITOR",
    }
    assert {item.value for item in RiskLevelEnum} == {
        "P0_BLOCKED",
        "P1_LOW",
        "P2_MEDIUM",
        "P3_HIGH",
    }
    assert {item.value for item in PreparationStatusEnum} == {
        "DRAFT",
        "FROZEN_PENDING_APPROVAL",
        "PARTIALLY_APPROVED",
        "FULLY_APPROVED",
        "REJECTED",
        "COMMITTED",
        "EXPIRED",
    }
    assert {item.value for item in ExecutionStatusEnum} == {
        "QUEUED",
        "STARTING",
        "RUNNING_SHADOW",
        "VERIFYING_QUALITY",
        "SWAPPING_ATOMIC",
        "SUCCEEDED",
        "ABORTED_BY_SUPERVISOR",
        "FAILED_ENGINE",
        "ROLLING_BACK",
        "ROLLED_BACK",
    }

    # 关键列
    required_columns = {
        "pipeline_versions": {
            "id",
            "pipeline_id",
            "version_no",
            "version_sha256",
            "etl_plan_json",
            "hocon_content",
            "quality_contract_json",
            "supervision_contract_json",
            "schema_mapping_json",
            "gate_status",
            "gate_report_json",
            "created_by",
            "created_at",
        },
        "evidence_ledger": {
            "id",
            "tenant_id",
            "seq_no",
            "prev_hash",
            "current_hash",
            "timestamp_iso",
            "actor_id",
            "event_type",
            "artifact_hash",
            "payload_canonical_json",
            "ed25519_signature",
        },
        "preparations": {
            "id",
            "tenant_id",
            "pipeline_version_id",
            "maker_id",
            "pdp_risk_level",
            "preparation_fingerprint",
            "resource_scope_json",
            "data_sensitivity_level",
            "budget_quota_json",
            "rollback_plan_json",
            "status",
            "expires_at",
        },
        "execution_runs": {
            "id",
            "tenant_id",
            "pipeline_version_id",
            "preparation_id",
            "capability_jti",
            "operator_id",
            "engine_job_id",
            "status",
            "read_rows",
            "valid_write_rows",
            "error_redirect_rows",
            "write_bytes",
            "rejection_rate",
        },
        "capability_tokens": {
            "jti",
            "tenant_id",
            "preparation_id",
            "issued_to_operator_id",
            "tool_name",
            "artifact_sha256",
            "payload_json",
            "ed25519_signature",
            "status",
            "issued_at",
            "expires_at",
            "consumed_at",
            "consumed_by_run_id",
        },
        "transactional_outbox": {
            "id",
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "event_type",
            "payload_json",
            "status",
            "retry_count",
            "next_retry_at",
            "created_at",
            "processed_at",
        },
        "quality_reports": {
            "id",
            "execution_run_id",
            "total_read_rows",
            "valid_rows",
            "error_rows",
            "rejection_rate",
            "error_code_distribution",
            "violated_samples_masked",
            "swap_executed",
            "created_at",
        },
    }
    for table_name, columns in required_columns.items():
        actual = {column.name for column in Base.metadata.tables[table_name].columns}
        missing = columns - actual
        assert not missing, f"{table_name} 缺少列: {sorted(missing)}"

    # 联合唯一约束
    def unique_column_sets(table_name: str) -> set[frozenset[str]]:
        table = Base.metadata.tables[table_name]
        return {
            frozenset(column.name for column in constraint.columns)
            for constraint in table.constraints
            if isinstance(constraint, UniqueConstraint)
        }

    assert frozenset({"project_id", "user_id", "role"}) in unique_column_sets("project_members")
    assert frozenset({"preparation_id", "slot_type"}) in unique_column_sets("approval_slots")
    assert frozenset({"pipeline_id", "version_no"}) in unique_column_sets("pipeline_versions")
    assert frozenset({"tenant_id", "seq_no"}) in unique_column_sets("evidence_ledger")
    cap_indexes = {
        index.name: index for index in Base.metadata.tables["capability_tokens"].indexes
    }
    cap_submit_idx = cap_indexes["uq_capability_tokens_submit_preparation_id"]
    assert cap_submit_idx.unique is True
    assert [col.name for col in cap_submit_idx.columns] == ["preparation_id"]
    assert "seatunnel.execute_pipeline" in str(
        cap_submit_idx.dialect_options["postgresql"]["where"]
    )
    assert frozenset({"execution_run_id"}) in unique_column_sets("quality_reports")

    # 所有模型都能编译为 PostgreSQL DDL
    dialect = postgresql.dialect()
    for table in Base.metadata.tables.values():
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert f"CREATE TABLE {table.name}" in ddl

    # 迁移脚本静态契约
    backend_root = Path(__file__).resolve().parents[1]
    migration_path = backend_root / "alembic" / "versions" / "0001_initial_full_schema.py"
    source = migration_path.read_text(encoding="utf-8")

    assert "prevent_immutable_table_mutation" in source
    assert "RAISE EXCEPTION 'Immutable table mutation is strictly forbidden'" in source
    assert "BEFORE UPDATE OR DELETE ON pipeline_versions" in source
    assert "BEFORE UPDATE OR DELETE ON evidence_ledger" in source
    assert "CREATE TRIGGER trg_pipeline_versions_immutable" in source
    assert "CREATE TRIGGER trg_evidence_ledger_immutable" in source
    assert "DROP FUNCTION IF EXISTS prevent_immutable_table_mutation()" in source
    assert "TODO" not in source
    assert "NotImplementedError" not in source
    assert not re.search(r"^\s*pass\s*$", source, flags=re.MULTILINE)

    for table_name in expected_tables - {"projects", "pipeline_schedules"}:
        assert re.search(
            rf'op\.create_table\(\s*"{re.escape(table_name)}"',
            source,
        ), f"迁移缺少表 {table_name}"

    # 项目表由 0002 迁移创建（0001 保持初始 20 表快照不变）。
    migration_0002 = (
        backend_root / "alembic" / "versions" / "0002_projects_project_scope.py"
    ).read_text(encoding="utf-8")
    assert re.search(r'op\.create_table\(\s*"projects"', migration_0002)
    migration_0003 = (
        backend_root / "alembic" / "versions" / "0003_ops_control_and_schedules.py"
    ).read_text(encoding="utf-8")
    assert re.search(r'op\.create_table\(\s*"pipeline_schedules"', migration_0003)

    # 迁移模块导入 + revision 元数据
    spec = importlib.util.spec_from_file_location("migration_0001", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.revision == "0001_initial_full_schema"
    assert migration.down_revision is None
    assert callable(migration.upgrade)
    assert callable(migration.downgrade)
    assert len(migration._INDEXES) >= 40

    # 离线执行 migration.upgrade()，验证真实 DDL 输出（无需数据库）
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    buffer = io.StringIO()
    migration_context = MigrationContext.configure(
        url="postgresql://",
        opts={"as_sql": True, "output_buffer": buffer},
    )
    migration.op = Operations(migration_context)
    migration.upgrade()
    emitted_sql = buffer.getvalue()

    assert emitted_sql.count("CREATE TABLE") == 20
    for table_name in expected_tables - {"projects", "pipeline_schedules"}:
        assert f"CREATE TABLE {table_name}" in emitted_sql
    assert "CREATE OR REPLACE FUNCTION prevent_immutable_table_mutation()" in emitted_sql
    assert "BEFORE UPDATE OR DELETE ON pipeline_versions" in emitted_sql
    assert "BEFORE UPDATE OR DELETE ON evidence_ledger" in emitted_sql
    assert "CREATE TRIGGER trg_pipeline_versions_immutable" in emitted_sql
    assert "CREATE TRIGGER trg_evidence_ledger_immutable" in emitted_sql
    assert "Immutable table mutation is strictly forbidden" in emitted_sql
    assert "fk_pipelines_current_version_id" in emitted_sql
    assert "fk_capability_tokens_consumed_by_run_id" in emitted_sql

    # 异步连接池与 session 工厂
    settings = Settings(app_env="test")
    engine = create_engine_from_settings(settings)
    assert isinstance(engine, AsyncEngine)
    assert engine.url.drivername == "postgresql+asyncpg"
    factory = get_session_factory(engine)
    assert factory.kw["expire_on_commit"] is False
    assert factory.kw["autoflush"] is False
    asyncio.run(engine.dispose())


# ===========================================================================
# T1.4 JWT 认证 / 五角色 RBAC / 职责分离（SoD）
# ===========================================================================
def _test_settings() -> Settings:
    return Settings(
        app_env="test",
        jwt_secret_key="test-jwt-secret-key-" + "a" * 32,
        jwt_expire_minutes=60,
    )


def _demo_user(username: str) -> UserContext:
    user = authenticate_persona(username, DEMO_PERSONA_PASSWORD)
    assert user is not None
    return user


def _auth_client(settings: Settings) -> TestClient:
    app = FastAPI()
    app.include_router(auth_router)
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app)


def test_phase1_auth_demo_personas_and_login() -> None:
    settings = _test_settings()
    with _auth_client(settings) as client:
        resp = client.get("/api/v1/auth/demo-personas")
        assert resp.status_code == 200
        personas = resp.json()
        assert len(personas) == 5
        assert {p["username"] for p in personas} == {
            "maker_alice",
            "checker_data_bob",
            "checker_sec_charlie",
            "operator_dave",
            "auditor_eve",
        }
        for persona in personas:
            assert len(persona["roles"]) == 1
            assert "password" not in persona
            assert "password_hash" not in persona

        for persona in personas:
            resp = client.post(
                "/api/v1/auth/login",
                json={
                    "username": persona["username"],
                    "password": DEMO_PERSONA_PASSWORD,
                },
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["token_type"] == "bearer"
            assert body["access_token"]
            assert body["user_id"] == persona["user_id"]
            assert body["tenant_id"] == persona["tenant_id"]
            assert body["roles"] == persona["roles"]
            assert body["display_name"] == persona["display_name"]

            decoded = decode_access_token(body["access_token"], settings=settings)
            assert str(decoded.user_id) == persona["user_id"]
            assert {role.value for role in decoded.roles} == set(persona["roles"])

        for payload in (
            {"username": "maker_alice", "password": "wrong-password"},
            {"username": "nobody", "password": DEMO_PERSONA_PASSWORD},
        ):
            resp = client.post("/api/v1/auth/login", json=payload)
            assert resp.status_code == 401
            assert resp.json()["detail"] == "AUTH_INVALID_CREDENTIALS"


def test_phase1_auth_me_and_invalid_tokens() -> None:
    settings = _test_settings()
    user = _demo_user("operator_dave")
    token = create_access_token(user, settings=settings)

    with _auth_client(settings) as client:
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["username"] == "operator_dave"
        assert body["roles"] == ["OPERATOR"]
        assert body["user_id"] == str(user.user_id)

        resp = client.get("/api/v1/auth/me")
        assert resp.status_code == 401
        assert resp.json()["detail"] == "AUTH_MISSING_BEARER_TOKEN"

        resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer not-a-jwt"},
        )
        assert resp.status_code == 401
        assert resp.json()["detail"] == "AUTH_INVALID_TOKEN"

        expired = create_access_token(
            user,
            expires_delta=timedelta(seconds=-1),
            settings=settings,
        )
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {expired}"},
        )
        assert resp.status_code == 401
        assert resp.json()["detail"] == "AUTH_TOKEN_EXPIRED"

        assert get_current_user_context(token, settings=settings) == user


def test_phase1_password_hashing() -> None:
    stored = hash_password("S3cret!Password")
    assert stored.startswith("scrypt$")
    assert verify_password("S3cret!Password", stored) is True
    assert verify_password("S3cret!Password2", stored) is False
    assert verify_password("S3cret!Password", "malformed") is False
    assert hash_password("S3cret!Password") != stored


def test_phase1_rbac_require_roles() -> None:
    user = _demo_user("operator_dave")

    allowed_guard = require_roles(RoleEnum.OPERATOR)
    assert asyncio.run(allowed_guard(user)) == user

    denied_guard = require_roles(RoleEnum.AUDITOR)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(denied_guard(user))
    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "RBAC_INSUFFICIENT_ROLE"

    multi_role_guard = require_roles(RoleEnum.AUDITOR, RoleEnum.OPERATOR)
    assert asyncio.run(multi_role_guard(user)) == user

    with pytest.raises(ValueError):
        require_roles()


def test_phase1_sod_self_approval_forbidden() -> None:
    maker_id = uuid4()
    with pytest.raises(HTTPException) as exc_info:
        enforce_separation_of_duties(
            maker_id=maker_id,
            existing_approvals=[],
            current_actor_id=maker_id,
            required_slot_role=RoleEnum.DATA_APPROVER,
            actor_roles={RoleEnum.DATA_APPROVER},
        )
    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN"


def test_phase1_sod_dual_slot_same_person_forbidden() -> None:
    maker_id = uuid4()
    actor_id = uuid4()
    existing = [ApprovalSlot(approver_id=actor_id)]
    with pytest.raises(HTTPException) as exc_info:
        enforce_separation_of_duties(
            maker_id=maker_id,
            existing_approvals=existing,
            current_actor_id=actor_id,
            required_slot_role=RoleEnum.SECURITY_APPROVER,
            actor_roles={RoleEnum.SECURITY_APPROVER},
        )
    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN"


def test_phase1_sod_insufficient_role() -> None:
    maker_id = uuid4()
    actor_id = uuid4()
    with pytest.raises(HTTPException) as exc_info:
        enforce_separation_of_duties(
            maker_id=maker_id,
            existing_approvals=[],
            current_actor_id=actor_id,
            required_slot_role=RoleEnum.SECURITY_APPROVER,
            actor_roles={RoleEnum.DATA_APPROVER},
        )
    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "RBAC_INSUFFICIENT_APPROVAL_ROLE"


def test_phase1_sod_valid_approval_passes() -> None:
    maker_id = uuid4()
    actor_id = uuid4()
    other_approver = uuid4()
    existing = [ApprovalSlot(approver_id=other_approver)]
    result = enforce_separation_of_duties(
        maker_id=maker_id,
        existing_approvals=existing,
        current_actor_id=actor_id,
        required_slot_role=RoleEnum.SECURITY_APPROVER,
        actor_roles={RoleEnum.SECURITY_APPROVER},
    )
    assert result is None


def test_phase1_production_disables_demo_auth() -> None:
    settings = _test_settings().model_copy(update={"app_env": "production"})
    with _auth_client(settings) as client:
        resp = client.get("/api/v1/auth/demo-personas")
        assert resp.status_code == 403
        assert resp.json()["detail"] == "DEMO_AUTH_DISABLED_IN_PRODUCTION"

        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "maker_alice", "password": DEMO_PERSONA_PASSWORD},
        )
        assert resp.status_code == 403
        assert resp.json()["detail"] == "DEMO_AUTH_DISABLED_IN_PRODUCTION"
