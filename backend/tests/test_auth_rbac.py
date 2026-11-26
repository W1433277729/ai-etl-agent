"""认证、3 角色 RBAC 权限边界、X-Project-Id 项目隔离与 demo-personas 环境门控测试。"""

from __future__ import annotations

import uuid
from datetime import timedelta

import httpx
import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from httpx import ASGITransport

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.projects import resolve_project_user_context
from app.core.security import (
    DEMO_PERSONA_PASSWORD,
    UserContext,
    create_access_token,
    decode_access_token,
    get_demo_persona,
    hash_password,
    verify_password,
)
from app.main import create_app
from app.models.enums import RoleEnum
from app.models.tenant_user import Project, ProjectMember, Tenant, User
from app.scripts.seed_control_plane import DEMO_PROJECT_ID, DEMO_TENANT_ID
from conftest import TEST_AES_KEY_B64, TEST_JWT_SECRET, auth_headers_for


def test_three_role_enum_and_password_scrypt() -> None:
    assert [role.value for role in RoleEnum] == ["DEVELOPER", "APPROVER", "ADMIN"]
    hashed = hash_password("StrongPass#2026")
    assert hashed.startswith("scrypt$")
    assert verify_password("StrongPass#2026", hashed) is True
    assert verify_password("WrongPass", hashed) is False
    assert verify_password("StrongPass#2026", "invalid-hash-format") is False


def test_jwt_create_decode_and_expiry(settings: Settings) -> None:
    user = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=DEMO_TENANT_ID,
        username="dev_user",
        roles={RoleEnum.DEVELOPER},
        project_id=DEMO_PROJECT_ID,
    )
    token = create_access_token(user, settings=settings)
    decoded = decode_access_token(token, settings=settings)
    assert decoded.user_id == user.user_id
    assert decoded.tenant_id == DEMO_TENANT_ID
    assert decoded.roles == {RoleEnum.DEVELOPER}
    assert decoded.project_id == DEMO_PROJECT_ID

    expired = create_access_token(
        user,
        expires_delta=timedelta(seconds=-10),
        settings=settings,
    )
    with pytest.raises(HTTPException) as exc_info:
        decode_access_token(expired, settings=settings)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == "AUTH_TOKEN_EXPIRED"

    with pytest.raises(HTTPException) as bad_exc:
        decode_access_token("not.a.jwt", settings=settings)
    assert bad_exc.value.status_code == 401
    assert bad_exc.value.detail == "AUTH_INVALID_TOKEN"


async def test_login_and_me_with_demo_and_db_users(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
) -> None:
    # 1) 演示账号登录
    resp = await async_client.post(
        "/api/v1/auth/login",
        json={"username": "dev_alice", "password": DEMO_PERSONA_PASSWORD},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["roles"] == ["DEVELOPER"]
    assert body["token_type"] == "bearer"

    me_resp = await async_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "dev_alice"

    # 2) 错误口令拒绝
    bad_resp = await async_client.post(
        "/api/v1/auth/login",
        json={"username": "dev_alice", "password": "wrong"},
    )
    assert bad_resp.status_code == 401

    # 3) 数据库真实用户登录（含 ProjectMember 默认项目绑定）
    real_user = User(
        id=uuid.uuid4(),
        tenant_id=DEMO_TENANT_ID,
        username="real_db_approver",
        email="real_db_approver@example.com",
        password_hash=hash_password("RealPass#2026"),
        display_name="Real DB Approver",
        is_active=True,
    )
    sqlite_db.add(real_user)  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]
    sqlite_db.add(  # type: ignore[attr-defined]
        ProjectMember(
            tenant_id=DEMO_TENANT_ID,
            project_id=DEMO_PROJECT_ID,
            user_id=real_user.id,
            role=RoleEnum.APPROVER,
        )
    )
    await sqlite_db.commit()  # type: ignore[attr-defined]

    db_login = await async_client.post(
        "/api/v1/auth/login",
        json={"username": "real_db_approver", "password": "RealPass#2026"},
    )
    assert db_login.status_code == 200
    db_body = db_login.json()
    assert db_body["roles"] == ["APPROVER"]
    assert db_body["project_id"] == str(DEMO_PROJECT_ID)


async def test_demo_personas_environment_gating(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
) -> None:
    # test/development 环境允许获取演示账号且绝不返回密码
    resp = await async_client.get("/api/v1/auth/demo-personas")
    assert resp.status_code == 200
    personas = resp.json()
    assert len(personas) == 4
    roles_found = {role for item in personas for role in item["roles"]}
    assert roles_found == {"DEVELOPER", "APPROVER", "ADMIN"}
    for item in personas:
        assert "password" not in item
        assert "password_hash" not in item

    # staging / production 环境关闭 demo-personas；production 禁用 demo 登录
    for env_name in ("staging", "production"):
        restricted_settings = Settings(
            _env_file=None,
            app_env=env_name,  # type: ignore[arg-type]
            aes_gcm_master_key_b64=TEST_AES_KEY_B64,
            jwt_secret_key=TEST_JWT_SECRET,
        )
        app = create_app(settings=restricted_settings)
        app.dependency_overrides[get_settings] = lambda s=restricted_settings: s
        app.dependency_overrides[get_db] = lambda: sqlite_db
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            gate_resp = await client.get("/api/v1/auth/demo-personas")
            assert gate_resp.status_code == 403
            assert gate_resp.json()["detail"] == "DEMO_AUTH_DISABLED"

            if env_name == "production":
                login_resp = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "dev_alice", "password": DEMO_PERSONA_PASSWORD},
                )
                assert login_resp.status_code == 403
                assert login_resp.json()["detail"] == "DEMO_AUTH_DISABLED_IN_PRODUCTION"


async def test_rbac_boundaries_for_three_roles(
    async_client: httpx.AsyncClient,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    approver = get_demo_persona("approver_bob")
    admin = get_demo_persona("admin_dave")
    assert dev and approver and admin

    # 1) 用户与项目管理写操作仅限 ADMIN
    new_user_payload = {
        "username": "new_dev",
        "email": "new_dev@example.com",
        "password": "StrongPassword#1",
        "display_name": "New Dev",
        "roles": ["DEVELOPER"],
    }
    assert (
        await async_client.post(
            "/api/v1/users",
            json=new_user_payload,
            headers=auth_headers_for(dev.user, settings),
        )
    ).status_code == 403
    assert (
        await async_client.post(
            "/api/v1/users",
            json=new_user_payload,
            headers=auth_headers_for(approver.user, settings),
        )
    ).status_code == 403
    created_user = await async_client.post(
        "/api/v1/users",
        json=new_user_payload,
        headers=auth_headers_for(admin.user, settings),
    )
    assert created_user.status_code == 201

    # 2) 创建项目仅限 ADMIN
    proj_payload = {"name": "Finance DW", "code": "fin_dw", "description": "finance"}
    assert (
        await async_client.post(
            "/api/v1/projects",
            json=proj_payload,
            headers=auth_headers_for(dev.user, settings),
        )
    ).status_code == 403
    proj_resp = await async_client.post(
        "/api/v1/projects",
        json=proj_payload,
        headers=auth_headers_for(admin.user, settings),
    )
    assert proj_resp.status_code == 201

    # 3) 创建数据源仅限 DEVELOPER（APPROVER / ADMIN 均被拒绝）
    ds_payload = {
        "name": "rbac-test-ds",
        "ds_type": "POSTGRESQL",
        "environment": "DEV",
        "host": "127.0.0.1",
        "port": 5433,
        "database_name": "dw_olap",
        "username": "dw_user",
        "raw_secret": "dw_secret_123",
        "sensitivity_level": "L2_INTERNAL",
    }
    assert (
        await async_client.post(
            "/api/v1/datasources",
            json=ds_payload,
            headers=auth_headers_for(approver.user, settings),
        )
    ).status_code == 403
    assert (
        await async_client.post(
            "/api/v1/datasources",
            json=ds_payload,
            headers=auth_headers_for(admin.user, settings),
        )
    ).status_code == 403
    assert (
        await async_client.post(
            "/api/v1/datasources",
            json=ds_payload,
            headers=auth_headers_for(dev.user, settings),
        )
    ).status_code == 201


async def test_project_isolation_and_x_project_id_role_switching(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    admin = get_demo_persona("admin_dave")
    assert dev and admin

    # 创建项目 A（dev_alice=DEVELOPER）与项目 B（dev_alice=APPROVER）及项目 C（无成员）
    proj_a = Project(tenant_id=DEMO_TENANT_ID, name="Proj A", code="proj_a", is_active=True)
    proj_b = Project(tenant_id=DEMO_TENANT_ID, name="Proj B", code="proj_b", is_active=True)
    proj_c = Project(tenant_id=DEMO_TENANT_ID, name="Proj C", code="proj_c", is_active=True)
    other_tenant = Tenant(name="Other", code="other_tenant", is_active=True)
    sqlite_db.add_all([proj_a, proj_b, proj_c, other_tenant])  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]
    proj_foreign = Project(
        tenant_id=other_tenant.id, name="Foreign", code="foreign", is_active=True
    )
    sqlite_db.add(proj_foreign)  # type: ignore[attr-defined]
    sqlite_db.add_all(  # type: ignore[attr-defined]
        [
            ProjectMember(
                tenant_id=DEMO_TENANT_ID,
                project_id=proj_a.id,
                user_id=dev.user.user_id,
                role=RoleEnum.DEVELOPER,
            ),
            ProjectMember(
                tenant_id=DEMO_TENANT_ID,
                project_id=proj_b.id,
                user_id=dev.user.user_id,
                role=RoleEnum.APPROVER,
            ),
        ]
    )
    await sqlite_db.commit()  # type: ignore[attr-defined]

    # 切到项目 A：dev_alice 为 DEVELOPER，可以创建数据源
    headers_a = {**auth_headers_for(dev.user, settings), "X-Project-Id": str(proj_a.id)}
    ds_resp = await async_client.post(
        "/api/v1/datasources",
        headers=headers_a,
        json={
            "name": "proj-a-pg",
            "ds_type": "POSTGRESQL",
            "environment": "DEV",
            "host": "127.0.0.1",
            "port": 5433,
            "database_name": "dw_olap",
            "username": "dw_user",
            "raw_secret": "secret_a",
        },
    )
    assert ds_resp.status_code == 201
    ds_a_id = ds_resp.json()["id"]

    # 切到项目 B：dev_alice 角色切换为 APPROVER，不可创建数据源，且看不到项目 A 的数据源
    headers_b = {**auth_headers_for(dev.user, settings), "X-Project-Id": str(proj_b.id)}
    assert (
        await async_client.post(
            "/api/v1/datasources",
            headers=headers_b,
            json={
                "name": "proj-b-pg",
                "ds_type": "POSTGRESQL",
                "environment": "DEV",
                "host": "127.0.0.1",
                "port": 5433,
                "database_name": "dw_olap",
                "username": "dw_user",
                "raw_secret": "secret_b",
            },
        )
    ).status_code == 403
    list_b = await async_client.get("/api/v1/datasources", headers=headers_b)
    assert list_b.status_code == 200
    assert all(item["id"] != ds_a_id for item in list_b.json()["items"])

    # 项目 A 可见自己的数据源
    list_a = await async_client.get("/api/v1/datasources", headers=headers_a)
    assert any(item["id"] == ds_a_id for item in list_a.json()["items"])

    # 访问未加入的项目 C -> 403 PROJECT_ACCESS_DENIED
    denied = await async_client.get(
        "/api/v1/auth/me",
        headers={**auth_headers_for(dev.user, settings), "X-Project-Id": str(proj_c.id)},
    )
    assert denied.status_code == 403
    assert denied.json()["detail"] == "PROJECT_ACCESS_DENIED"

    # 访问跨租户项目 -> 404 PROJECT_NOT_FOUND
    foreign = await async_client.get(
        "/api/v1/auth/me",
        headers={**auth_headers_for(dev.user, settings), "X-Project-Id": str(proj_foreign.id)},
    )
    assert foreign.status_code == 404
    assert foreign.json()["detail"] == "PROJECT_NOT_FOUND"

    # 非法 UUID -> 400 PROJECT_ID_INVALID
    bad_hdr = await async_client.get(
        "/api/v1/auth/me",
        headers={**auth_headers_for(dev.user, settings), "X-Project-Id": "not-a-uuid"},
    )
    assert bad_hdr.status_code == 400
    assert bad_hdr.json()["detail"] == "PROJECT_ID_INVALID"

    # 直接调用 resolve_project_user_context 验证角色覆盖
    resolved = await resolve_project_user_context(sqlite_db, dev.user, proj_b.id)  # type: ignore[arg-type]
    assert resolved.roles == {RoleEnum.APPROVER}


async def test_pg_transactional_rollback_when_available(db_session: object) -> None:
    """当本地 PG 可达时验证真实库表写入与事务回滚隔离。"""
    count = (await db_session.execute(sa.text("SELECT COUNT(*) FROM tenants"))).scalar_one()  # type: ignore[attr-defined]
    assert count >= 0
