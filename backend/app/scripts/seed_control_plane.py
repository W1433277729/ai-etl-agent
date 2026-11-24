"""控制面演示数据种子（幂等）：租户 + 5 个独立角色账号 + 项目成员关系。

为什么需要它：``/api/v1/auth/login`` 使用**进程内演示账号**（不查库），但
``datasources`` / ``pipelines`` / ``preparations`` 等表的外键指向 ``tenants.id`` 与
``users.id``。若库里没有与演示账号一致的行，任何写操作都会触发外键错误。

本脚本写入的固定标识与 ``app.core.security`` 完全一致：

- 租户：``00000000-0000-0000-0000-000000000001``
- 用户：``maker_alice`` / ``checker_data_bob`` / ``checker_sec_charlie`` /
  ``operator_dave`` / ``auditor_eve``（各自独立 UUID，互不兼任）
- 密码：与 demo 登录相同的哈希（明文从不落库，也绝不打印）

用法（在 ``backend/`` 下执行）::

    python -m app.scripts.seed_control_plane

脚本可重复执行：已存在的行不会被重复插入，也不会覆盖已有密码。
"""

from __future__ import annotations

import asyncio
import logging
import sys
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import models as _models  # noqa: F401  # 注册全部模型，保证外键可解析
from app.core.database import get_session_factory
from app.core.security import DEMO_PERSONA_PASSWORD, get_demo_personas
from app.models.enums import RoleEnum
from app.models.tenant_user import Project, ProjectMember, Tenant, User

__all__ = ["DEMO_TENANT_ID", "DEMO_TENANT_CODE", "main", "seed_control_plane"]

logger = logging.getLogger(__name__)

#: 与 ``app.core.security._DEMO_TENANT_ID`` 保持一致的演示租户。
DEMO_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")
DEMO_TENANT_CODE = "demo_tenant"
DEMO_TENANT_NAME = "演示租户"
DEMO_PROJECT_ID = uuid.UUID("00000000-0000-0000-0000-000000000002")
DEMO_PROJECT_CODE = "demo_project"


@dataclass(frozen=True, slots=True)
class SeedReport:
    tenant_created: bool
    users_created: int
    users_existing: int
    memberships_created: int
    memberships_existing: int

    def to_dict(self) -> dict[str, object]:
        return {
            "tenant_created": self.tenant_created,
            "users_created": self.users_created,
            "users_existing": self.users_existing,
            "memberships_created": self.memberships_created,
            "memberships_existing": self.memberships_existing,
        }


async def _ensure_tenant(db: AsyncSession) -> tuple[Tenant, bool]:
    tenant = await db.get(Tenant, DEMO_TENANT_ID)
    if tenant is not None:
        return tenant, False
    by_code = (
        await db.execute(select(Tenant).where(Tenant.code == DEMO_TENANT_CODE))
    ).scalar_one_or_none()
    if by_code is not None:
        # 已存在同 code 的其他租户：直接复用，避免唯一约束冲突
        logger.warning(
            "demo_tenant_code_taken code=%s existing_id=%s", DEMO_TENANT_CODE, by_code.id
        )
        return by_code, False
    tenant = Tenant(
        id=DEMO_TENANT_ID,
        name=DEMO_TENANT_NAME,
        code=DEMO_TENANT_CODE,
        is_active=True,
    )
    db.add(tenant)
    await db.flush()
    return tenant, True


async def _ensure_project(db: AsyncSession, tenant_id: uuid.UUID) -> Project:
    project = await db.get(Project, DEMO_PROJECT_ID)
    if project is not None:
        return project
    by_code = (
        await db.execute(
            select(Project).where(
                Project.tenant_id == tenant_id,
                Project.code == DEMO_PROJECT_CODE,
            )
        )
    ).scalar_one_or_none()
    if by_code is not None:
        return by_code
    project = Project(
        id=DEMO_PROJECT_ID,
        tenant_id=tenant_id,
        name="演示项目",
        code=DEMO_PROJECT_CODE,
        description="演示租户默认项目",
        is_active=True,
    )
    db.add(project)
    await db.flush()
    return project


async def _ensure_users(db: AsyncSession, tenant_id: uuid.UUID) -> tuple[int, int]:
    created = 0
    existing = 0
    for persona in get_demo_personas():
        context = persona.user
        user = await db.get(User, context.user_id)
        if user is not None:
            existing += 1
            continue
        by_username = (
            await db.execute(select(User).where(User.username == context.username))
        ).scalar_one_or_none()
        if by_username is not None:
            existing += 1
            continue
        db.add(
            User(
                id=context.user_id,
                tenant_id=tenant_id,
                username=context.username,
                email=f"{context.username}@example.com",
                password_hash=persona.password_hash,
                display_name=persona.display_name,
                is_active=True,
            )
        )
        created += 1
    await db.flush()
    return created, existing


async def _ensure_memberships(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    project_id: uuid.UUID,
) -> tuple[int, int]:
    created = 0
    existing = 0
    for persona in get_demo_personas():
        context = persona.user
        role = next(iter(context.roles))
        member = (
            await db.execute(
                select(ProjectMember).where(
                    ProjectMember.project_id == project_id,
                    ProjectMember.user_id == context.user_id,
                    ProjectMember.role == role,
                )
            )
        ).scalar_one_or_none()
        if member is not None:
            existing += 1
            continue
        db.add(
            ProjectMember(
                tenant_id=tenant_id,
                project_id=project_id,
                user_id=context.user_id,
                role=RoleEnum(role),
            )
        )
        created += 1
    await db.flush()
    return created, existing


async def seed_control_plane(db: AsyncSession) -> SeedReport:
    """幂等写入演示租户 / 账号 / 成员关系（不提交，由调用方控制事务）。"""
    tenant, tenant_created = await _ensure_tenant(db)
    project = await _ensure_project(db, tenant.id)
    users_created, users_existing = await _ensure_users(db, tenant.id)
    memberships_created, memberships_existing = await _ensure_memberships(
        db, tenant.id, project.id
    )
    return SeedReport(
        tenant_created=tenant_created,
        users_created=users_created,
        users_existing=users_existing,
        memberships_created=memberships_created,
        memberships_existing=memberships_existing,
    )


async def _run() -> SeedReport:
    factory = get_session_factory()
    async with factory() as session:
        report = await seed_control_plane(session)
        await session.commit()
        return report


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        report = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001 - CLI 入口需要给出可读失败原因
        print(
            f"[seed] 失败：{type(exc).__name__}: {exc}\n"
            "请确认：1) 已执行 `alembic upgrade head`；"
            "2) backend/.env 或 CONTROL_DATABASE_URL 指向 control-db；"
            "3) control-pg 容器已启动。",
            file=sys.stderr,
        )
        return 1
    print(
        "[seed] 完成："
        f"tenant_created={report.tenant_created} "
        f"users_created={report.users_created} "
        f"users_existing={report.users_existing} "
        f"memberships_created={report.memberships_created} "
        f"memberships_existing={report.memberships_existing}"
    )
    print(
        "[seed] 演示账号（密码见 app.core.security.DEMO_PERSONA_PASSWORD）："
        "maker_alice / checker_data_bob / checker_sec_charlie / operator_dave / auditor_eve"
    )
    # 显式引用密码常量，提示它与演示登录一致（不打印明文）
    assert DEMO_PERSONA_PASSWORD  # noqa: S101 - 仅防御常量被误删
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
