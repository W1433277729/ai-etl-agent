"""租户内项目与项目成员管理 API。"""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import UserContext, get_current_user, require_roles
from app.models.enums import RoleEnum
from app.models.tenant_user import Project, ProjectMember, User
from app.schemas.project import (
    ProjectCreateRequest,
    ProjectListResponse,
    ProjectMemberListResponse,
    ProjectMemberUpsertRequest,
    ProjectMemberView,
    ProjectUpdateRequest,
    ProjectView,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])

_MANAGER_ROLES = (RoleEnum.SECURITY_APPROVER,)


async def _project_or_404(
    db: AsyncSession, tenant_id: uuid.UUID, project_id: uuid.UUID
) -> Project:
    project = (
        await db.execute(
            select(Project).where(
                Project.id == project_id,
                Project.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()
    if project is None:
        raise HTTPException(status_code=404, detail="PROJECT_NOT_FOUND")
    return project


async def _require_project_member(
    db: AsyncSession, user: UserContext, project_id: uuid.UUID
) -> None:
    member_id = (
        await db.execute(
            select(ProjectMember.id).where(
                ProjectMember.tenant_id == user.tenant_id,
                ProjectMember.project_id == project_id,
                ProjectMember.user_id == user.user_id,
            )
        )
    ).scalars().first()
    if member_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="PROJECT_ACCESS_DENIED",
        )


async def _require_target_project_manager(
    db: AsyncSession, user: UserContext, project_id: uuid.UUID
) -> None:
    role_rows = (
        await db.execute(
            select(ProjectMember.role).where(
                ProjectMember.tenant_id == user.tenant_id,
                ProjectMember.project_id == project_id,
                ProjectMember.user_id == user.user_id,
            )
        )
    ).scalars().all()
    project_roles = {RoleEnum(role) for role in role_rows}
    if not project_roles.intersection(_MANAGER_ROLES):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC_INSUFFICIENT_ROLE",
        )


async def _view(db: AsyncSession, project: Project) -> ProjectView:
    member_count = (
        await db.execute(
            select(func.count(func.distinct(ProjectMember.user_id))).where(
                ProjectMember.project_id == project.id
            )
        )
    ).scalar_one()
    return ProjectView(
        id=project.id,
        tenant_id=project.tenant_id,
        name=project.name,
        code=project.code,
        description=project.description,
        is_active=project.is_active,
        member_count=int(member_count or 0),
        created_at=getattr(project, "created_at", None),
    )


@router.get("", response_model=ProjectListResponse, summary="查询当前用户所属项目列表")
async def list_projects(
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ProjectListResponse:
    member_project_ids = select(ProjectMember.project_id).where(
        ProjectMember.tenant_id == user.tenant_id,
        ProjectMember.user_id == user.user_id,
    )
    projects = list(
        (
            await db.execute(
                select(Project)
                .where(
                    Project.tenant_id == user.tenant_id,
                    Project.id.in_(member_project_ids),
                )
                .order_by(Project.created_at.asc())
            )
        ).scalars()
    )
    items = [await _view(db, project) for project in projects]
    return ProjectListResponse(items=items, total=len(items))


@router.post(
    "",
    response_model=ProjectView,
    status_code=status.HTTP_201_CREATED,
    summary="创建项目并将创建者加入安全审批角色",
)
async def create_project(
    payload: ProjectCreateRequest,
    user: UserContext = Depends(require_roles(*_MANAGER_ROLES)),
    db: AsyncSession = Depends(get_db),
) -> ProjectView:
    exists = (
        await db.execute(
            select(Project.id).where(
                Project.tenant_id == user.tenant_id,
                Project.code == payload.code,
            )
        )
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status_code=409, detail="PROJECT_CODE_ALREADY_EXISTS")

    project = Project(
        tenant_id=user.tenant_id,
        name=payload.name,
        code=payload.code,
        description=payload.description,
        is_active=True,
    )
    db.add(project)
    try:
        await db.flush()
        db.add(
            ProjectMember(
                tenant_id=user.tenant_id,
                project_id=project.id,
                user_id=user.user_id,
                role=RoleEnum.SECURITY_APPROVER,
            )
        )
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="PROJECT_ALREADY_EXISTS") from None
    logger.info(
        "PROJECT_CREATED tenant_id=%s actor_id=%s project_id=%s",
        user.tenant_id,
        user.user_id,
        project.id,
    )
    return await _view(db, project)


@router.patch("/{project_id}", response_model=ProjectView, summary="更新项目")
async def update_project(
    project_id: uuid.UUID,
    payload: ProjectUpdateRequest,
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ProjectView:
    project = await _project_or_404(db, user.tenant_id, project_id)
    await _require_target_project_manager(db, user, project_id)
    if payload.name is not None:
        project.name = payload.name
    if payload.description is not None:
        project.description = payload.description
    if payload.is_active is not None:
        project.is_active = payload.is_active
    await db.commit()
    return await _view(db, project)


@router.get(
    "/{project_id}/members",
    response_model=ProjectMemberListResponse,
    summary="查询项目成员与角色",
)
async def list_project_members(
    project_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ProjectMemberListResponse:
    await _project_or_404(db, user.tenant_id, project_id)
    await _require_project_member(db, user, project_id)
    rows = (
        await db.execute(
            select(User, ProjectMember.role)
            .join(ProjectMember, ProjectMember.user_id == User.id)
            .where(
                ProjectMember.project_id == project_id,
                ProjectMember.tenant_id == user.tenant_id,
            )
            .order_by(User.username.asc())
        )
    ).all()
    grouped: dict[uuid.UUID, dict[str, object]] = {}
    for member, role in rows:
        entry = grouped.setdefault(
            member.id,
            {
                "user": member,
                "roles": set(),
            },
        )
        entry["roles"].add(role)
    items = [
        ProjectMemberView(
            user_id=entry["user"].id,
            username=entry["user"].username,
            display_name=entry["user"].display_name,
            email=entry["user"].email,
            is_active=entry["user"].is_active,
            roles=sorted(entry["roles"], key=lambda role: role.value),
        )
        for entry in grouped.values()
    ]
    return ProjectMemberListResponse(items=items, total=len(items))


@router.put(
    "/{project_id}/members/{user_id}",
    response_model=ProjectMemberView,
    summary="新增或替换项目成员角色",
)
async def upsert_project_member(
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    payload: ProjectMemberUpsertRequest,
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ProjectMemberView:
    await _project_or_404(db, user.tenant_id, project_id)
    await _require_target_project_manager(db, user, project_id)
    if user_id == user.user_id:
        raise HTTPException(status_code=409, detail="PROJECT_CANNOT_MUTATE_OWN_ROLES")
    target = (
        await db.execute(
            select(User).where(User.id == user_id, User.tenant_id == user.tenant_id)
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    roles = sorted(set(payload.roles), key=lambda role: role.value)
    await db.execute(
        delete(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user_id,
        )
    )
    for role in roles:
        db.add(
            ProjectMember(
                tenant_id=user.tenant_id,
                project_id=project_id,
                user_id=user_id,
                role=role,
            )
        )
    await db.commit()
    logger.info(
        "PROJECT_MEMBER_UPSERTED tenant_id=%s actor_id=%s project_id=%s user_id=%s roles=%s",
        user.tenant_id,
        user.user_id,
        project_id,
        user_id,
        ",".join(role.value for role in roles),
    )
    return ProjectMemberView(
        user_id=target.id,
        username=target.username,
        display_name=target.display_name,
        email=target.email,
        is_active=target.is_active,
        roles=roles,
    )


@router.delete(
    "/{project_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="移除项目成员",
)
async def remove_project_member(
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> None:
    await _project_or_404(db, user.tenant_id, project_id)
    await _require_target_project_manager(db, user, project_id)
    if user_id == user.user_id:
        raise HTTPException(status_code=409, detail="PROJECT_CANNOT_REMOVE_SELF")
    await db.execute(
        delete(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user_id,
        )
    )
    await db.commit()
