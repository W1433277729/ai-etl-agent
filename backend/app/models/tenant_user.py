"""租户、用户与项目成员模型。"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, String, UniqueConstraint, text
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import RoleEnum


class Tenant(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """多租户顶级隔离标识。"""

    __tablename__ = "tenants"

    name: Mapped[str] = mapped_column(String(128), nullable=False, comment="租户名称")
    code: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, comment="租户唯一编码"
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))

    users: Mapped[list[User]] = relationship(
        back_populates="tenant",
        cascade="all, delete-orphan",
    )
    project_members: Mapped[list[ProjectMember]] = relationship(
        back_populates="tenant",
        cascade="all, delete-orphan",
    )


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """用户基础身份表。

    ``username`` 全局唯一；密码只允许保存哈希，禁止明文。
    """

    __tablename__ = "users"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))

    tenant: Mapped[Tenant] = relationship(back_populates="users")
    memberships: Mapped[list[ProjectMember]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class ProjectMember(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """租户内角色绑定；联合唯一 ``(tenant_id, user_id, role)``。"""

    __tablename__ = "project_members"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "user_id",
            "role",
            name="uq_project_members_tenant_user_role",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[RoleEnum] = mapped_column(
        SAEnum(RoleEnum, name="role_enum", native_enum=False, validate_strings=True),
        nullable=False,
        index=True,
    )

    tenant: Mapped[Tenant] = relationship(back_populates="project_members")
    user: Mapped[User] = relationship(back_populates="memberships")
