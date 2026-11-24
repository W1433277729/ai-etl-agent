"""受管凭据、数据源与元数据探查快照模型。"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    func,
    text,
)
from sqlalchemy import (
    Enum as SAEnum,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import (
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    SecretProviderTypeEnum,
    SensitivityLevelEnum,
)


class SecretReference(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """受管凭据引用；数据库只保存密文与 ``secret_uri``，严禁明文密码。"""

    __tablename__ = "secret_references"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    secret_uri: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    provider_type: Mapped[SecretProviderTypeEnum] = mapped_column(
        SAEnum(
            SecretProviderTypeEnum,
            name="secret_provider_type_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    ciphertext_blob: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    datasources: Mapped[list[DataSource]] = relationship(back_populates="secret_reference")


class DataSource(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """异构数据源连接元数据；密码只通过 ``secret_ref_id`` 间接引用。"""

    __tablename__ = "datasources"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("projects.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    ds_type: Mapped[DataSourceTypeEnum] = mapped_column(
        SAEnum(
            DataSourceTypeEnum,
            name="datasource_type_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    environment: Mapped[EnvironmentEnum] = mapped_column(
        SAEnum(
            EnvironmentEnum,
            name="environment_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    database_name: Mapped[str] = mapped_column(String(128), nullable=False)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    secret_ref_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("secret_references.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    extra_params: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    sensitivity_level: Mapped[SensitivityLevelEnum] = mapped_column(
        SAEnum(
            SensitivityLevelEnum,
            name="sensitivity_level_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
    )
    status: Mapped[DataSourceStatusEnum] = mapped_column(
        SAEnum(
            DataSourceStatusEnum,
            name="datasource_status_enum",
            native_enum=False,
            validate_strings=True,
        ),
        nullable=False,
        server_default=text("'ACTIVE'"),
        default=DataSourceStatusEnum.ACTIVE,
    )

    secret_reference: Mapped[SecretReference] = relationship(back_populates="datasources")
    metadata_profiles: Mapped[list[MetadataProfile]] = relationship(
        back_populates="datasource",
        cascade="all, delete-orphan",
    )


class MetadataProfile(UUIDPrimaryKeyMixin, Base):
    """只读元数据探查快照；``masked_samples`` 必须已脱敏。"""

    __tablename__ = "metadata_profiles"

    datasource_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("datasources.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    table_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    schema_snapshot: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
        default=dict,
    )
    approx_row_count: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    approx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    masked_samples: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'[]'::jsonb"),
        default=list,
    )
    pii_columns: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'[]'::jsonb"),
        default=list,
    )
    explored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    datasource: Mapped[DataSource] = relationship(back_populates="metadata_profiles")
