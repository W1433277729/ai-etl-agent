"""数据源、受管凭据与元数据探查快照的 Pydantic v2 契约。

安全约束（Agent.md 红线第 2 条）：
- 请求侧只接收一次性 ``raw_secret``：字段 ``repr=False`` 且在 ``model_dump`` /
  ``model_dump_json`` 中一律序列化为 ``********``，服务层必须直接从属性读取；
- 响应侧**彻底没有** ``password`` / ``ciphertext`` / ``nonce`` 字段，只暴露
  ``secret_uri`` 与固定的 ``masked_credential_hint``；
- ``MetadataProfilePayload.masked_samples`` 拒绝任何凭据类字段名，避免探查样本
  把密码/Token 带回控制面。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from app.core.secret_provider import (
    MASKED_SECRET,
    MAX_RAW_SECRET_LENGTH,
    SecretValidationError,
    parse_secret_uri,
    validate_raw_secret,
)
from app.models.enums import (
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    SecretProviderTypeEnum,
    SensitivityLevelEnum,
)

__all__ = [
    "ColumnMeta",
    "ConnectionTestResponse",
    "DataSourceCreateRequest",
    "DataSourceListResponse",
    "DataSourceResponse",
    "DataSourceUpdateRequest",
    "MASKED_CREDENTIAL_HINT",
    "MetadataProfilePayload",
    "MetadataProfileResponse",
    "PiiColumnInfo",
    "PiiDetectionMethod",
    "PiiType",
    "SUPPORTED_DATASOURCE_TYPES",
    "SecretReferenceResponse",
]

MASKED_CREDENTIAL_HINT: Final[str] = MASKED_SECRET

#: 轻量化后控制面/探查层仅支持这 5 类数据源。
SUPPORTED_DATASOURCE_TYPES: Final[frozenset[DataSourceTypeEnum]] = frozenset(
    {
        DataSourceTypeEnum.MYSQL,
        DataSourceTypeEnum.POSTGRESQL,
        DataSourceTypeEnum.DORIS,
        DataSourceTypeEnum.CSV,
        DataSourceTypeEnum.PARQUET,
    }
)

PiiType = Literal[
    "PHONE",
    "ID_CARD",
    "EMAIL",
    "BANK_CARD",
    "PERSON_NAME",
    "ADDRESS",
    "CREDENTIAL",
    "UNKNOWN",
]
PiiDetectionMethod = Literal[
    "COLUMN_NAME_SEMANTIC",
    "VALUE_REGEX",
    "BOTH",
]

#: 探查样本中绝对不允许出现的字段名（大小写不敏感）。
FORBIDDEN_SAMPLE_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "raw_secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "private_key",
        "secret_key",
        "ciphertext",
        "nonce",
    }
)

_SecretInput = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_RAW_SECRET_LENGTH,
        repr=False,
        json_schema_extra={"writeOnly": True, "format": "password"},
    ),
]
_NameField = Annotated[str, Field(min_length=1, max_length=128)]
_HostField = Annotated[str, Field(min_length=1, max_length=255)]
_PortField = Annotated[int, Field(ge=1, le=65535)]


def _mask_serialized_secret(value: str | None) -> str | None:
    """把请求模型中的一次性明文序列化为固定掩码。"""
    if value is None:
        return None
    return MASKED_CREDENTIAL_HINT


def _validate_secret_input(value: object) -> str:
    """复用 Provider 的入参校验，并把领域异常转换为 Pydantic 校验错误。"""
    try:
        return validate_raw_secret(value)  # type: ignore[arg-type]
    except SecretValidationError as exc:
        raise ValueError(str(exc)) from None


def _validate_secret_uri(value: str) -> str:
    """校验 ``secret://tenant/{tenant_id}/ref/{secret_id}`` 引用格式。"""
    try:
        parse_secret_uri(value)
    except SecretValidationError as exc:
        raise ValueError(str(exc)) from None
    return value


class DataSourceCreateRequest(BaseModel):
    """创建数据源请求；``raw_secret`` 一次性输入后立即被加密落库。"""

    # 注意：绝不能开启 ``str_strip_whitespace``，否则一次性密码的首尾空格会被
    # 静默裁掉，导致加密后的凭据与真实密码不一致。
    model_config = ConfigDict(extra="forbid")

    name: _NameField
    ds_type: DataSourceTypeEnum
    environment: EnvironmentEnum
    host: _HostField
    port: _PortField
    database_name: Annotated[str, Field(min_length=1, max_length=128)]
    username: Annotated[str, Field(min_length=1, max_length=128)]
    raw_secret: _SecretInput
    extra_params: dict[str, Any] = Field(default_factory=dict)
    sensitivity_level: SensitivityLevelEnum = SensitivityLevelEnum.L2_INTERNAL

    @field_validator("ds_type")
    @classmethod
    def _validate_supported_ds_type(cls, value: DataSourceTypeEnum) -> DataSourceTypeEnum:
        if value not in SUPPORTED_DATASOURCE_TYPES:
            raise ValueError(f"不支持的数据源类型：{value.value}")
        return value

    @field_validator("host", "database_name", "username")
    @classmethod
    def _reject_blank_identifiers(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("字段不得为空白字符串")
        return value

    @field_validator("raw_secret", mode="before")
    @classmethod
    def _validate_raw_secret(cls, value: object) -> str:
        return _validate_secret_input(value)

    @field_serializer("raw_secret")
    def _serialize_raw_secret(self, value: str) -> str:
        return _mask_serialized_secret(value) or MASKED_CREDENTIAL_HINT


class DataSourceUpdateRequest(BaseModel):
    """局部更新数据源；``raw_secret`` 非空时触发凭据轮换。"""

    model_config = ConfigDict(extra="forbid")

    name: _NameField | None = None
    host: _HostField | None = None
    port: _PortField | None = None
    database_name: Annotated[str, Field(min_length=1, max_length=128)] | None = None
    username: Annotated[str, Field(min_length=1, max_length=128)] | None = None
    # 联合类型内的 Annotated Field 无法携带 repr=False，这里改用赋值式 Field。
    raw_secret: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_RAW_SECRET_LENGTH,
        repr=False,
        json_schema_extra={"writeOnly": True, "format": "password"},
    )
    extra_params: dict[str, Any] | None = None
    sensitivity_level: SensitivityLevelEnum | None = None
    status: DataSourceStatusEnum | None = None

    @field_validator("raw_secret", mode="before")
    @classmethod
    def _validate_raw_secret(cls, value: object) -> str | None:
        if value is None:
            return None
        return _validate_secret_input(value)

    @field_serializer("raw_secret")
    def _serialize_raw_secret(self, value: str | None) -> str | None:
        return _mask_serialized_secret(value)

    @model_validator(mode="after")
    def _require_at_least_one_change(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("至少需要提供一个待更新字段")
        return self


class SecretReferenceResponse(BaseModel):
    """凭据引用元数据；绝不含密文、nonce 或明文。"""

    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: uuid.UUID
    tenant_id: uuid.UUID
    secret_uri: str
    provider_type: SecretProviderTypeEnum
    key_version: int
    rotated_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @field_validator("secret_uri")
    @classmethod
    def _validate_uri(cls, value: str) -> str:
        return _validate_secret_uri(value)


class DataSourceResponse(BaseModel):
    """数据源响应模型；只暴露 ``secret_uri`` 与固定掩码提示。"""

    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    ds_type: DataSourceTypeEnum
    environment: EnvironmentEnum
    host: str
    port: int
    database_name: str
    username: str
    secret_uri: str
    masked_credential_hint: str = MASKED_CREDENTIAL_HINT
    extra_params: dict[str, Any] = Field(default_factory=dict)
    sensitivity_level: SensitivityLevelEnum
    status: DataSourceStatusEnum
    created_at: datetime
    updated_at: datetime

    @field_validator("secret_uri")
    @classmethod
    def _validate_uri(cls, value: str) -> str:
        return _validate_secret_uri(value)

    @field_validator("masked_credential_hint")
    @classmethod
    def _enforce_mask_only_hint(cls, value: str) -> str:
        # 允许更短的掩码串，但绝不允许出现任何真实字符。
        if not value or set(value) != {"*"}:
            raise ValueError("masked_credential_hint 只允许由 * 组成的掩码")
        return value

    @classmethod
    def from_persisted(cls, datasource: Any, *, secret_uri: str) -> Self:
        """由 ``DataSource`` ORM 实体 + 关联凭据 URI 组装响应。

        ``datasources`` 表只保存 ``secret_ref_id`` 外键，``secret_uri`` 需要由
        服务层通过 ``secret_references`` 关联查询后显式传入；本方法保证任何
        情况下都不会把密文材料或明文带进响应。
        """
        return cls(
            id=datasource.id,
            tenant_id=datasource.tenant_id,
            name=datasource.name,
            ds_type=datasource.ds_type,
            environment=datasource.environment,
            host=datasource.host,
            port=datasource.port,
            database_name=datasource.database_name,
            username=datasource.username,
            secret_uri=secret_uri,
            extra_params=dict(datasource.extra_params or {}),
            sensitivity_level=datasource.sensitivity_level,
            status=datasource.status,
            created_at=datasource.created_at,
            updated_at=datasource.updated_at,
        )


class DataSourceListResponse(BaseModel):
    """数据源分页列表响应。"""

    model_config = ConfigDict(extra="forbid")

    items: list[DataSourceResponse] = Field(default_factory=list)
    total: Annotated[int, Field(ge=0)]


class ConnectionTestResponse(BaseModel):
    """只读连通性探测结果；``error_message`` 必须由探查器预先脱敏。"""

    model_config = ConfigDict(extra="forbid")

    reachable: bool
    latency_ms: Annotated[float, Field(ge=0)]
    readonly_enforced: bool
    server_version: str = ""
    error_message: str | None = None


class ColumnMeta(BaseModel):
    """``information_schema.columns`` 的安全投影（仅结构信息）。"""

    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=255)]
    data_type: Annotated[str, Field(min_length=1, max_length=128)]
    nullable: bool = True
    is_primary_key: bool = False
    ordinal_position: Annotated[int, Field(ge=1)] | None = None


class PiiColumnInfo(BaseModel):
    """PII 列识别结果；不包含任何原文样本。"""

    model_config = ConfigDict(extra="forbid")

    column_name: Annotated[str, Field(min_length=1, max_length=255)]
    pii_type: PiiType
    detection_method: PiiDetectionMethod
    sensitivity_level: SensitivityLevelEnum


class MetadataProfilePayload(BaseModel):
    """只读元数据探查输出；``masked_samples`` 必须已经完成 PII 脱敏。"""

    model_config = ConfigDict(extra="forbid")

    table_name: Annotated[str, Field(min_length=1, max_length=255)]
    columns: list[ColumnMeta] = Field(default_factory=list)
    primary_keys: list[str] = Field(default_factory=list)
    approx_row_count: Annotated[int, Field(ge=0)] | None = None
    approx_bytes: Annotated[int, Field(ge=0)] | None = None
    detected_pii_columns: list[PiiColumnInfo] = Field(default_factory=list)
    inferred_sensitivity: SensitivityLevelEnum = SensitivityLevelEnum.L2_INTERNAL
    masked_samples: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("primary_keys")
    @classmethod
    def _primary_keys_unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("primary_keys 不得重复")
        return value

    @field_validator("masked_samples")
    @classmethod
    def _reject_credential_columns(
        cls,
        samples: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        for row in samples:
            if not isinstance(row, dict):
                raise ValueError("masked_samples 的每一行必须是对象")
            for key in row:
                if not isinstance(key, str):
                    raise ValueError("masked_samples 的字段名必须是字符串")
                if key.strip().lower() in FORBIDDEN_SAMPLE_FIELD_NAMES:
                    raise ValueError(f"masked_samples 不得包含凭据字段：{key.strip().lower()}")
        return samples

    @model_validator(mode="after")
    def _primary_keys_must_exist(self) -> Self:
        if not self.primary_keys:
            return self
        column_names = {column.name for column in self.columns}
        missing = [key for key in self.primary_keys if key not in column_names]
        if missing:
            raise ValueError(f"primary_keys 未出现在 columns 中：{sorted(missing)}")
        return self


class MetadataProfileResponse(BaseModel):
    """已持久化的元数据探查快照响应（对应 ``metadata_profiles`` 表）。"""

    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: uuid.UUID
    datasource_id: uuid.UUID
    table_name: str
    schema_snapshot: dict[str, Any] = Field(default_factory=dict)
    approx_row_count: int | None = None
    approx_bytes: int | None = None
    masked_samples: list[dict[str, Any]] = Field(default_factory=list)
    pii_columns: list[dict[str, Any]] = Field(default_factory=list)
    explored_at: datetime
