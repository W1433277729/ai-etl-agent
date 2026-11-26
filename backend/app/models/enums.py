"""全局枚举定义。

所有枚举继承 ``str``，既可直接作为字符串参与 Canonical JSON / Pydantic 序列化，
也可被 SQLAlchemy ``Enum`` 映射为带 CHECK 约束的数据库列。
"""

from __future__ import annotations

from enum import StrEnum


class RoleEnum(StrEnum):
    DEVELOPER = "DEVELOPER"
    APPROVER = "APPROVER"
    ADMIN = "ADMIN"


class RiskLevelEnum(StrEnum):
    P0_BLOCKED = "P0_BLOCKED"
    P1_LOW = "P1_LOW"
    P2_MEDIUM = "P2_MEDIUM"
    P3_HIGH = "P3_HIGH"


class ApprovalStatusEnum(StrEnum):
    PENDING = "PENDING"
    PARTIALLY_APPROVED = "PARTIALLY_APPROVED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ExecutionStatusEnum(StrEnum):
    QUEUED = "QUEUED"
    STARTING = "STARTING"
    RUNNING_SHADOW = "RUNNING_SHADOW"
    VERIFYING_QUALITY = "VERIFYING_QUALITY"
    SWAPPING_ATOMIC = "SWAPPING_ATOMIC"
    SUCCEEDED = "SUCCEEDED"
    ABORTED_BY_SUPERVISOR = "ABORTED_BY_SUPERVISOR"
    FAILED_ENGINE = "FAILED_ENGINE"
    ROLLING_BACK = "ROLLING_BACK"
    ROLLED_BACK = "ROLLED_BACK"


class PipelineStatusEnum(StrEnum):
    DRAFT = "DRAFT"
    VERSION_FROZEN = "VERSION_FROZEN"
    IN_APPROVAL = "IN_APPROVAL"
    ACTIVE = "ACTIVE"
    ARCHIVED = "ARCHIVED"


class GateStatusEnum(StrEnum):
    PASSED = "PASSED"
    FAILED = "FAILED"


class EnvironmentEnum(StrEnum):
    DEV = "DEV"
    STAGING = "STAGING"
    PROD = "PROD"


class DataSourceTypeEnum(StrEnum):
    MYSQL = "MYSQL"
    POSTGRESQL = "POSTGRESQL"
    DORIS = "DORIS"
    CSV = "CSV"
    PARQUET = "PARQUET"


class SensitivityLevelEnum(StrEnum):
    L1_PUBLIC = "L1_PUBLIC"
    L2_INTERNAL = "L2_INTERNAL"
    L3_CONFIDENTIAL = "L3_CONFIDENTIAL"
    L4_RESTRICTED = "L4_RESTRICTED"


class SecretProviderTypeEnum(StrEnum):
    LOCAL_AES_GCM = "LOCAL_AES_GCM"


class DataSourceStatusEnum(StrEnum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    ERROR = "ERROR"


class ConversationWorkflowStatusEnum(StrEnum):
    RUNNING = "RUNNING"
    INTERRUPTED_CLARIFICATION = "INTERRUPTED_CLARIFICATION"
    GATE_FAILED = "GATE_FAILED"
    COMPLETED = "COMPLETED"


class ConversationRoleEnum(StrEnum):
    USER = "USER"
    ASSISTANT = "ASSISTANT"
    SYSTEM = "SYSTEM"
    GATE_REPORT = "GATE_REPORT"


__all__ = [
    "ApprovalStatusEnum",
    "ConversationRoleEnum",
    "ConversationWorkflowStatusEnum",
    "DataSourceStatusEnum",
    "DataSourceTypeEnum",
    "EnvironmentEnum",
    "ExecutionStatusEnum",
    "GateStatusEnum",
    "PipelineStatusEnum",
    "RiskLevelEnum",
    "RoleEnum",
    "SecretProviderTypeEnum",
    "SensitivityLevelEnum",
]
