"""确定性静态门禁数据模型与共享异常常量。"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field
from sqlglot.errors import ParseError

from app.models.enums import GateStatusEnum

__all__ = [
    "SQL_PARSE_EXCEPTIONS",
    "GateIssue",
    "GateIssueCode",
    "GateSeverity",
    "GateValidationResult",
]

_HEX_DIGEST_LENGTH: Final[int] = 64

SQL_PARSE_EXCEPTIONS: Final[tuple[type[BaseException], ...]] = (
    ParseError,
    ValueError,
    TypeError,
)


class GateSeverity(StrEnum):
    """门禁问题级别；``P0_BLOCKED`` 立即阻断且禁止自动修复。"""

    P0_BLOCKED = "P0_BLOCKED"
    ERROR = "ERROR"
    WARNING = "WARNING"


class GateIssueCode(StrEnum):
    """结构化门禁错误码（前端与自动修复节点均依赖该枚举）。"""

    ERR_HOCON_PARSE_ERROR = "ERR_HOCON_PARSE_ERROR"
    ERR_HOCON_SECTION_MISSING = "ERR_HOCON_SECTION_MISSING"
    ERR_HOCON_BLOCK_PARSE_ERROR = "ERR_HOCON_BLOCK_PARSE_ERROR"
    ERR_HOCON_SOURCE_COUNT_MISMATCH = "ERR_HOCON_SOURCE_COUNT_MISMATCH"
    ERR_HOCON_TRANSFORM_VIEWS_MISSING = "ERR_HOCON_TRANSFORM_VIEWS_MISSING"
    ERR_HOCON_VIEW_WIRING = "ERR_HOCON_VIEW_WIRING"
    ERR_HOCON_SINK_TARGET_MISMATCH = "ERR_HOCON_SINK_TARGET_MISMATCH"
    ERR_QUALITY_RULE_MISSING_IN_HOCON = "ERR_QUALITY_RULE_MISSING_IN_HOCON"
    ERR_VALID_VIEW_COLUMNS_MISMATCH = "ERR_VALID_VIEW_COLUMNS_MISMATCH"
    ERR_PLAINTEXT_CREDENTIAL = "ERR_PLAINTEXT_CREDENTIAL"
    ERR_CREDENTIAL_PLACEHOLDER_MISSING = "ERR_CREDENTIAL_PLACEHOLDER_MISSING"
    ERR_CREDENTIAL_PLACEHOLDER_MISMATCH = "ERR_CREDENTIAL_PLACEHOLDER_MISMATCH"
    ERR_P0_DANGEROUS_SQL = "ERR_P0_DANGEROUS_SQL"
    ERR_P0_MULTI_STATEMENT = "ERR_P0_MULTI_STATEMENT"
    ERR_SQL_PARSE_ERROR = "ERR_SQL_PARSE_ERROR"
    ERR_PROFILE_INVALID = "ERR_PROFILE_INVALID"
    ERR_SOURCE_PROFILE_MISSING = "ERR_SOURCE_PROFILE_MISSING"
    ERR_SOURCE_PROFILE_AMBIGUOUS = "ERR_SOURCE_PROFILE_AMBIGUOUS"
    ERR_TARGET_PROFILE_MISSING = "ERR_TARGET_PROFILE_MISSING"
    ERR_TARGET_PROFILE_MISMATCH = "ERR_TARGET_PROFILE_MISMATCH"
    ERR_SOURCE_COLUMN_MISSING = "ERR_SOURCE_COLUMN_MISSING"
    ERR_TARGET_COLUMN_MISSING = "ERR_TARGET_COLUMN_MISSING"
    ERR_TARGET_PRIMARY_KEY_NOT_MAPPED = "ERR_TARGET_PRIMARY_KEY_NOT_MAPPED"
    ERR_TYPE_MISMATCH = "ERR_TYPE_MISMATCH"
    ERR_CAST_TYPE_INCOMPATIBLE = "ERR_CAST_TYPE_INCOMPATIBLE"
    ERR_MISSING_PRIMARY_KEY_DEDUP = "ERR_MISSING_PRIMARY_KEY_DEDUP"
    ERR_DEDUP_SQL_MISMATCH = "ERR_DEDUP_SQL_MISMATCH"
    ERR_UNEXPECTED_DEDUP_SQL = "ERR_UNEXPECTED_DEDUP_SQL"
    ERR_DEDUP_FILTER_MISSING = "ERR_DEDUP_FILTER_MISSING"
    WARN_PII_COLUMN_NOT_MASKED = "WARN_PII_COLUMN_NOT_MASKED"
    WARN_TARGET_PRIMARY_KEY_UNKNOWN = "WARN_TARGET_PRIMARY_KEY_UNKNOWN"
    WARN_UNKNOWN_COLUMN_TYPE = "WARN_UNKNOWN_COLUMN_TYPE"


class GateIssue(BaseModel):
    """一条可解释的门禁问题；``location`` 定位到插件块/字段/规则，便于自动修复。"""

    model_config = ConfigDict(extra="forbid")

    code: GateIssueCode
    message: str = Field(min_length=1, max_length=1024)
    severity: GateSeverity = GateSeverity.ERROR
    location: str = Field(default="", max_length=255)
    repairable: bool = False

    def to_snapshot(self) -> dict[str, Any]:
        """转换为可写入 ``EtlGraphState.gate_validation_errors`` 的纯字典。"""
        return self.model_dump(mode="json")


class GateValidationResult(BaseModel):
    """门禁结果；``passed`` 等价于 ``gate_status == PASSED``。"""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    errors: list[GateIssue] = Field(default_factory=list)
    warnings: list[GateIssue] = Field(default_factory=list)
    ast_digest: str = Field(min_length=_HEX_DIGEST_LENGTH, max_length=_HEX_DIGEST_LENGTH)
    can_auto_repair: bool = False

    @property
    def p0_blocked(self) -> bool:
        """是否存在 P0 级阻断（越权 DDL、明文凭据等）。"""
        return any(issue.severity is GateSeverity.P0_BLOCKED for issue in self.errors)

    @property
    def gate_status(self) -> GateStatusEnum:
        return GateStatusEnum.PASSED if self.passed else GateStatusEnum.FAILED

    def to_state_snapshot(self) -> dict[str, Any]:
        """转换为 ``EtlGraphState`` 需要的门禁字段快照。"""
        return {
            "gate_passed": self.passed,
            "gate_ast_digest": self.ast_digest,
            "gate_validation_errors": [issue.to_snapshot() for issue in self.errors],
            "gate_validation_warnings": [issue.to_snapshot() for issue in self.warnings],
        }
