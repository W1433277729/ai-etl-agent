"""确定性静态门禁（Deterministic Static Gate）。

本模块是 LangGraph 与 Harness 安全内核之间的**确定性**质检边界：门禁绝不调用 LLM，
只依据 ``EtlPlan``、SeaTunnel HOCON 文本、已探查的元数据快照与 ``QualityContract``
做六类硬检查，任何失败都会以结构化 ``GateIssue`` 返回，供自动修复节点或人工澄清使用。

六类硬检查（与任务卡 T3.2 一一对应）：

1. **HOCON AST 语法与结构**：``pyhocon`` 解析 + 插件块提取，校验 ``env`` / ``source`` /
   ``transform`` / ``sink`` 完整、三路 transform 视图串联正确、``sink`` 同时指向
   影子表（或 APPEND 模式下的正式表）与错误表；
2. **零明文凭据**：``source`` 端口令只允许 ``${SECRET_SOURCE_PASSWORD}``，``sink`` 端口令
   只允许 ``${SECRET_TARGET_PASSWORD}``；HOCON 与 ``EtlPlan`` 中任何疑似明文密码/带凭据
   JDBC URL 均判为 ``P0_BLOCKED``；
3. **源端/目标端 Schema 对齐**：映射引用的源字段、目标字段必须真实存在，且
   ``VARCHAR -> DECIMAL/BIGINT`` 等跨族写入必须存在显式 ``CAST`` / ``TRY_CAST``；
4. **高危 SQL / 越权 DDL 拦截（P0）**：用 ``sqlglot`` 解析全部 transform SQL、字段表达式、
   Join 附加谓词与质量规则表达式，出现 ``DROP`` / ``TRUNCATE`` / ``GRANT`` / ``ALTER`` /
   ``DELETE`` / ``UPDATE`` 或多语句注入立即 ``P0_BLOCKED``；
5. **主键去重完整性**：多表 Join 且目标表存在主键时，``dedup_strategy`` 必须覆盖全部主键列，
   且 HOCON 中确实生成了对应 ``ROW_NUMBER()`` 窗口与去重过滤；
6. **敏感 PII 字段受控映射**：源端 PII 列被写入目标表却未配置脱敏转换、也未声明安全豁免时，
   生成安全审批警示（warning），不阻断门禁。

安全约束：任何 ``GateIssue.message`` 都不得包含明文凭据；凭据检查只报告代码、位置与
占位符名称。
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

import sqlglot
from pydantic import BaseModel, ConfigDict, Field
from pyhocon import ConfigFactory
from pyhocon.config_tree import ConfigSubstitution, ConfigTree, ConfigValues
from pyhocon.exceptions import ConfigException
from pyparsing import ParseBaseException
from sqlglot import exp
from sqlglot.errors import ParseError

from app.core.crypto_canonical import compute_sha256_hex
from app.langgraph_agent.llm_provider import detect_dedup_intent
from app.models.enums import GateStatusEnum
from app.schemas.datasource import MetadataProfilePayload
from app.schemas.etl_plan import (
    DEDUP_ROW_NUMBER_COLUMN,
    ERROR_VIEW,
    JOINED_VIEW,
    SOURCE_CREDENTIAL_PLACEHOLDER,
    TARGET_CREDENTIAL_PLACEHOLDER,
    VALID_VIEW,
    EtlPlan,
    FieldMapping,
    HoconCompilationError,
    HoconPluginBlock,
    QualityContract,
    iter_hocon_plugin_blocks,
    negate_sql_predicate,
    parse_hocon_template,
)

__all__ = [
    "DeterministicStaticGate",
    "GateIssue",
    "GateIssueCode",
    "GateSeverity",
    "GateValidationResult",
]

_HEX_DIGEST_LENGTH: Final[int] = 64
_SECTION_ORDER: Final[tuple[str, ...]] = ("env", "source", "transform", "sink")
_SCHEMA_FAMILY_NUMERIC: Final[frozenset[str]] = frozenset({"INTEGER", "DECIMAL", "FLOAT"})
_TYPE_REQUIRES_CAST: Final[frozenset[str]] = frozenset(
    {
        "INTEGER",
        "DECIMAL",
        "FLOAT",
        "BOOLEAN",
        "TEMPORAL",
        "BINARY",
        "JSON",
        "OTHER",
    }
)

_PASSWORD_ASSIGNMENT_RE = re.compile(r"(?im)^[ \t]*password[ \t]*=[ \t]*(?P<value>[^\n#]+?)[ \t]*$")
_URL_CREDENTIAL_RE = re.compile(r"(?i)[?&](?:password|pwd)=[^&\s\"']+")
_JDBC_USERINFO_RE = re.compile(r"(?i)jdbc:[a-z0-9]+://[^\s\"'/]+:[^\s\"'/]+@")
_PLAN_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret[_-]?key|access[_-]?token|api[_-]?key)\b"
    r"\s*[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s,;}\"'&]+)"
)
_CREDENTIAL_KEY_RE = re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)")
_MANAGED_PLACEHOLDER_RE = re.compile(r"^\$\{(?:SECRET_[A-Z0-9_]+|secret://[^}\s]+)\}$")
_EXPLICIT_CAST_RE = re.compile(r"(?i)\b(?:try_)?cast\s*\(")
_DEDUP_FILTER_RE = re.compile(rf"\b{re.escape(DEDUP_ROW_NUMBER_COLUMN)}\b\s*=\s*1\b")
_SQL_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_SQL_COMMENT_RE = re.compile(r"(?:--[^\n]*|/\*.*?\*/)", re.DOTALL)
_DANGEROUS_KEYWORD_RE = re.compile(
    r"(?i)\b(?:drop|truncate|grant|revoke|alter|delete|update|insert|create|merge|copy)\b"
)
_HOCON_PARSE_EXCEPTIONS: Final[tuple[type[BaseException], ...]] = (
    HoconCompilationError,
    ConfigException,
    ParseBaseException,
    ValueError,
    TypeError,
)
_SQL_PARSE_EXCEPTIONS: Final[tuple[type[BaseException], ...]] = (
    ParseError,
    ValueError,
    TypeError,
)

_DANGEROUS_STATEMENT_NAMES: Final[tuple[str, ...]] = (
    "Drop",
    "TruncateTable",
    "Truncate",
    "Grant",
    "Revoke",
    "Alter",
    "Delete",
    "Update",
    "Insert",
    "Create",
    "Merge",
    "Copy",
    "Command",
)
_DANGEROUS_STATEMENT_TYPES: Final[tuple[type[exp.Expression], ...]] = tuple(
    candidate
    for name in _DANGEROUS_STATEMENT_NAMES
    if isinstance((candidate := getattr(exp, name, None)), type)
    and issubclass(candidate, exp.Expression)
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


# ---------------------------------------------------------------------------
# 元数据快照归一化
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _ColumnView:
    name: str
    data_type: str
    is_primary_key: bool


@dataclass(frozen=True, slots=True)
class _ProfileView:
    table_name: str
    columns: Mapping[str, _ColumnView]
    primary_keys: tuple[str, ...]
    pii_columns: Mapping[str, str]


def _as_sequence(value: Any, *, field_name: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray)) or isinstance(value, Mapping):
        raise TypeError(f"{field_name} 必须是元数据快照序列")
    if not isinstance(value, Sequence):
        raise TypeError(f"{field_name} 必须是元数据快照序列")
    return list(value)


def _profile_field(profile: Any, name: str) -> Any:
    if isinstance(profile, Mapping):
        return profile.get(name)
    return getattr(profile, name, None)


def _column_field(column: Any, name: str) -> Any:
    if isinstance(column, Mapping):
        return column.get(name)
    return getattr(column, name, None)


def _normalize_column(column: Any) -> _ColumnView | None:
    name = _column_field(column, "name")
    if not isinstance(name, str) or not name.strip():
        return None
    data_type = _column_field(column, "data_type")
    if not isinstance(data_type, str):
        data_type = ""
    is_primary_key = bool(_column_field(column, "is_primary_key"))
    return _ColumnView(
        name=name.strip(),
        data_type=data_type.strip(),
        is_primary_key=is_primary_key,
    )


def _normalize_profile(profile: Any) -> _ProfileView:
    if isinstance(profile, MetadataProfilePayload):
        raw_columns: Sequence[Any] | None = profile.columns
        raw_primary_keys: Sequence[Any] | None = profile.primary_keys
        raw_pii: Sequence[Any] | None = profile.detected_pii_columns
        table_name = profile.table_name
    else:
        table_name = _profile_field(profile, "table_name")
        schema_snapshot = _profile_field(profile, "schema_snapshot")
        raw_columns = _profile_field(profile, "columns")
        if raw_columns is None and isinstance(schema_snapshot, Mapping):
            raw_columns = schema_snapshot.get("columns")
        raw_primary_keys = _profile_field(profile, "primary_keys")
        if raw_primary_keys is None and isinstance(schema_snapshot, Mapping):
            raw_primary_keys = schema_snapshot.get("primary_keys")
        raw_pii = _profile_field(profile, "detected_pii_columns")
        if raw_pii is None:
            raw_pii = _profile_field(profile, "pii_columns")

    if not isinstance(table_name, str) or not table_name.strip():
        raise ValueError("元数据快照缺少 table_name")
    if raw_columns is None:
        raise ValueError(f"元数据快照 {table_name} 缺少 columns")

    columns: dict[str, _ColumnView] = {}
    for raw_column in _as_sequence(raw_columns, field_name=f"{table_name}.columns"):
        column = _normalize_column(raw_column)
        if column is None:
            raise ValueError(f"元数据快照 {table_name} 存在非法列定义")
        key = column.name.lower()
        if key in columns:
            raise ValueError(f"元数据快照 {table_name} 存在重复列 {column.name}")
        columns[key] = column

    primary_keys: list[str] = []
    for raw_key in _as_sequence(raw_primary_keys, field_name=f"{table_name}.primary_keys"):
        if isinstance(raw_key, str) and raw_key.strip():
            primary_keys.append(raw_key.strip())

    pii_columns: dict[str, str] = {}
    for pii_entry in _as_sequence(raw_pii, field_name=f"{table_name}.detected_pii_columns"):
        column_name = _column_field(pii_entry, "column_name")
        if not isinstance(column_name, str) or not column_name.strip():
            continue
        pii_type = _column_field(pii_entry, "pii_type")
        pii_columns[column_name.strip().lower()] = (
            pii_type if isinstance(pii_type, str) and pii_type else "UNKNOWN"
        )

    return _ProfileView(
        table_name=table_name.strip(),
        columns=columns,
        primary_keys=tuple(primary_keys),
        pii_columns=pii_columns,
    )


def _relation_matches(left: str, right: str) -> bool:
    """表名匹配：先精确（大小写不敏感），再按最后一段表名匹配 ``schema.table``。"""
    left_normalized = left.strip().lower()
    right_normalized = right.strip().lower()
    if left_normalized == right_normalized:
        return True
    return left_normalized.rsplit(".", 1)[-1] == right_normalized.rsplit(".", 1)[-1]


def _find_profile(
    profiles: Sequence[_ProfileView],
    table: str,
) -> tuple[_ProfileView | None, bool]:
    """返回 ``(profile, ambiguous)``。"""
    exact = [profile for profile in profiles if profile.table_name.lower() == table.lower()]
    if exact:
        return (exact[0], False) if len(exact) == 1 else (None, True)
    candidates = [profile for profile in profiles if _relation_matches(profile.table_name, table)]
    if not candidates:
        return None, False
    if len(candidates) > 1:
        return None, True
    return candidates[0], False


def _resolve_profiles(
    plan: EtlPlan,
    source_profiles: Sequence[Any],
    target_profile: Any,
) -> tuple[dict[str, _ProfileView], _ProfileView | None, list[GateIssue]]:
    """把异构元数据快照归一化并解析到计划中的源表/目标表。"""
    issues: list[GateIssue] = []
    normalized_sources: list[_ProfileView] = []
    for raw_profile in source_profiles:
        try:
            normalized_sources.append(_normalize_profile(raw_profile))
        except (TypeError, ValueError) as exc:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_PROFILE_INVALID,
                    message=f"元数据快照无法解析：{exc}",
                    severity=GateSeverity.ERROR,
                    location="source_profiles",
                    repairable=False,
                )
            )

    source_views: dict[str, _ProfileView] = {}
    for table in plan.source_tables:
        profile, ambiguous = _find_profile(normalized_sources, table)
        if profile is None:
            issues.append(
                GateIssue(
                    code=(
                        GateIssueCode.ERR_SOURCE_PROFILE_AMBIGUOUS
                        if ambiguous
                        else GateIssueCode.ERR_SOURCE_PROFILE_MISSING
                    ),
                    message=f"源表 {table} 缺少可用的只读元数据快照",
                    severity=GateSeverity.ERROR,
                    location=f"source_profiles.{table}",
                    repairable=False,
                )
            )
            continue
        source_views[table] = profile

    target_view: _ProfileView | None = None
    if target_profile is None:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_TARGET_PROFILE_MISSING,
                message=f"目标表 {plan.target_table} 缺少可用的只读元数据快照",
                severity=GateSeverity.ERROR,
                location="target_profile",
                repairable=False,
            )
        )
    else:
        try:
            target_view = _normalize_profile(target_profile)
        except (TypeError, ValueError) as exc:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_PROFILE_INVALID,
                    message=f"目标端元数据快照无法解析：{exc}",
                    severity=GateSeverity.ERROR,
                    location="target_profile",
                    repairable=False,
                )
            )
        else:
            if not _relation_matches(target_view.table_name, plan.target_table):
                issues.append(
                    GateIssue(
                        code=GateIssueCode.ERR_TARGET_PROFILE_MISMATCH,
                        message=(
                            f"目标端元数据快照属于表 {target_view.table_name}，"
                            f"与计划目标表 {plan.target_table} 不一致"
                        ),
                        severity=GateSeverity.ERROR,
                        location="target_profile",
                        repairable=False,
                    )
                )
                target_view = None
    return source_views, target_view, issues


# ---------------------------------------------------------------------------
# 类型族与兼容性
# ---------------------------------------------------------------------------
def _type_family(raw_type: str) -> str:
    normalized = re.sub(r"\s+", " ", raw_type.strip().lower())
    if not normalized:
        return ""
    normalized = re.sub(r"\(.*\)$", "", normalized).strip()
    normalized = re.sub(r"^nullable\((.*)\)$", r"\1", normalized)
    if normalized in {
        "varchar",
        "char",
        "nchar",
        "nvarchar",
        "text",
        "tinytext",
        "mediumtext",
        "longtext",
        "string",
        "uuid",
        "citext",
        "enum",
    }:
        return "TEXT"
    if normalized in {
        "tinyint",
        "smallint",
        "int",
        "int2",
        "int4",
        "int8",
        "integer",
        "bigint",
        "serial",
        "bigserial",
        "smallserial",
        "byte",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uint128",
        "uint256",
    }:
        return "INTEGER"
    if normalized in {"decimal", "numeric", "number", "money", "dec", "fixed"}:
        return "DECIMAL"
    if normalized in {"float", "double", "real", "double precision", "float32", "float64"}:
        return "FLOAT"
    if normalized in {"bool", "boolean", "logical"}:
        return "BOOLEAN"
    if normalized in {
        "date",
        "datetime",
        "datetime2",
        "datetime64",
        "timestamp",
        "timestamptz",
        "timestamp with time zone",
        "timestamp without time zone",
        "time",
        "time with time zone",
        "time without time zone",
    }:
        return "TEMPORAL"
    if normalized in {"blob", "binary", "varbinary", "bytea", "raw", "clob"}:
        return "BINARY"
    if normalized in {"json", "jsonb"}:
        return "JSON"
    if normalized in {"bit", "varbit"}:
        return "BOOLEAN"
    return "OTHER"


def _requires_explicit_cast(source_family: str, target_family: str) -> bool:
    if not source_family or not target_family:
        return False
    if source_family == target_family:
        return False
    if source_family in _SCHEMA_FAMILY_NUMERIC and target_family in _SCHEMA_FAMILY_NUMERIC:
        return False
    if source_family == "TEXT":
        return target_family in _TYPE_REQUIRES_CAST
    if target_family == "TEXT":
        return source_family in {"BINARY", "JSON"}
    return True


def _has_explicit_cast(mapping: FieldMapping) -> bool:
    if mapping.cast_to is not None:
        return True
    return bool(mapping.expression and _EXPLICIT_CAST_RE.search(mapping.expression))


# ---------------------------------------------------------------------------
# HOCON 结构与凭据检查
# ---------------------------------------------------------------------------
def _safe_blocks(hocon_text: str) -> tuple[HoconPluginBlock, ...]:
    return iter_hocon_plugin_blocks(hocon_text)


def _parse_block_node(block: HoconPluginBlock) -> tuple[ConfigTree | None, GateIssue | None]:
    try:
        parsed = ConfigFactory.parse_string(
            f"{block.plugin} {{ {block.body} }}",
            resolve=False,
        )
        node = parsed.get(block.plugin)
    except _HOCON_PARSE_EXCEPTIONS as exc:
        return None, GateIssue(
            code=GateIssueCode.ERR_HOCON_BLOCK_PARSE_ERROR,
            message=f"{block.section}.{block.plugin} 插件块无法解析：{type(exc).__name__}",
            severity=GateSeverity.ERROR,
            location=f"{block.section}.{block.plugin}",
            repairable=True,
        )
    if not isinstance(node, ConfigTree):
        return None, GateIssue(
            code=GateIssueCode.ERR_HOCON_BLOCK_PARSE_ERROR,
            message=f"{block.section}.{block.plugin} 插件块不是对象",
            severity=GateSeverity.ERROR,
            location=f"{block.section}.{block.plugin}",
            repairable=True,
        )
    return node, None


def _node_str(node: ConfigTree | None, key: str) -> str | None:
    if node is None:
        return None
    value = node.get(key)
    return value.strip() if isinstance(value, str) else None


def _normalized_text(hocon_text: str) -> str:
    normalized_newlines = hocon_text.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.strip() for line in normalized_newlines.splitlines() if line.strip())


def _compute_ast_digest(
    hocon_text: str,
    blocks: Sequence[HoconPluginBlock],
) -> str:
    """对 HOCON 的规范化文本与插件块骨架计算 SHA256 指纹。

    规范化会忽略纯缩进/空行差异（等价于 AST 归一化），但任何字段、SQL 或插件顺序变化
    都会改变指纹，供 ``pipeline_versions`` / 证据账本绑定制品内容。
    """
    skeleton = [
        {
            "section": block.section,
            "plugin": block.plugin,
            "body": _normalized_text(block.body),
        }
        for block in blocks
    ]
    return compute_sha256_hex(
        {
            "hocon_normalized": _normalized_text(hocon_text),
            "plugin_skeleton": skeleton,
        }
    )


def _section_present(hocon_text: str, section: str) -> bool:
    return bool(re.search(rf"(?m)^[ \t]*{re.escape(section)}[ \t]*\{{", hocon_text))


def _block_for_offset(
    blocks: Sequence[HoconPluginBlock],
    offset: int,
) -> HoconPluginBlock | None:
    for block in blocks:
        if block.start <= offset <= block.end:
            return block
    return None


def _check_structure(
    hocon_text: str,
    blocks: Sequence[HoconPluginBlock],
    plan: EtlPlan,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    missing_sections = [name for name in _SECTION_ORDER if not _section_present(hocon_text, name)]
    if missing_sections:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SECTION_MISSING,
                message=f"HOCON 缺少必需段落：{missing_sections}",
                severity=GateSeverity.ERROR,
                location="hocon",
                repairable=True,
            )
        )

    source_blocks = [block for block in blocks if block.section == "source"]
    transform_blocks = [block for block in blocks if block.section == "transform"]
    sink_blocks = [block for block in blocks if block.section == "sink"]

    if len(source_blocks) != len(plan.source_tables):
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SOURCE_COUNT_MISMATCH,
                message=(
                    f"source 插件块数量 {len(source_blocks)} 与计划源表数量 "
                    f"{len(plan.source_tables)} 不一致"
                ),
                severity=GateSeverity.ERROR,
                location="source",
                repairable=True,
            )
        )
    if len(sink_blocks) != 2:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SINK_TARGET_MISMATCH,
                message=f"sink 必须同时包含有效数据与错误分流两个目标，实际 {len(sink_blocks)} 个",
                severity=GateSeverity.ERROR,
                location="sink",
                repairable=True,
            )
        )
    if len(transform_blocks) != 3:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_TRANSFORM_VIEWS_MISSING,
                message=f"transform 必须包含三路 SQL 视图，实际 {len(transform_blocks)} 个",
                severity=GateSeverity.ERROR,
                location="transform",
                repairable=True,
            )
        )
    return issues


def _normalize_hocon_scalar(value: Any) -> str:
    """将 pyhocon ConfigTree 叶子值归一化为字符串，保留 ${...} 占位符原文。"""
    if isinstance(value, ConfigSubstitution):
        return f"${{{value.variable}}}"
    if isinstance(value, ConfigValues):
        return "".join(_normalize_hocon_scalar(token) for token in value.tokens)
    if value is None:
        return ""
    return str(value).strip().strip('"').strip("'").strip()


def _is_managed_placeholder(value: str) -> bool:
    return bool(_MANAGED_PLACEHOLDER_RE.fullmatch(value.strip()))


def _scan_config_tree_credentials(
    node: Any,
    *,
    path: str,
    section: str | None,
    block_plugin: str | None,
    block_id: int | None,
    covered_blocks: set[int],
    issues: list[GateIssue],
    seen_locations: set[tuple[str, str]],
) -> None:
    """递归遍历 HOCON ConfigTree，拦截所有敏感键的非受管凭据（不区分大小写）。"""
    if isinstance(node, (ConfigTree, Mapping)):
        for raw_key, child in node.items():
            key = str(raw_key).strip().strip('"').strip("'")
            child_path = f"{path}.{key}" if path else key
            if isinstance(child, (ConfigTree, Mapping)):
                next_section = section
                next_plugin = block_plugin
                if path == "" and key in _SECTION_ORDER:
                    next_section = key
                elif path in {"source", "sink", "transform", "env"} and section is not None:
                    next_plugin = key
                _scan_config_tree_credentials(
                    child,
                    path=child_path,
                    section=next_section,
                    block_plugin=next_plugin,
                    block_id=block_id,
                    covered_blocks=covered_blocks,
                    issues=issues,
                    seen_locations=seen_locations,
                )
                continue
            if isinstance(child, list):
                for idx, item in enumerate(child):
                    item_path = f"{child_path}[{idx}]"
                    if isinstance(item, (ConfigTree, Mapping, list)):
                        _scan_config_tree_credentials(
                            item,
                            path=item_path,
                            section=section,
                            block_plugin=block_plugin,
                            block_id=block_id,
                            covered_blocks=covered_blocks,
                            issues=issues,
                            seen_locations=seen_locations,
                        )
                    elif _CREDENTIAL_KEY_RE.search(key):
                        normalized = _normalize_hocon_scalar(item)
                        if not _is_managed_placeholder(normalized):
                            loc = f"{section}.{block_plugin}" if section and block_plugin else child_path
                            sig = (GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, child_path)
                            if sig not in seen_locations:
                                seen_locations.add(sig)
                                issues.append(
                                    GateIssue(
                                        code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                                        message=(
                                            f"{loc} 的敏感配置项 {key} 不是受管占位符"
                                            "（值已隐去，严禁明文凭据进入 HOCON）"
                                        ),
                                        severity=GateSeverity.P0_BLOCKED,
                                        location=loc,
                                        repairable=False,
                                    )
                                )
                continue

            if not _CREDENTIAL_KEY_RE.search(key):
                continue

            normalized = _normalize_hocon_scalar(child)
            loc = f"{section}.{block_plugin}" if section and block_plugin else child_path
            if key.lower() == "password" and block_id is not None:
                covered_blocks.add(block_id)

            if key.lower() == "password" and section in {"source", "sink"}:
                expected = (
                    SOURCE_CREDENTIAL_PLACEHOLDER
                    if section == "source"
                    else TARGET_CREDENTIAL_PLACEHOLDER
                )
                wrong = (
                    TARGET_CREDENTIAL_PLACEHOLDER
                    if section == "source"
                    else SOURCE_CREDENTIAL_PLACEHOLDER
                )
                if normalized == expected:
                    continue
                if normalized == wrong:
                    sig = (GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH.value, loc)
                    if sig not in seen_locations:
                        seen_locations.add(sig)
                        issues.append(
                            GateIssue(
                                code=GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH,
                                message=(
                                    f"{loc} 使用了错误的凭据占位符"
                                    "（源/目标凭据不得互换）"
                                ),
                                severity=GateSeverity.P0_BLOCKED,
                                location=loc,
                                repairable=False,
                            )
                        )
                    continue

            if key.lower() == "password" and section not in {"source", "sink", None}:
                sig = (GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, child_path)
                if sig not in seen_locations:
                    seen_locations.add(sig)
                    issues.append(
                        GateIssue(
                            code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                            message=f"{section} 段落中不允许出现 password 赋值",
                            severity=GateSeverity.P0_BLOCKED,
                            location=loc,
                            repairable=False,
                        )
                    )
                continue

            if not _is_managed_placeholder(normalized):
                sig = (GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, child_path)
                if sig not in seen_locations:
                    seen_locations.add(sig)
                    issues.append(
                        GateIssue(
                            code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                            message=(
                                f"{loc} 的敏感配置项 {key} 不是受管占位符"
                                "（值已隐去，严禁明文凭据进入 HOCON）"
                            ),
                            severity=GateSeverity.P0_BLOCKED,
                            location=loc,
                            repairable=False,
                        )
                    )


def _check_credentials(
    hocon_text: str,
    blocks: Sequence[HoconPluginBlock],
    *,
    parsed_tree: ConfigTree | None = None,
    block_nodes: Mapping[int, ConfigTree | None] | None = None,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    assignments = list(_PASSWORD_ASSIGNMENT_RE.finditer(hocon_text))

    covered: set[int] = set()
    seen_locations: set[tuple[str, str]] = set()
    for match in assignments:
        block = _block_for_offset(blocks, match.start())
        value = match.group("value").strip().strip('"').strip("'").strip()
        if block is None:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                    message="password 赋值出现在任何插件块之外",
                    severity=GateSeverity.P0_BLOCKED,
                    location="hocon",
                    repairable=False,
                )
            )
            continue
        covered.add(id(block))
        loc = f"{block.section}.{block.plugin}"
        if block.section == "source":
            expected = SOURCE_CREDENTIAL_PLACEHOLDER
            wrong = TARGET_CREDENTIAL_PLACEHOLDER
        elif block.section == "sink":
            expected = TARGET_CREDENTIAL_PLACEHOLDER
            wrong = SOURCE_CREDENTIAL_PLACEHOLDER
        else:
            seen_locations.add((GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, f"{loc}.password"))
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                    message=f"{block.section} 段落中不允许出现 password 赋值",
                    severity=GateSeverity.P0_BLOCKED,
                    location=loc,
                    repairable=False,
                )
            )
            continue
        if value == expected:
            continue
        if value == wrong:
            seen_locations.add((GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH.value, loc))
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH,
                    message=(
                        f"{loc} 使用了错误的凭据占位符"
                        "（源/目标凭据不得互换）"
                    ),
                    severity=GateSeverity.P0_BLOCKED,
                    location=loc,
                    repairable=False,
                )
            )
            continue
        seen_locations.add((GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, f"{loc}.password"))
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                message=(
                    f"{loc} 的 password 不是受管占位符"
                    "（值已隐去，严禁明文凭据进入 HOCON）"
                ),
                severity=GateSeverity.P0_BLOCKED,
                location=loc,
                repairable=False,
            )
        )

    # 递归扫描 ConfigTree（覆盖冒号语法、引号键、同行多属性及所有敏感键名）
    if block_nodes is not None:
        for block in blocks:
            node = block_nodes.get(id(block))
            if node is not None:
                _scan_config_tree_credentials(
                    node,
                    path=f"{block.section}.{block.plugin}",
                    section=block.section,
                    block_plugin=block.plugin,
                    block_id=id(block),
                    covered_blocks=covered,
                    issues=issues,
                    seen_locations=seen_locations,
                )
    if parsed_tree is not None:
        _scan_config_tree_credentials(
            parsed_tree,
            path="",
            section=None,
            block_plugin=None,
            block_id=None,
            covered_blocks=covered,
            issues=issues,
            seen_locations=seen_locations,
        )

    for block in blocks:
        if block.section not in {"source", "sink"}:
            continue
        if id(block) not in covered:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISSING,
                    message=f"{block.section}.{block.plugin} 缺少 password 占位符",
                    severity=GateSeverity.ERROR,
                    location=f"{block.section}.{block.plugin}",
                    repairable=True,
                )
            )

    if _URL_CREDENTIAL_RE.search(hocon_text) or _JDBC_USERINFO_RE.search(hocon_text):
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                message="HOCON 中的 JDBC URL 疑似内嵌明文凭据（已隐去具体内容）",
                severity=GateSeverity.P0_BLOCKED,
                location="hocon.source.url",
                repairable=False,
            )
        )
    return issues


def _plan_contains_plaintext_credential(plan: EtlPlan) -> bool:
    serialized = json.dumps(plan.model_dump(mode="json"), ensure_ascii=False)
    if _JDBC_USERINFO_RE.search(serialized):
        return True
    for match in _PLAN_CREDENTIAL_RE.finditer(serialized):
        value = match.group("value")
        if not value.startswith("${SECRET_"):
            return True
    return False


# ---------------------------------------------------------------------------
# SQL 安全检查
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _SqlFragment:
    location: str
    sql: str


def _transform_queries(
    blocks: Sequence[HoconPluginBlock],
    nodes: Mapping[int, ConfigTree | None],
) -> dict[str, str]:
    queries: dict[str, str] = {}
    for block in blocks:
        if block.section != "transform":
            continue
        node = nodes.get(id(block))
        view = _node_str(node, "plugin_output")
        query = _node_str(node, "query")
        if view and query:
            queries[view] = query
    return queries


def _source_queries(
    blocks: Sequence[HoconPluginBlock],
    nodes: Mapping[int, ConfigTree | None],
) -> dict[str, str]:
    """提取 source 插件查询（用于识别下推到源端的去重窗口）。"""
    queries: dict[str, str] = {}
    for block in blocks:
        if block.section != "source":
            continue
        node = nodes.get(id(block))
        alias = _node_str(node, "plugin_output")
        query = _node_str(node, "query")
        if alias and query:
            queries[alias] = query
    return queries


def _collect_sql_fragments(plan: EtlPlan, quality: QualityContract) -> list[_SqlFragment]:
    """把自由 SQL 片段包装为可解析的探针查询，仅供 ``sqlglot`` 静态分析，绝不执行。"""
    fragments: list[_SqlFragment] = []
    for mapping in plan.field_mappings:
        if mapping.expression:
            fragments.append(
                _SqlFragment(
                    location=f"field_mappings.{mapping.target_column}.expression",
                    sql=f"SELECT {mapping.expression} FROM __gate_probe",  # noqa: S608
                )
            )
    for join in plan.join_conditions:
        for index, predicate in enumerate(join.extra_predicates):
            probe_sql = f"SELECT 1 FROM __gate_probe WHERE {predicate}"  # noqa: S608
            fragments.append(
                _SqlFragment(
                    location=f"join_conditions[{index}].extra_predicates",
                    sql=probe_sql,
                )
            )
    for rule in quality.rules:
        probe_sql = f"SELECT 1 FROM __gate_probe WHERE {rule.sql_predicate}"  # noqa: S608
        fragments.append(
            _SqlFragment(
                location=f"quality.rules.{rule.rule_id}.sql_predicate",
                sql=probe_sql,
            )
        )
    return fragments


def _dangerous_nodes(tree: exp.Expression) -> list[str]:
    found: list[str] = []
    for node in tree.walk():
        if isinstance(node, _DANGEROUS_STATEMENT_TYPES):
            found.append(type(node).__name__)
    return found


def _strip_sql_literals(sql: str) -> str:
    """剥离 SQL 字符串字面量与注释，供解析失败时的兜底高危关键字扫描。"""
    without_literals = _SQL_LITERAL_RE.sub("''", sql)
    return _SQL_COMMENT_RE.sub(" ", without_literals)


def _check_sql_safety(
    plan: EtlPlan,
    quality: QualityContract,
    transform_queries: Mapping[str, str],
    source_queries: Mapping[str, str] | None = None,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    fragments = [
        _SqlFragment(location=f"source.{alias}.query", sql=sql)
        for alias, sql in (source_queries or {}).items()
    ]
    fragments.extend(
        _SqlFragment(location=f"transform.{view}.query", sql=sql)
        for view, sql in transform_queries.items()
    )
    fragments.extend(_collect_sql_fragments(plan, quality))

    for fragment in fragments:
        try:
            statements = sqlglot.parse(fragment.sql)
        except _SQL_PARSE_EXCEPTIONS:
            # 解析失败时退化为字符级兜底扫描：先剥离字符串字面量与注释，避免把
            # 错误码/描述中的关键字误判为 DDL，再检查多语句与高危关键字。
            sanitized = _strip_sql_literals(fragment.sql)
            fallback: list[GateIssue] = []
            if ";" in sanitized:
                fallback.append(
                    GateIssue(
                        code=GateIssueCode.ERR_P0_MULTI_STATEMENT,
                        message="SQL 片段包含多语句分隔符 ;，禁止多语句注入",
                        severity=GateSeverity.P0_BLOCKED,
                        location=fragment.location,
                        repairable=False,
                    )
                )
            keywords = sorted(
                {match.group(0).upper() for match in _DANGEROUS_KEYWORD_RE.finditer(sanitized)}
            )
            if keywords:
                fallback.append(
                    GateIssue(
                        code=GateIssueCode.ERR_P0_DANGEROUS_SQL,
                        message=f"SQL 片段包含高危关键字：{keywords}",
                        severity=GateSeverity.P0_BLOCKED,
                        location=fragment.location,
                        repairable=False,
                    )
                )
            if not fallback:
                fallback.append(
                    GateIssue(
                        code=GateIssueCode.ERR_SQL_PARSE_ERROR,
                        message="SQL 片段无法被 sqlglot 解析（语法错误或方言不兼容）",
                        severity=GateSeverity.ERROR,
                        location=fragment.location,
                        repairable=True,
                    )
                )
            issues.extend(fallback)
            continue
        statements = [statement for statement in statements if statement is not None]
        if len(statements) != 1:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_P0_MULTI_STATEMENT,
                    message=f"检测到 {len(statements)} 条 SQL 语句，禁止多语句注入",
                    severity=GateSeverity.P0_BLOCKED,
                    location=fragment.location,
                    repairable=False,
                )
            )
            continue
        statement = statements[0]
        if not isinstance(statement, exp.Query):
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_P0_DANGEROUS_SQL,
                    message=f"只允许 SELECT 查询，实际为 {type(statement).__name__}",
                    severity=GateSeverity.P0_BLOCKED,
                    location=fragment.location,
                    repairable=False,
                )
            )
            continue
        dangerous = _dangerous_nodes(statement)
        if dangerous:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_P0_DANGEROUS_SQL,
                    message=f"检测到高危 SQL 节点：{sorted(set(dangerous))}",
                    severity=GateSeverity.P0_BLOCKED,
                    location=fragment.location,
                    repairable=False,
                )
            )
    return issues


# ---------------------------------------------------------------------------
# 视图串联、目标表与质量规则绑定
# ---------------------------------------------------------------------------
def _check_view_wiring(
    blocks: Sequence[HoconPluginBlock],
    nodes: Mapping[int, ConfigTree | None],
    plan: EtlPlan,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    source_outputs: list[str] = []
    transform_outputs: list[str] = []
    sink_inputs: list[str] = []
    for block in blocks:
        node = nodes.get(id(block))
        if block.section == "source":
            output = _node_str(node, "plugin_output")
            if output:
                source_outputs.append(output)
        elif block.section == "transform":
            output = _node_str(node, "plugin_output")
            if output:
                transform_outputs.append(output)
        elif block.section == "sink":
            plugin_input = _node_str(node, "plugin_input")
            if plugin_input:
                sink_inputs.append(plugin_input)

    missing_views = [
        view for view in (JOINED_VIEW, VALID_VIEW, ERROR_VIEW) if view not in transform_outputs
    ]
    if missing_views:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_TRANSFORM_VIEWS_MISSING,
                message=f"缺少必需的 transform 视图：{missing_views}",
                severity=GateSeverity.ERROR,
                location="transform",
                repairable=True,
            )
        )

    joined_node = _find_transform_node(blocks, nodes, JOINED_VIEW)
    valid_node = _find_transform_node(blocks, nodes, VALID_VIEW)
    error_node = _find_transform_node(blocks, nodes, ERROR_VIEW)

    if joined_node is not None:
        joined_inputs = _split_inputs(_node_str(joined_node, "plugin_input"))
        if set(joined_inputs) != set(source_outputs):
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_HOCON_VIEW_WIRING,
                    message="joined_records_view 的输入必须恰好覆盖全部 source 插件输出",
                    severity=GateSeverity.ERROR,
                    location=f"transform.{JOINED_VIEW}",
                    repairable=True,
                )
            )
    for view, node in ((VALID_VIEW, valid_node), (ERROR_VIEW, error_node)):
        if node is None:
            continue
        inputs = _split_inputs(_node_str(node, "plugin_input"))
        if inputs != [JOINED_VIEW]:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_HOCON_VIEW_WIRING,
                    message=f"{view} 必须只消费 {JOINED_VIEW}",
                    severity=GateSeverity.ERROR,
                    location=f"transform.{view}",
                    repairable=True,
                )
            )

    expected_valid_target = (
        plan.shadow_table if plan.write_mode == "SHADOW_ATOMIC_SWAP" else plan.target_table
    )
    expected_targets = {expected_valid_target.lower(), plan.error_table.lower()}
    if set(sink_inputs) != {VALID_VIEW, ERROR_VIEW}:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_VIEW_WIRING,
                message="sink 必须分别消费 valid_records_view 与 error_records_view",
                severity=GateSeverity.ERROR,
                location="sink",
                repairable=True,
            )
        )
    actual_targets = {
        table.lower()
        for block in blocks
        if block.section == "sink"
        for table in [_node_str(nodes.get(id(block)), "table")]
        if table
    }
    if actual_targets != expected_targets:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SINK_TARGET_MISMATCH,
                message=(
                    f"sink 目标表 {sorted(actual_targets)} 与计划期望 "
                    f"{sorted(expected_targets)} 不一致"
                ),
                severity=GateSeverity.ERROR,
                location="sink",
                repairable=True,
            )
        )
    return issues


def _find_transform_node(
    blocks: Sequence[HoconPluginBlock],
    nodes: Mapping[int, ConfigTree | None],
    view: str,
) -> ConfigTree | None:
    for block in blocks:
        if block.section != "transform":
            continue
        node = nodes.get(id(block))
        if _node_str(node, "plugin_output") == view:
            return node
    return None


def _split_inputs(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _check_quality_binding(
    transform_queries: Mapping[str, str],
    plan: EtlPlan,
    quality: QualityContract,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    error_sql = transform_queries.get(ERROR_VIEW)
    valid_sql = transform_queries.get(VALID_VIEW)

    if error_sql is not None:
        for rule in quality.rules:
            negated = negate_sql_predicate(rule.sql_predicate)
            if f"'{rule.error_code}'" not in error_sql or not (
                rule.sql_predicate in error_sql or negated in error_sql
            ):
                issues.append(
                    GateIssue(
                        code=GateIssueCode.ERR_QUALITY_RULE_MISSING_IN_HOCON,
                        message=f"质量规则 {rule.rule_id} 未出现在错误分流视图中",
                        severity=GateSeverity.ERROR,
                        location=f"quality.rules.{rule.rule_id}",
                        repairable=True,
                    )
                )

    if valid_sql is not None:
        selected = _selected_column_names(valid_sql)
        expected = {column.lower() for column in plan.target_columns}
        if selected is not None and selected != expected:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_VALID_VIEW_COLUMNS_MISMATCH,
                    message=(
                        "valid_records_view 输出列与 EtlPlan 目标列不一致："
                        f"缺少 {sorted(expected - selected)}，多出 {sorted(selected - expected)}"
                    ),
                    severity=GateSeverity.ERROR,
                    location=f"transform.{VALID_VIEW}",
                    repairable=True,
                )
            )
    return issues


def _selected_column_names(sql: str) -> set[str] | None:
    try:
        tree = sqlglot.parse_one(sql)
    except _SQL_PARSE_EXCEPTIONS:
        return None
    names: set[str] = set()
    for projection in tree.expressions:
        if isinstance(projection, exp.Star):
            return None
        column = projection.alias_or_name
        if column:
            names.add(column.lower())
    return names


# ---------------------------------------------------------------------------
# Schema 对齐
# ---------------------------------------------------------------------------
def _check_schema_alignment(
    plan: EtlPlan,
    source_views: Mapping[str, _ProfileView],
    target_profile: _ProfileView | None,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    target_columns = {column.lower() for column in plan.target_columns}
    if target_profile is not None:
        for primary_key in target_profile.primary_keys:
            if primary_key.lower() not in target_columns:
                issues.append(
                    GateIssue(
                        code=GateIssueCode.ERR_TARGET_PRIMARY_KEY_NOT_MAPPED,
                        message=f"目标表主键列 {primary_key} 未在 field_mappings 中映射",
                        severity=GateSeverity.ERROR,
                        location=f"target_profile.{target_profile.table_name}",
                        repairable=True,
                    )
                )

    for mapping in plan.field_mappings:
        source_profile = source_views.get(mapping.source_table)
        source_column: _ColumnView | None = None
        if source_profile is not None:
            source_column = source_profile.columns.get(mapping.source_column.lower())
            if source_column is None:
                issues.append(
                    GateIssue(
                        code=GateIssueCode.ERR_SOURCE_COLUMN_MISSING,
                        message=(
                            f"源字段 {mapping.source_table}.{mapping.source_column} "
                            "在元数据快照中不存在"
                        ),
                        severity=GateSeverity.ERROR,
                        location=f"source_profiles.{mapping.source_table}",
                        repairable=True,
                    )
                )

        target_column: _ColumnView | None = None
        if target_profile is not None:
            target_column = target_profile.columns.get(mapping.target_column.lower())
            if target_column is None:
                issues.append(
                    GateIssue(
                        code=GateIssueCode.ERR_TARGET_COLUMN_MISSING,
                        message=(
                            f"目标字段 {mapping.target_column} "
                            f"在目标端元数据快照 {target_profile.table_name} 中不存在"
                        ),
                        severity=GateSeverity.ERROR,
                        location=f"target_profile.{target_profile.table_name}",
                        repairable=True,
                    )
                )

        if source_column is None or target_column is None:
            continue
        issues.extend(_check_type_compatibility(mapping, source_column, target_column))
    return issues


def _check_type_compatibility(
    mapping: FieldMapping,
    source_column: _ColumnView,
    target_column: _ColumnView,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    explicit_cast = _has_explicit_cast(mapping)
    if not source_column.data_type or not target_column.data_type:
        if explicit_cast:
            return []
        return [
            GateIssue(
                code=GateIssueCode.WARN_UNKNOWN_COLUMN_TYPE,
                message=(
                    f"字段 {mapping.source_column} -> {mapping.target_column} "
                    "缺少可判定的数据类型，无法完成类型兼容性校验"
                ),
                severity=GateSeverity.WARNING,
                location=f"field_mappings.{mapping.target_column}",
                repairable=False,
            )
        ]

    source_family = _type_family(source_column.data_type)
    target_family = _type_family(target_column.data_type)

    if _requires_explicit_cast(source_family, target_family) and not explicit_cast:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_TYPE_MISMATCH,
                message=(
                    f"字段 {mapping.source_column}({source_column.data_type}) 写入 "
                    f"{mapping.target_column}({target_column.data_type}) "
                    "必须配置显式 CAST 或 cast_to"
                ),
                severity=GateSeverity.ERROR,
                location=f"field_mappings.{mapping.target_column}",
                repairable=True,
            )
        )
        return issues

    if mapping.cast_to is not None:
        cast_family = _type_family(mapping.cast_to)
        if _requires_explicit_cast(cast_family, target_family):
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_CAST_TYPE_INCOMPATIBLE,
                    message=(
                        f"显式 CAST 类型 {mapping.cast_to} 与目标列类型 "
                        f"{target_column.data_type} 不兼容"
                    ),
                    severity=GateSeverity.ERROR,
                    location=f"field_mappings.{mapping.target_column}",
                    repairable=True,
                )
            )
    return issues


# ---------------------------------------------------------------------------
# 主键去重
# ---------------------------------------------------------------------------
def _required_dedup_keys(
    plan: EtlPlan,
    target_profile: _ProfileView | None,
) -> tuple[list[str], list[GateIssue]]:
    warnings: list[GateIssue] = []
    keys: list[str] = []
    if target_profile is not None:
        keys.extend(target_profile.primary_keys)
    for key in plan.primary_keys:
        if key.lower() not in {item.lower() for item in keys}:
            keys.append(key)
    if not keys:
        warnings.append(
            GateIssue(
                code=GateIssueCode.WARN_TARGET_PRIMARY_KEY_UNKNOWN,
                message="目标端主键未知，无法校验主键去重完整性",
                severity=GateSeverity.WARNING,
                location="target_profile",
                repairable=False,
            )
        )
    return keys, warnings


def _check_dedup_strategy(
    plan: EtlPlan,
    target_profile: _ProfileView | None,
    transform_queries: Mapping[str, str],
    source_queries: Mapping[str, str] | None = None,
    *,
    dedup_intent: bool = False,
) -> tuple[list[GateIssue], list[GateIssue]]:
    errors: list[GateIssue] = []
    warnings: list[GateIssue] = []
    keys, key_warnings = _required_dedup_keys(plan, target_profile)
    warnings.extend(key_warnings)

    # 去重是硬要求的两类来源：
    # 1. 多表 Join（行数必然放大，必须按主键收敛）；
    # 2. 需求文本明确表达"去重 / 只保留最新一条"（单表同样可能含重复主键）。
    # 第二类是 T3.3 自然语言槽位的兜底：即使意图解析漏掉，也绝不允许静默放行。
    dedup_required = len(plan.source_tables) > 1 or dedup_intent
    if dedup_required and keys:
        if plan.dedup_strategy is None:
            reason = (
                "多表 Join 且目标表存在主键，必须配置 dedup_strategy"
                if len(plan.source_tables) > 1
                else "需求声明了去重/仅保留最新记录，但 EtlPlan 未配置 dedup_strategy"
            )
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP,
                    message=f"{reason}；需覆盖主键列 {keys}",
                    severity=GateSeverity.ERROR,
                    location="dedup_strategy",
                    repairable=True,
                )
            )
        else:
            missing = [
                key
                for key in keys
                if key.lower() not in {item.lower() for item in plan.dedup_strategy.partition_keys}
            ]
            if missing:
                errors.append(
                    GateIssue(
                        code=GateIssueCode.ERR_MISSING_PRIMARY_KEY_DEDUP,
                        message=f"dedup_strategy.partition_keys 未覆盖目标主键列：{missing}",
                        severity=GateSeverity.ERROR,
                        location="dedup_strategy",
                        repairable=True,
                    )
                )

    joined_sql = transform_queries.get(JOINED_VIEW)
    source_windows = [
        window
        for query in (source_queries or {}).values()
        for window in _row_number_windows(query)
    ]
    dedup_windows = [*(_row_number_windows(joined_sql) if joined_sql else []), *source_windows]
    if plan.dedup_strategy is None:
        if dedup_windows:
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_UNEXPECTED_DEDUP_SQL,
                    message="EtlPlan 未声明 dedup_strategy，但 HOCON 中生成了 ROW_NUMBER 去重",
                    severity=GateSeverity.ERROR,
                    location=f"transform.{JOINED_VIEW}",
                    repairable=True,
                )
            )
        return errors, warnings

    if not dedup_windows:
        errors.append(
            GateIssue(
                code=GateIssueCode.ERR_DEDUP_SQL_MISMATCH,
                message="HOCON 中未找到与 dedup_strategy 对应的 ROW_NUMBER 去重窗口",
                severity=GateSeverity.ERROR,
                location=f"transform.{JOINED_VIEW}",
                repairable=True,
            )
        )
    else:
        expected_keys = {key.lower() for key in plan.dedup_strategy.partition_keys}
        expected_partition_columns = _expected_partition_columns(plan)
        order_column = plan.dedup_strategy.order_by_column.lower()
        direction = plan.dedup_strategy.order_direction
        matched = any(
            _dedup_window_matches(
                window,
                expected_keys=expected_keys,
                expected_partition_columns=expected_partition_columns,
                order_column=order_column,
                descending=(direction == "DESC"),
            )
            for window in dedup_windows
        )
        if not matched:
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_DEDUP_SQL_MISMATCH,
                    message="HOCON 去重窗口的分区键/排序键/方向与 dedup_strategy 不一致",
                    severity=GateSeverity.ERROR,
                    location=f"transform.{JOINED_VIEW}",
                    repairable=True,
                )
            )

    # 去重窗口下推到源端查询时，joined/valid/error 视图不再需要 __etl_dedup_row_number 过滤。
    pushed_down = any(
        _dedup_window_matches(
            window,
            expected_keys={key.lower() for key in plan.dedup_strategy.partition_keys},
            expected_partition_columns=_expected_partition_columns(plan),
            order_column=plan.dedup_strategy.order_by_column.lower(),
            descending=(plan.dedup_strategy.order_direction == "DESC"),
        )
        for window in source_windows
    )
    if pushed_down:
        return errors, warnings

    for view in (VALID_VIEW, ERROR_VIEW):
        sql = transform_queries.get(view)
        if sql is not None and not _DEDUP_FILTER_RE.search(sql):
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_DEDUP_FILTER_MISSING,
                    message=f"{view} 缺少去重过滤条件 {DEDUP_ROW_NUMBER_COLUMN} = 1",
                    severity=GateSeverity.ERROR,
                    location=f"transform.{view}",
                    repairable=True,
                )
            )
    return errors, warnings


def _expected_partition_columns(plan: EtlPlan) -> set[str] | None:
    """当去重键均为简单列映射时，返回其在源端的物理列名。

    任一去重键配置了自由表达式或 PII 脱敏时无法静态确定物理列名，返回 ``None``，
    此时退化为分区键数量校验（仍能阻止窗口缺失或键数量不一致的篡改）。
    """
    if plan.dedup_strategy is None:
        return None
    expected: set[str] = set()
    for key in plan.dedup_strategy.partition_keys:
        mapping = plan.mapping_for_target(key)
        if mapping is None or mapping.expression is not None or mapping.pii_transform != "NONE":
            return None
        expected.add(mapping.source_column.lower())
    return expected


def _dedup_window_matches(
    window: Mapping[str, Any],
    *,
    expected_keys: set[str],
    expected_partition_columns: set[str] | None,
    order_column: str,
    descending: bool,
) -> bool:
    if window["descending"] != descending:
        return False
    if order_column not in window["order_columns"]:
        return False
    if expected_partition_columns is None:
        return window["partition_count"] == len(expected_keys)
    return window["partition_columns"] == expected_partition_columns


def _row_number_windows(sql: str) -> list[dict[str, Any]]:
    try:
        tree = sqlglot.parse_one(sql)
    except _SQL_PARSE_EXCEPTIONS:
        return []
    windows: list[dict[str, Any]] = []
    for window in tree.find_all(exp.Window):
        if not isinstance(window.this, exp.RowNumber):
            continue
        partition_by = window.args.get("partition_by") or []
        partition_columns = {
            name for expression in partition_by if (name := _unwrap_column(expression)) is not None
        }
        order = window.args.get("order")
        order_columns: set[str] = set()
        descending = False
        if isinstance(order, exp.Order):
            for ordered in order.expressions:
                column = _unwrap_column(ordered.this)
                if column is not None:
                    order_columns.add(column.lower())
                if ordered.args.get("desc") is True:
                    descending = True
        windows.append(
            {
                "partition_count": len(partition_by),
                "partition_columns": {name.lower() for name in partition_columns},
                "order_columns": order_columns,
                "descending": descending,
            }
        )
    return windows


def _unwrap_column(expression: exp.Expression) -> str | None:
    current = expression
    while isinstance(current, (exp.Cast, exp.TryCast, exp.Alias)):
        current = current.this
    if isinstance(current, exp.Column):
        return current.name
    column = current.find(exp.Column)
    return column.name if column is not None else None


# ---------------------------------------------------------------------------
# PII 脱敏
# ---------------------------------------------------------------------------
def _check_pii_masking(
    plan: EtlPlan,
    source_views: Mapping[str, _ProfileView],
) -> list[GateIssue]:
    warnings: list[GateIssue] = []
    waiver_keys = {
        (waiver.source_table.lower(), waiver.column.lower()) for waiver in plan.pii_waivers
    }
    for mapping in plan.field_mappings:
        profile = source_views.get(mapping.source_table)
        if profile is None:
            continue
        pii_type = profile.pii_columns.get(mapping.source_column.lower())
        if pii_type is None:
            continue
        if mapping.pii_transform != "NONE":
            continue
        if (mapping.source_table.lower(), mapping.source_column.lower()) in waiver_keys:
            continue
        warnings.append(
            GateIssue(
                code=GateIssueCode.WARN_PII_COLUMN_NOT_MASKED,
                message=(
                    f"PII 列 {mapping.source_table}.{mapping.source_column}"
                    f"（{pii_type}）写入目标列 {mapping.target_column} 前未配置脱敏转换，"
                    "需安全审批确认或补充 pii_transform / pii_waiver"
                ),
                severity=GateSeverity.WARNING,
                location=f"field_mappings.{mapping.target_column}",
                repairable=True,
            )
        )
    return warnings


# ---------------------------------------------------------------------------
# 门禁入口
# ---------------------------------------------------------------------------
class DeterministicStaticGate:
    """确定性静态门禁：不依赖 LLM，仅依据制品与元数据做六类硬检查。"""

    @classmethod
    def validate(
        cls,
        etl_plan: EtlPlan,
        hocon_text: str,
        source_profiles: Sequence[Any],
        target_profile: Any,
        quality_contract: QualityContract,
        *,
        intent_text: str | None = None,
    ) -> GateValidationResult:
        if not isinstance(etl_plan, EtlPlan):
            raise TypeError("etl_plan 必须是 EtlPlan 实例")
        if not isinstance(hocon_text, str):
            raise TypeError("hocon_text 必须是字符串")
        if not isinstance(quality_contract, QualityContract):
            raise TypeError("quality_contract 必须是 QualityContract 实例")

        errors: list[GateIssue] = []
        warnings: list[GateIssue] = []

        blocks: tuple[HoconPluginBlock, ...] = ()
        try:
            blocks = _safe_blocks(hocon_text)
        except (TypeError, ValueError):
            blocks = ()
        ast_digest = _compute_ast_digest(hocon_text, blocks)

        parsed_tree: ConfigTree | None = None
        try:
            parsed_tree = parse_hocon_template(hocon_text)
        except _HOCON_PARSE_EXCEPTIONS as exc:
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_HOCON_PARSE_ERROR,
                    message=f"HOCON 无法被 pyhocon 解析：{type(exc).__name__}",
                    severity=GateSeverity.ERROR,
                    location="hocon",
                    repairable=True,
                )
            )

        nodes: dict[int, ConfigTree | None] = {}
        for block in blocks:
            node, issue = _parse_block_node(block)
            nodes[id(block)] = node
            if issue is not None:
                errors.append(issue)

        errors.extend(_check_structure(hocon_text, blocks, etl_plan))
        errors.extend(
            _check_credentials(
                hocon_text,
                blocks,
                parsed_tree=parsed_tree,
                block_nodes=nodes,
            )
        )
        if _plan_contains_plaintext_credential(etl_plan):
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                    message="EtlPlan 中检测到疑似明文凭据（值已隐去）",
                    severity=GateSeverity.P0_BLOCKED,
                    location="etl_plan",
                    repairable=False,
                )
            )

        transform_queries = _transform_queries(blocks, nodes)
        source_queries = _source_queries(blocks, nodes)
        errors.extend(_check_view_wiring(blocks, nodes, etl_plan))
        errors.extend(
            _check_sql_safety(etl_plan, quality_contract, transform_queries, source_queries)
        )
        errors.extend(_check_quality_binding(transform_queries, etl_plan, quality_contract))

        source_views, target_view, profile_issues = _resolve_profiles(
            etl_plan,
            _as_sequence(source_profiles, field_name="source_profiles"),
            target_profile,
        )
        errors.extend(profile_issues)
        errors.extend(_check_schema_alignment(etl_plan, source_views, target_view))

        dedup_errors, dedup_warnings = _check_dedup_strategy(
            etl_plan,
            target_view,
            transform_queries,
            source_queries,
            dedup_intent=detect_dedup_intent(intent_text),
        )
        errors.extend(dedup_errors)
        warnings.extend(dedup_warnings)
        warnings.extend(_check_pii_masking(etl_plan, source_views))

        p0_errors = [issue for issue in errors if issue.severity is GateSeverity.P0_BLOCKED]
        can_auto_repair = (
            bool(errors) and not p0_errors and all(issue.repairable for issue in errors)
        )
        return GateValidationResult(
            passed=not errors,
            errors=errors,
            warnings=warnings,
            ast_digest=ast_digest,
            can_auto_repair=can_auto_repair,
        )
