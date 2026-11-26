"""局部 SQL / 方言 / 字段映射定向修复专职子智能体（SqlRepairSpecialist）。

设计约束（Workflow-First 与安全红线）：
1. 仅处理 ``auto_repair_node`` 确定性规则未覆盖的局部白名单错误（SQL 解析/方言不兼容、
   源/目标列缺失、目标主键未映射、质量规则绑定缺失、有效视图列不一致）；
2. 严禁接收或处理任何 ``P0_BLOCKED`` 错误（明文凭据、越权 DDL、多语句注入）；
3. 上下文严格最小化：仅传入出错的 ``gate_validation_errors``、受影响的局部
   ``field_mappings`` / ``quality.rules`` 片段及对应列元数据（不含凭据、样本数据与 HOCON）；
4. 仅允许输出受 Pydantic 校验的局部补丁 ``SqlRepairPatch``，禁止输出完整 HOCON 或触碰
   ``target_table`` / ``shadow_table`` / ``error_table`` / ``write_mode`` / ``pii_transform``。
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

import sqlglot
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator
from sqlglot import exp
from sqlglot.errors import ParseError

from app.core.observability import bind_observability_context
from app.langgraph_agent.llm_provider import (
    PII_TRANSFORM_BY_TYPE,
    ProfileTable,
    SpecialistRole,
    StructuredLlmClient,
    build_profile_table,
    build_profile_tables,
)
from app.langgraph_agent.nodes.deterministic_gate import GateIssueCode, GateSeverity
from app.schemas.etl_plan import EtlPlan, FieldMapping, JsonValueKind, QualityContract, QualityRule

__all__ = [
    "FieldMappingPatchItem",
    "QualityRulePatchItem",
    "SPECIALIST_REPAIRABLE_CODES",
    "SqlRepairError",
    "SqlRepairPatch",
    "SqlRepairResult",
    "SqlRepairSpecialist",
    "apply_sql_repair_patch",
]

SPECIALIST_REPAIRABLE_CODES: Final[frozenset[str]] = frozenset(
    {
        GateIssueCode.ERR_SQL_PARSE_ERROR.value,
        GateIssueCode.ERR_SOURCE_COLUMN_MISSING.value,
        GateIssueCode.ERR_TARGET_COLUMN_MISSING.value,
        GateIssueCode.ERR_TARGET_PRIMARY_KEY_NOT_MAPPED.value,
        GateIssueCode.ERR_QUALITY_RULE_MISSING_IN_HOCON.value,
        GateIssueCode.ERR_VALID_VIEW_COLUMNS_MISMATCH.value,
    }
)

_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RELATION_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,2}$"
)
_CAST_TYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z][A-Za-z0-9_ ]*(\(\s*\d{1,4}(\s*,\s*\d{1,4})?\s*\))?$"
)
_RULE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}$")
_ERROR_CODE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")

_FORBIDDEN_CREDENTIAL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:secret_uri|password|passwd|secret_key|access_token|api_key"
    r"|\$\{SECRET_|jdbc:[a-z0-9]+://[^\s\"'/]+:[^\s\"'/]+@)"
)
_SQL_LITERAL_RE: Final[re.Pattern[str]] = re.compile(r"'(?:''|[^'])*'")
_SQL_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"(?:--[^\n]*|/\*.*?\*/)", re.DOTALL)
_DANGEROUS_KEYWORD_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:drop|truncate|grant|revoke|alter|delete|update|insert|create|merge|copy)\b"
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
_SQL_PARSE_EXCEPTIONS: Final[tuple[type[BaseException], ...]] = (
    ParseError,
    ValueError,
    TypeError,
)
_MAX_SQL_FRAGMENT_LENGTH: Final[int] = 2000

_SYSTEM_PROMPT: Final[str] = (
    "你是生产级 ETL 局部 SQL 与字段映射修复专家。你只能输出严格符合 SqlRepairPatch "
    "JSON Schema 的单个 JSON 对象，包含 field_mappings_patch、quality_rules_patch、"
    "rationale_zh 三个字段。\n"
    "严格约束：\n"
    "1. 禁止输出 HOCON、env/source/transform/sink 块、密码、secret_uri 或连接串；\n"
    "2. 禁止输出任何 DDL/DML（DROP/TRUNCATE/ALTER/GRANT/DELETE/UPDATE/INSERT/CREATE）"
    "或多语句分号 ；；\n"
    "3. 仅做最小局部修补：只修改或补充错误涉及的字段映射或质量规则，不得臆造元数据中"
    "不存在的表名或列名；\n"
    "4. 修复 SQL 表达式或质量谓词时，必须输出可被 sqlglot 解析的标准 SQL 表达式"
    "（适配 SeaTunnel Zeta SQL）。"
)


class SqlRepairError(RuntimeError):
    """局部修复补丁校验或应用失败。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _assert_safe_text(value: str, *, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} 不得为空白字符串")
    if '"""' in stripped:
        raise ValueError(f"{field_name} 禁止包含 HOCON 三引号")
    if _FORBIDDEN_CREDENTIAL_RE.search(stripped):
        raise ValueError(f"{field_name} 禁止包含凭据或敏感引用")
    return stripped


def _assert_safe_sql_fragment(fragment: str, *, kind: Literal["expression", "predicate"]) -> str:
    cleaned = _assert_safe_text(fragment, field_name=kind)
    if len(cleaned) > _MAX_SQL_FRAGMENT_LENGTH:
        raise ValueError(f"{kind} 长度不得超过 {_MAX_SQL_FRAGMENT_LENGTH}")

    stripped_literals = _SQL_COMMENT_RE.sub(" ", _SQL_LITERAL_RE.sub("''", cleaned))
    if ";" in stripped_literals:
        raise ValueError(f"{kind} 禁止包含多语句分隔符 ;")
    if _DANGEROUS_KEYWORD_RE.search(stripped_literals):
        raise ValueError(f"{kind} 禁止包含高危 DDL/DML 关键字")

    probe_sql = (
        f"SELECT {cleaned} FROM __repair_probe"  # noqa: S608 - 仅静态解析，绝不执行
        if kind == "expression"
        else f"SELECT 1 FROM __repair_probe WHERE {cleaned}"  # noqa: S608 - 仅静态解析
    )
    try:
        statements = sqlglot.parse(probe_sql)
    except _SQL_PARSE_EXCEPTIONS as exc:
        raise ValueError(f"{kind} 无法被 sqlglot 解析：{type(exc).__name__}") from exc
    statements = [stmt for stmt in statements if stmt is not None]
    if len(statements) != 1 or not isinstance(statements[0], exp.Query):
        raise ValueError(f"{kind} 必须解析为单条 SELECT 探针查询")
    for node in statements[0].walk():
        if isinstance(node, _DANGEROUS_STATEMENT_TYPES):
            raise ValueError(f"{kind} 禁止包含高危 SQL 节点 {type(node).__name__}")
    return cleaned


class FieldMappingPatchItem(BaseModel):
    """单条字段映射局部补丁（严禁修改 ``pii_transform``）。"""

    model_config = ConfigDict(extra="forbid")

    action: Literal["UPSERT", "DELETE"] = "UPSERT"
    target_column: str = Field(min_length=1, max_length=128)
    source_table: str | None = Field(default=None, min_length=1, max_length=255)
    source_column: str | None = Field(default=None, min_length=1, max_length=128)
    cast_to: str | None = Field(default=None, min_length=1, max_length=64)
    expression: str | None = Field(default=None, min_length=1, max_length=_MAX_SQL_FRAGMENT_LENGTH)
    json_value_kind: JsonValueKind | None = None

    @field_validator("target_column", "source_column")
    @classmethod
    def _validate_identifier(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _IDENTIFIER_RE.fullmatch(stripped):
            raise ValueError(f"{info.field_name} 必须是安全 SQL 标识符：{value!r}")
        return stripped

    @field_validator("source_table")
    @classmethod
    def _validate_source_table(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _RELATION_RE.fullmatch(stripped):
            raise ValueError(f"source_table 必须是 [schema.]table 形式：{value!r}")
        return stripped

    @field_validator("cast_to")
    @classmethod
    def _validate_cast_to(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _CAST_TYPE_RE.fullmatch(stripped):
            raise ValueError(f"cast_to 不是安全的 SQL 类型：{value!r}")
        return stripped

    @field_validator("expression")
    @classmethod
    def _validate_expression(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _assert_safe_sql_fragment(value, kind="expression")


class QualityRulePatchItem(BaseModel):
    """单条质量规则局部补丁。"""

    model_config = ConfigDict(extra="forbid")

    action: Literal["UPSERT", "DELETE"] = "UPSERT"
    rule_id: str = Field(min_length=2, max_length=64)
    column: str | None = Field(default=None, min_length=1, max_length=128)
    sql_predicate: str | None = Field(
        default=None, min_length=1, max_length=_MAX_SQL_FRAGMENT_LENGTH
    )
    error_code: str | None = Field(default=None, min_length=2, max_length=64)
    description: str | None = Field(default=None, min_length=1, max_length=1024)

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        stripped = value.strip()
        if not _RULE_ID_RE.fullmatch(stripped):
            raise ValueError(f"rule_id 非法：{value!r}")
        return stripped

    @field_validator("column")
    @classmethod
    def _validate_column(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _IDENTIFIER_RE.fullmatch(stripped):
            raise ValueError(f"column 必须是安全 SQL 标识符：{value!r}")
        return stripped

    @field_validator("sql_predicate")
    @classmethod
    def _validate_predicate(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _assert_safe_sql_fragment(value, kind="predicate")

    @field_validator("error_code")
    @classmethod
    def _validate_error_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _ERROR_CODE_RE.fullmatch(stripped):
            raise ValueError(f"error_code 非法：{value!r}")
        return stripped

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _assert_safe_text(value, field_name="description")


class SqlRepairPatch(BaseModel):
    """SqlRepairSpecialist 输出的受控局部补丁（禁止输出 HOCON 或整份 EtlPlan）。"""

    model_config = ConfigDict(extra="forbid")

    field_mappings_patch: list[FieldMappingPatchItem] = Field(default_factory=list, max_length=32)
    quality_rules_patch: list[QualityRulePatchItem] = Field(default_factory=list, max_length=32)
    rationale_zh: str = Field(min_length=1, max_length=512)

    @model_validator(mode="after")
    def _validate_rationale(self) -> SqlRepairPatch:
        self.rationale_zh = _assert_safe_text(self.rationale_zh, field_name="rationale_zh")
        return self


@dataclass(frozen=True, slots=True)
class SqlRepairResult:
    """局部修复执行结果。"""

    changed: bool
    patched_plan_dict: dict[str, Any]
    patched_quality_dict: dict[str, Any]
    changes: list[dict[str, Any]]
    provider: str
    summary: str


def _sanitize_error_message(message: str) -> str:
    return _FORBIDDEN_CREDENTIAL_RE.sub("[REDACTED]", message)


def _extract_affected_fragments(
    *,
    plan_dict: Mapping[str, Any],
    quality_dict: Mapping[str, Any],
    errors: Sequence[Mapping[str, Any]],
    source_tables_map: Mapping[str, ProfileTable],
    target_profile: ProfileTable | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """仅抽取与出错门禁项相关的局部 field_mappings 与 quality.rules 片段。"""
    mappings = [
        dict(item) for item in (plan_dict.get("field_mappings") or []) if isinstance(item, Mapping)
    ]
    rules = [
        dict(item) for item in (quality_dict.get("rules") or []) if isinstance(item, Mapping)
    ]

    selected_targets: set[str] = set()
    selected_rule_ids: set[str] = set()
    include_expression_mappings = False
    include_all_rules = False
    missing_primary_keys: list[str] = []

    for error in errors:
        code = str(error.get("code") or "")
        location = str(error.get("location") or "")
        message = str(error.get("message") or "")

        if location.startswith("field_mappings."):
            parts = location.split(".")
            if len(parts) >= 2 and parts[1]:
                selected_targets.add(parts[1])
        elif location.startswith("quality.rules."):
            parts = location.split(".")
            if len(parts) >= 3 and parts[2]:
                selected_rule_ids.add(parts[2])
        elif location.startswith("transform."):
            include_expression_mappings = True
            if "valid_records_view" in location or "error_records_view" in location:
                include_all_rules = True

        if code == GateIssueCode.ERR_SOURCE_COLUMN_MISSING.value:
            prefix = "source_profiles."
            source_table = location[len(prefix) :] if location.startswith(prefix) else ""
            profile = source_tables_map.get(source_table)
            for mapping in mappings:
                if source_table and str(mapping.get("source_table")) != source_table:
                    continue
                src_col = str(mapping.get("source_column") or "")
                if profile is None or profile.column(src_col) is None or src_col in message:
                    selected_targets.add(str(mapping.get("target_column") or ""))
        elif code == GateIssueCode.ERR_TARGET_COLUMN_MISSING.value:
            for mapping in mappings:
                tgt_col = str(mapping.get("target_column") or "")
                if (
                    (target_profile is not None and target_profile.column(tgt_col) is None)
                    or tgt_col in message
                ):
                    selected_targets.add(tgt_col)
        elif code == GateIssueCode.ERR_TARGET_PRIMARY_KEY_NOT_MAPPED.value:
            if target_profile is not None:
                mapped = {str(m.get("target_column") or "").lower() for m in mappings}
                for pk in target_profile.primary_keys:
                    if pk.lower() not in mapped:
                        missing_primary_keys.append(pk)
        elif code == GateIssueCode.ERR_VALID_VIEW_COLUMNS_MISMATCH.value:
            include_expression_mappings = True
            for mapping in mappings:
                tgt_col = str(mapping.get("target_column") or "")
                if tgt_col and tgt_col in message:
                    selected_targets.add(tgt_col)

    affected_mappings: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    for mapping in mappings:
        tgt = str(mapping.get("target_column") or "")
        if not tgt or tgt in seen_targets:
            continue
        if tgt in selected_targets or (
            include_expression_mappings and mapping.get("expression") is not None
        ):
            affected_mappings.append(mapping)
            seen_targets.add(tgt)

    if any(
        str(error.get("code")) == GateIssueCode.ERR_VALID_VIEW_COLUMNS_MISMATCH.value
        for error in errors
    ) and not affected_mappings:
        affected_mappings = mappings[:16]

    affected_rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for rule in rules:
        rid = str(rule.get("rule_id") or "")
        if not rid or rid in seen_rules:
            continue
        if include_all_rules or rid in selected_rule_ids:
            affected_rules.append(rule)
            seen_rules.add(rid)
            rule_col = str(rule.get("column") or "")
            if rule_col and rule_col not in seen_targets:
                for mapping in mappings:
                    if str(mapping.get("target_column")) == rule_col:
                        affected_mappings.append(mapping)
                        seen_targets.add(rule_col)
                        break

    return affected_mappings, affected_rules, missing_primary_keys


def _project_table_metadata(table: ProfileTable) -> dict[str, Any]:
    return {
        "table_name": table.table_name,
        "primary_keys": list(table.primary_keys),
        "columns": [
            {
                "name": col.name,
                "data_type": col.data_type,
                "nullable": col.nullable,
                "is_primary_key": col.is_primary_key,
            }
            for col in table.columns
        ],
    }


def _build_user_prompt(
    *,
    plan_dict: Mapping[str, Any],
    quality_dict: Mapping[str, Any],
    errors: Sequence[Mapping[str, Any]],
    source_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable | None,
    user_request: str,
) -> str:
    source_tables_map = {profile.table_name: profile for profile in source_profiles}
    affected_mappings, affected_rules, missing_pks = _extract_affected_fragments(
        plan_dict=plan_dict,
        quality_dict=quality_dict,
        errors=errors,
        source_tables_map=source_tables_map,
        target_profile=target_profile,
    )

    involved_source_tables = {
        str(mapping.get("source_table"))
        for mapping in affected_mappings
        if mapping.get("source_table")
    }
    if not involved_source_tables:
        involved_source_tables = {str(t) for t in (plan_dict.get("source_tables") or [])}

    relevant_source_metadata = [
        _project_table_metadata(profile)
        for profile in source_profiles
        if profile.table_name in involved_source_tables
    ]
    if not relevant_source_metadata:
        relevant_source_metadata = [_project_table_metadata(profile) for profile in source_profiles]

    payload = {
        "user_intent": _sanitize_error_message(user_request)[:300],
        "gate_validation_errors": [
            {
                "code": str(err.get("code") or ""),
                "message": _sanitize_error_message(str(err.get("message") or "")),
                "location": str(err.get("location") or ""),
                "severity": str(err.get("severity") or "ERROR"),
            }
            for err in errors
        ],
        "declared_source_tables": list(plan_dict.get("source_tables") or []),
        "target_table": str(plan_dict.get("target_table") or ""),
        "missing_target_primary_keys": missing_pks,
        "affected_field_mappings": affected_mappings,
        "affected_quality_rules": affected_rules,
        "source_metadata": relevant_source_metadata,
        "target_metadata": (
            _project_table_metadata(target_profile) if target_profile is not None else None
        ),
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _validate_patch_against_metadata(
    *,
    patched_plan: EtlPlan,
    patched_quality: QualityContract,
    source_profiles: Sequence[ProfileTable],
    target_profile: ProfileTable | None,
) -> None:
    source_map = {profile.table_name: profile for profile in source_profiles}
    for mapping in patched_plan.field_mappings:
        src_profile = source_map.get(mapping.source_table)
        if src_profile is not None and src_profile.column(mapping.source_column) is None:
            raise SqlRepairError(
                "PATCH_UNKNOWN_SOURCE_COLUMN",
                f"补丁引用了不存在的源列 {mapping.source_table}.{mapping.source_column}",
            )
        if target_profile is not None and target_profile.column(mapping.target_column) is None:
            raise SqlRepairError(
                "PATCH_UNKNOWN_TARGET_COLUMN",
                f"补丁引用了不存在的目标列 {mapping.target_column}",
            )
    mapped_targets = set(patched_plan.target_columns)
    for rule in patched_quality.rules:
        if rule.column not in mapped_targets:
            raise SqlRepairError(
                "PATCH_UNMAPPED_RULE_COLUMN",
                f"质量规则 {rule.rule_id} 引用了未映射的目标列 {rule.column}",
            )


def _snapshot_pii_requirements(
    mappings: Sequence[Mapping[str, Any]],
    source_profiles: Sequence[ProfileTable],
) -> tuple[dict[str, str], dict[tuple[str, str], str]]:
    """快照原映射及源端元数据中所有 PII 列的最低脱敏要求。"""
    by_target: dict[str, str] = {}
    by_source: dict[tuple[str, str], str] = {}

    for mapping in mappings:
        pii = str(mapping.get("pii_transform") or "NONE").strip().upper()
        if pii == "NONE":
            continue
        tgt = str(mapping.get("target_column") or "").strip().lower()
        if tgt:
            by_target[tgt] = pii
        src_tbl = str(mapping.get("source_table") or "").strip().lower()
        src_col = str(mapping.get("source_column") or "").strip().lower()
        if src_tbl and src_col:
            by_source[(src_tbl, src_col)] = pii
            by_source[(src_tbl.rsplit(".", 1)[-1], src_col)] = pii

    for profile in source_profiles:
        tbl = profile.table_name.strip().lower()
        base = profile.basename.strip().lower()
        for col_name, pii_type in profile.pii_columns.items():
            required = PII_TRANSFORM_BY_TYPE.get(str(pii_type or "").strip().upper(), "NONE")
            if required == "NONE":
                continue
            col_lower = col_name.strip().lower()
            by_source.setdefault((tbl, col_lower), required)
            by_source.setdefault((base, col_lower), required)

    return by_target, by_source


def _resolve_required_pii_transform(
    *,
    target_column: str,
    source_table: str | None,
    source_column: str | None,
    current: str,
    by_target: Mapping[str, str],
    by_source: Mapping[tuple[str, str], str],
) -> str:
    """确保 PII 列的脱敏级别不被降级为 NONE 或丢失。"""
    normalized_current = str(current or "NONE").strip().upper() or "NONE"
    req_target = by_target.get(target_column.strip().lower(), "NONE")
    req_source = "NONE"
    if source_table and source_column:
        st = source_table.strip().lower()
        sc = source_column.strip().lower()
        req_source = by_source.get((st, sc)) or by_source.get((st.rsplit(".", 1)[-1], sc)) or "NONE"
    required = req_target if req_target != "NONE" else req_source
    if required == "NONE":
        return normalized_current
    if normalized_current == "NONE":
        return required
    return normalized_current


def apply_sql_repair_patch(
    plan_dict: Mapping[str, Any],
    quality_dict: Mapping[str, Any],
    patch: SqlRepairPatch,
    *,
    source_profiles: Sequence[ProfileTable] = (),
    target_profile: ProfileTable | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """把 Pydantic 校验通过的局部补丁应用到深拷贝副本上并执行双契约强校验。"""
    patched_plan = copy.deepcopy(dict(plan_dict))
    patched_quality = copy.deepcopy(dict(quality_dict))
    changes: list[dict[str, Any]] = []

    mappings: list[dict[str, Any]] = [
        dict(item)
        for item in (patched_plan.get("field_mappings") or [])
        if isinstance(item, Mapping)
    ]
    pii_by_target, pii_by_source = _snapshot_pii_requirements(mappings, source_profiles)

    for item in patch.field_mappings_patch:
        idx = next(
            (i for i, m in enumerate(mappings) if m.get("target_column") == item.target_column),
            None,
        )
        if item.action == "DELETE":
            if idx is not None:
                mappings.pop(idx)
                changes.append(
                    {
                        "code": "LLM_SQL_REPAIR",
                        "target_column": item.target_column,
                        "action": "delete_field_mapping",
                    }
                )
            continue

        if idx is not None:
            original = mappings[idx]
            updated = dict(original)
            for field_name in (
                "source_table",
                "source_column",
                "cast_to",
                "expression",
                "json_value_kind",
            ):
                if field_name in item.model_fields_set:
                    updated[field_name] = getattr(item, field_name)
            updated["pii_transform"] = _resolve_required_pii_transform(
                target_column=str(updated.get("target_column") or item.target_column),
                source_table=updated.get("source_table"),
                source_column=updated.get("source_column"),
                current=str(updated.get("pii_transform") or "NONE"),
                by_target=pii_by_target,
                by_source=pii_by_source,
            )
            # 校验单条映射并确保不丢弃既有 pii_transform
            validated = FieldMapping.model_validate(updated).model_dump(mode="json")
            if validated != original:
                mappings[idx] = validated
                changes.append(
                    {
                        "code": "LLM_SQL_REPAIR",
                        "target_column": item.target_column,
                        "action": "update_field_mapping",
                    }
                )
        else:
            if not item.source_table or not item.source_column:
                raise SqlRepairError(
                    "PATCH_INCOMPLETE_NEW_MAPPING",
                    f"新增字段映射 {item.target_column} 必须提供 source_table 与 source_column",
                )
            inherited_pii = _resolve_required_pii_transform(
                target_column=item.target_column,
                source_table=item.source_table,
                source_column=item.source_column,
                current="NONE",
                by_target=pii_by_target,
                by_source=pii_by_source,
            )
            new_mapping = FieldMapping(
                source_table=item.source_table,
                source_column=item.source_column,
                target_column=item.target_column,
                cast_to=item.cast_to,
                expression=item.expression,
                pii_transform=inherited_pii,  # type: ignore[arg-type]
                json_value_kind=item.json_value_kind or "STRING",
            ).model_dump(mode="json")
            mappings.append(new_mapping)
            changes.append(
                {
                    "code": "LLM_SQL_REPAIR",
                    "target_column": item.target_column,
                    "action": "add_field_mapping",
                }
            )

    patched_plan["field_mappings"] = mappings

    rules: list[dict[str, Any]] = [
        dict(item)
        for item in (patched_quality.get("rules") or [])
        if isinstance(item, Mapping)
    ]

    for rule_item in patch.quality_rules_patch:
        idx = next(
            (i for i, r in enumerate(rules) if r.get("rule_id") == rule_item.rule_id),
            None,
        )
        if rule_item.action == "DELETE":
            if idx is not None:
                rules.pop(idx)
                changes.append(
                    {
                        "code": "LLM_SQL_REPAIR",
                        "target_column": None,
                        "action": f"delete_quality_rule:{rule_item.rule_id}",
                    }
                )
            continue

        if idx is not None:
            original_rule = rules[idx]
            updated_rule = dict(original_rule)
            for field_name in ("column", "sql_predicate", "error_code", "description"):
                if field_name in rule_item.model_fields_set:
                    updated_rule[field_name] = getattr(rule_item, field_name)
            validated_rule = QualityRule.model_validate(updated_rule).model_dump(mode="json")
            if validated_rule != original_rule:
                rules[idx] = validated_rule
                changes.append(
                    {
                        "code": "LLM_SQL_REPAIR",
                        "target_column": validated_rule["column"],
                        "action": f"update_quality_rule:{rule_item.rule_id}",
                    }
                )
        else:
            if (
                not rule_item.column
                or not rule_item.sql_predicate
                or not rule_item.error_code
                or not rule_item.description
            ):
                raise SqlRepairError(
                    "PATCH_INCOMPLETE_NEW_RULE",
                    f"新增质量规则 {rule_item.rule_id} 缺少必填字段",
                )
            new_rule = QualityRule(
                rule_id=rule_item.rule_id,
                column=rule_item.column,
                sql_predicate=rule_item.sql_predicate,
                error_code=rule_item.error_code,
                description=rule_item.description,
            ).model_dump(mode="json")
            rules.append(new_rule)
            changes.append(
                {
                    "code": "LLM_SQL_REPAIR",
                    "target_column": new_rule["column"],
                    "action": f"add_quality_rule:{rule_item.rule_id}",
                }
            )

    patched_quality["rules"] = rules

    plan_model = EtlPlan.model_validate(patched_plan)
    quality_model = QualityContract.model_validate(patched_quality)
    _validate_patch_against_metadata(
        patched_plan=plan_model,
        patched_quality=quality_model,
        source_profiles=source_profiles,
        target_profile=target_profile,
    )
    return (
        plan_model.model_dump(mode="json"),
        quality_model.model_dump(mode="json"),
        changes,
    )


class SqlRepairSpecialist:
    """局部 SQL/方言定向修复专职子智能体。"""

    def __init__(self, llm_client: StructuredLlmClient) -> None:
        self._client = llm_client

    async def repair(
        self,
        *,
        plan_dict: Mapping[str, Any],
        quality_dict: Mapping[str, Any],
        errors: Sequence[Mapping[str, Any]],
        source_profiles_snapshot: Sequence[Mapping[str, Any]],
        target_profile_snapshot: Mapping[str, Any],
        user_request: str = "",
    ) -> SqlRepairResult:
        provider_name = type(self._client).__name__
        if not errors:
            return SqlRepairResult(
                changed=False,
                patched_plan_dict=copy.deepcopy(dict(plan_dict)),
                patched_quality_dict=copy.deepcopy(dict(quality_dict)),
                changes=[],
                provider=provider_name,
                summary="无剩余错误，未执行局部修复",
            )
        if any(err.get("severity") == GateSeverity.P0_BLOCKED.value for err in errors):
            raise SqlRepairError("P0_BLOCKED_FORBIDDEN", "禁止向 SQL 修复专家传入 P0_BLOCKED 错误")
        bad_codes = [
            str(err.get("code") or "")
            for err in errors
            if str(err.get("code") or "") not in SPECIALIST_REPAIRABLE_CODES
        ]
        if bad_codes:
            raise SqlRepairError(
                "UNSUPPORTED_ERROR_CODES",
                f"存在非白名单错误码：{sorted(set(bad_codes))}",
            )

        source_profiles = build_profile_tables(source_profiles_snapshot)
        target_profile = (
            build_profile_table(target_profile_snapshot)
            if isinstance(target_profile_snapshot, Mapping) and target_profile_snapshot
            else None
        )

        user_prompt = _build_user_prompt(
            plan_dict=plan_dict,
            quality_dict=quality_dict,
            errors=errors,
            source_profiles=source_profiles,
            target_profile=target_profile,
            user_request=user_request,
        )
        with bind_observability_context(llm_role=SpecialistRole.SQL_REPAIR.value):
            raw_patch = await self._client.complete_json(
                system_prompt=_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                schema=SqlRepairPatch.model_json_schema(),
            )
        patch = SqlRepairPatch.model_validate(raw_patch)
        if not patch.field_mappings_patch and not patch.quality_rules_patch:
            return SqlRepairResult(
                changed=False,
                patched_plan_dict=copy.deepcopy(dict(plan_dict)),
                patched_quality_dict=copy.deepcopy(dict(quality_dict)),
                changes=[],
                provider=provider_name,
                summary="SQL 修复专家未提出有效变更，触发安全退场",
            )

        patched_plan_dict, patched_quality_dict, changes = apply_sql_repair_patch(
            plan_dict,
            quality_dict,
            patch,
            source_profiles=source_profiles,
            target_profile=target_profile,
        )
        if not changes:
            return SqlRepairResult(
                changed=False,
                patched_plan_dict=copy.deepcopy(dict(plan_dict)),
                patched_quality_dict=copy.deepcopy(dict(quality_dict)),
                changes=[],
                provider=provider_name,
                summary="SQL 修复专家补丁未产生实际差异，触发安全退场",
            )

        return SqlRepairResult(
            changed=True,
            patched_plan_dict=patched_plan_dict,
            patched_quality_dict=patched_quality_dict,
            changes=changes,
            provider=provider_name,
            summary=f"SQL 修复专家完成 {len(changes)} 处局部修补",
        )
