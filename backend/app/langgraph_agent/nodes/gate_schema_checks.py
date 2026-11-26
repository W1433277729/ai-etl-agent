"""确定性静态门禁：元数据归一化、Schema 对齐、主键去重与 PII 脱敏检查。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

import sqlglot
from sqlglot import exp

from app.langgraph_agent.nodes.gate_models import (
    SQL_PARSE_EXCEPTIONS,
    GateIssue,
    GateIssueCode,
    GateSeverity,
)
from app.schemas.datasource import MetadataProfilePayload
from app.schemas.etl_plan import EtlPlan, FieldMapping
from app.services.hocon_compiler import DEDUP_ROW_NUMBER_COLUMN, ERROR_VIEW, JOINED_VIEW, VALID_VIEW

__all__ = [
    "as_sequence",
    "check_dedup_strategy",
    "check_pii_masking",
    "check_schema_alignment",
    "resolve_profiles",
]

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
_EXPLICIT_CAST_RE = re.compile(r"(?i)\b(?:try_)?cast\s*\(")
_DEDUP_FILTER_RE = re.compile(rf"\b{re.escape(DEDUP_ROW_NUMBER_COLUMN)}\b\s*=\s*1\b")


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


def as_sequence(value: Any, *, field_name: str) -> list[Any]:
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
    for raw_column in as_sequence(raw_columns, field_name=f"{table_name}.columns"):
        column = _normalize_column(raw_column)
        if column is None:
            raise ValueError(f"元数据快照 {table_name} 存在非法列定义")
        key = column.name.lower()
        if key in columns:
            raise ValueError(f"元数据快照 {table_name} 存在重复列 {column.name}")
        columns[key] = column

    primary_keys: list[str] = []
    for raw_key in as_sequence(raw_primary_keys, field_name=f"{table_name}.primary_keys"):
        if isinstance(raw_key, str) and raw_key.strip():
            primary_keys.append(raw_key.strip())

    pii_columns: dict[str, str] = {}
    for pii_entry in as_sequence(raw_pii, field_name=f"{table_name}.detected_pii_columns"):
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


def resolve_profiles(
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
# 类型族与 Schema 对齐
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


def check_schema_alignment(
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


def check_dedup_strategy(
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
    except SQL_PARSE_EXCEPTIONS:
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
def check_pii_masking(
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
