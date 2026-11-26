"""确定性静态门禁：SQL 安全、三路视图串联与质量规则绑定检查。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import sqlglot
from pyhocon.config_tree import ConfigTree
from sqlglot import exp

from app.langgraph_agent.nodes.gate_hocon_checks import node_str
from app.langgraph_agent.nodes.gate_models import (
    SQL_PARSE_EXCEPTIONS,
    GateIssue,
    GateIssueCode,
    GateSeverity,
)
from app.schemas.etl_plan import EtlPlan, QualityContract
from app.services.hocon_compiler import (
    ERROR_VIEW,
    JOINED_VIEW,
    VALID_VIEW,
    HoconPluginBlock,
    negate_sql_predicate,
)

__all__ = [
    "check_quality_binding",
    "check_sql_safety",
    "check_view_wiring",
    "source_queries",
    "transform_queries",
]

_SQL_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_SQL_COMMENT_RE = re.compile(r"(?:--[^\n]*|/\*.*?\*/)", re.DOTALL)
_DANGEROUS_KEYWORD_RE = re.compile(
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


@dataclass(frozen=True, slots=True)
class _SqlFragment:
    location: str
    sql: str


def transform_queries(
    blocks: Sequence[HoconPluginBlock],
    nodes: Mapping[int, ConfigTree | None],
) -> dict[str, str]:
    queries: dict[str, str] = {}
    for block in blocks:
        if block.section != "transform":
            continue
        node = nodes.get(id(block))
        view = node_str(node, "plugin_output")
        query = node_str(node, "query")
        if view and query:
            queries[view] = query
    return queries


def source_queries(
    blocks: Sequence[HoconPluginBlock],
    nodes: Mapping[int, ConfigTree | None],
) -> dict[str, str]:
    """提取 source 插件查询（用于识别下推到源端的去重窗口）。"""
    queries: dict[str, str] = {}
    for block in blocks:
        if block.section != "source":
            continue
        node = nodes.get(id(block))
        alias = node_str(node, "plugin_output")
        query = node_str(node, "query")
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


def check_sql_safety(
    plan: EtlPlan,
    quality: QualityContract,
    transform_map: Mapping[str, str],
    source_map: Mapping[str, str] | None = None,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    fragments = [
        _SqlFragment(location=f"source.{alias}.query", sql=sql)
        for alias, sql in (source_map or {}).items()
    ]
    fragments.extend(
        _SqlFragment(location=f"transform.{view}.query", sql=sql)
        for view, sql in transform_map.items()
    )
    fragments.extend(_collect_sql_fragments(plan, quality))

    for fragment in fragments:
        try:
            statements = sqlglot.parse(fragment.sql)
        except SQL_PARSE_EXCEPTIONS:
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


def check_view_wiring(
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
            output = node_str(node, "plugin_output")
            if output:
                source_outputs.append(output)
        elif block.section == "transform":
            output = node_str(node, "plugin_output")
            if output:
                transform_outputs.append(output)
        elif block.section == "sink":
            plugin_input = node_str(node, "plugin_input")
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
        joined_inputs = _split_inputs(node_str(joined_node, "plugin_input"))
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
        inputs = _split_inputs(node_str(node, "plugin_input"))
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
        for table in [node_str(nodes.get(id(block)), "table")]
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
        if node_str(node, "plugin_output") == view:
            return node
    return None


def _split_inputs(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def check_quality_binding(
    transform_map: Mapping[str, str],
    plan: EtlPlan,
    quality: QualityContract,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    error_sql = transform_map.get(ERROR_VIEW)
    valid_sql = transform_map.get(VALID_VIEW)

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
    except SQL_PARSE_EXCEPTIONS:
        return None
    names: set[str] = set()
    for projection in tree.expressions:
        if isinstance(projection, exp.Star):
            return None
        column = projection.alias_or_name
        if column:
            names.add(column.lower())
    return names
