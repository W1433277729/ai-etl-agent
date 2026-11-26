"""SeaTunnel HOCON 编译器、模板解析器与三路 SQL 视图生成器。

本模块承接 ``EtlPlan`` / ``QualityContract`` 到 SeaTunnel HOCON 的确定性编译：
1. ``compile_etl_plan_to_seatunnel_hocon`` 是**纯函数**，相同输入得到逐字节相同输出；
2. 数据库口令只允许占位符 ``${SECRET_SOURCE_PASSWORD}`` / ``${SECRET_TARGET_PASSWORD}``；
3. ``transform`` 块固定生成 ``joined_records_view`` / ``valid_records_view`` /
   ``error_records_view`` 三路视图；
4. 双版本兼容：同时写入 ``plugin_*``（3.x）与 ``result_table_name`` /
   ``source_table_name``（2.3.x）。
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal

from pyhocon import ConfigFactory
from sqlglot import exp, parse_one

from app.core.crypto_canonical import compute_sha256_hex
from app.models.enums import DataSourceTypeEnum

if TYPE_CHECKING:
    from pyhocon.config_tree import ConfigTree

    from app.models.datasource import DataSource
    from app.schemas.etl_plan import (
        EtlPlan,
        FieldMapping,
        JsonValueKind,
        PiiTransform,
        QualityContract,
    )

__all__ = [
    "DEDUP_ROW_NUMBER_COLUMN",
    "ERROR_VIEW",
    "HoconCompilationError",
    "HoconPluginBlock",
    "JOINED_VIEW",
    "SOURCE_CREDENTIAL_PLACEHOLDER",
    "SUPPORTED_JDBC_DATASOURCE_TYPES",
    "TARGET_CREDENTIAL_PLACEHOLDER",
    "VALID_VIEW",
    "compile_etl_plan_to_seatunnel_hocon",
    "iter_hocon_plugin_blocks",
    "negate_sql_predicate",
    "parse_hocon_template",
]

# ---------------------------------------------------------------------------
# 常量与异常
# ---------------------------------------------------------------------------
#: SeaTunnel HOCON 中的源端/目标端口令占位符；Worker 通过 ``-i SECRET_*=...`` 注入。
SOURCE_CREDENTIAL_PLACEHOLDER: Final[str] = "${SECRET_SOURCE_PASSWORD}"
TARGET_CREDENTIAL_PLACEHOLDER: Final[str] = "${SECRET_TARGET_PASSWORD}"
#: 允许编译为 JDBC 作业的数据源类型（其余类型必须走独立连接器实现，禁止静默降级）。
SUPPORTED_JDBC_DATASOURCE_TYPES: Final[frozenset[DataSourceTypeEnum]] = frozenset(
    {
        DataSourceTypeEnum.MYSQL,
        DataSourceTypeEnum.POSTGRESQL,
        DataSourceTypeEnum.DORIS,
    }
)

#: 去重窗口列名（仅存在于 transform 视图，绝不写入目标表）。
DEDUP_ROW_NUMBER_COLUMN: Final[str] = "__etl_dedup_row_number"
#: transform 视图名（固定命名，便于门禁与运行时监督定位）。
JOINED_VIEW: Final[str] = "joined_records_view"
VALID_VIEW: Final[str] = "valid_records_view"
ERROR_VIEW: Final[str] = "error_records_view"

_JDBC_DRIVERS: Final[dict[DataSourceTypeEnum, str]] = {
    DataSourceTypeEnum.MYSQL: "com.mysql.cj.jdbc.Driver",
    DataSourceTypeEnum.DORIS: "com.mysql.cj.jdbc.Driver",
    DataSourceTypeEnum.POSTGRESQL: "org.postgresql.Driver",
}
_JOIN_KEYWORDS: Final[dict[str, str]] = {
    "INNER": "INNER JOIN",
    "LEFT": "LEFT JOIN",
    "RIGHT": "RIGHT JOIN",
    "FULL": "FULL OUTER JOIN",
}
_BLOCK_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")
_HOCON_SECTIONS: Final[frozenset[str]] = frozenset({"env", "source", "transform", "sink"})


class HoconCompilationError(RuntimeError):
    """确定性编译失败；``code`` 供门禁/前端做结构化提示，消息中不得包含凭据。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# HOCON 解析与插件块提取
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class HoconPluginBlock:
    """一个 ``section { Plugin { ... } }`` 中的插件块（保留原始偏移，便于审计定位）。"""

    section: str
    plugin: str
    body: str
    start: int
    end: int


def parse_hocon_template(hocon_text: str) -> ConfigTree:
    """解析含 ``${SECRET_*}`` 占位符的 HOCON 模板（保留占位符原文，不做变量替换）。

    模板中的占位符在 Worker 执行瞬间才会被物化；控制面解析必须使用 ``resolve=False``，
    否则 ``pyhocon`` 会因为变量尚未注入而抛 ``ConfigSubstitutionException``。
    """
    if not isinstance(hocon_text, str) or not hocon_text.strip():
        raise HoconCompilationError("EMPTY_HOCON_DOCUMENT", "HOCON 文本不得为空")
    return ConfigFactory.parse_string(hocon_text, resolve=False)


def _match_closing_brace(text: str, open_index: int) -> int:
    """从 ``{`` 开始扫描到配对的 ``}``，正确跳过 HOCON 字符串与注释。"""
    depth = 0
    index = open_index
    length = len(text)
    while index < length:
        char = text[index]
        if char == '"':
            if text.startswith('"""', index):
                end = text.find('"""', index + 3)
                if end < 0:
                    return -1
                index = end + 3
                continue
            index += 1
            while index < length:
                if text[index] == "\\":
                    index += 2
                    continue
                if text[index] == '"':
                    index += 1
                    break
                index += 1
            continue
        if char == "#":
            newline = text.find("\n", index)
            index = length if newline < 0 else newline + 1
            continue
        if char == "/" and text.startswith("//", index):
            newline = text.find("\n", index)
            index = length if newline < 0 else newline + 1
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _iter_braced_blocks(text: str, start: int, end: int) -> list[tuple[str, int, int]]:
    """按行扫描 ``Name { ... }`` 块，返回 ``(name, body_start, body_end)``。"""
    blocks: list[tuple[str, int, int]] = []
    position = start
    while position < end:
        line_end = text.find("\n", position)
        if line_end < 0 or line_end > end:
            line_end = end
        line = text[position:line_end]
        stripped = line.strip()
        if stripped.endswith("{") and not stripped.startswith(("#", "//")):
            header = stripped[:-1].strip().rstrip("=:").strip()
            if _BLOCK_NAME_RE.fullmatch(header):
                brace_index = position + line.rindex("{")
                close_index = _match_closing_brace(text, brace_index)
                if brace_index < close_index <= end:
                    blocks.append((header, brace_index + 1, close_index))
                    position = close_index + 1
                    continue
        position = line_end + 1
    return blocks


def iter_hocon_plugin_blocks(
    hocon_text: str, section: str | None = None
) -> tuple[HoconPluginBlock, ...]:
    """提取 HOCON 中的插件块，绕过同名块被 HOCON 合并的语义。

    ``section`` 为 ``env`` / ``source`` / ``transform`` / ``sink``；为空时返回全部。
    """
    if not isinstance(hocon_text, str):
        raise TypeError("hocon_text 必须是字符串")
    if section is not None and section not in _HOCON_SECTIONS:
        raise ValueError(f"未知的 HOCON section：{section}")

    collected: list[HoconPluginBlock] = []
    for section_name, body_start, body_end in _iter_braced_blocks(hocon_text, 0, len(hocon_text)):
        if section_name not in _HOCON_SECTIONS:
            continue
        if section is not None and section_name != section:
            continue
        for plugin, plugin_start, plugin_end in _iter_braced_blocks(
            hocon_text, body_start, body_end
        ):
            collected.append(
                HoconPluginBlock(
                    section=section_name,
                    plugin=plugin,
                    body=hocon_text[plugin_start:plugin_end].strip(),
                    start=plugin_start,
                    end=plugin_end,
                )
            )
    return tuple(collected)


# ---------------------------------------------------------------------------
# HOCON 字面量与 SQL 渲染工具
# ---------------------------------------------------------------------------
def _hocon_string(value: str) -> str:
    """渲染安全 HOCON 双引号字符串（转义反斜杠/引号/控制字符）。"""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _sql_string_literal(value: str) -> str:
    """渲染 SQL 单引号字符串字面量（单引号双写转义）。"""
    return "'" + value.replace("'", "''") + "'"


_SEATUNNEL_CAST_FAMILIES: Final[dict[str, str]] = {
    **dict.fromkeys(
        (
            "character varying", "character", "varchar", "varchar2", "nvarchar",
            "char", "nchar", "text", "tinytext", "mediumtext", "longtext", "string",
        ),
        "STRING",
    ),
    **dict.fromkeys(("bigint", "int8"), "BIGINT"),
    **dict.fromkeys(("integer", "int", "int4", "mediumint"), "INT"),
    **dict.fromkeys(("smallint", "int2"), "SMALLINT"),
    **dict.fromkeys(("tinyint", "int1"), "TINYINT"),
    **dict.fromkeys(("decimal", "numeric", "number"), "DECIMAL"),
    **dict.fromkeys(("double", "double precision", "float8"), "DOUBLE"),
    **dict.fromkeys(("real", "float", "float4"), "FLOAT"),
    **dict.fromkeys(("boolean", "bool"), "BOOLEAN"),
    **dict.fromkeys(("timestamp", "timestamp without time zone", "datetime"), "TIMESTAMP"),
    **dict.fromkeys(("timestamp with time zone", "timestamptz"), "TIMESTAMP_TZ"),
    "date": "DATE",
    "time": "TIME",
    **dict.fromkeys(("bytea", "blob", "binary", "varbinary", "bytes"), "BYTES"),
}
_CAST_TYPE_WITH_PARAMS_RE = re.compile(
    r"^(?P<base>[A-Za-z][A-Za-z0-9_ ]*?)\s*(?P<params>\(\s*\d+(?:\s*,\s*\d+)?\s*\))?$"
)


def _seatunnel_cast_type(cast_to: str) -> str:
    """把数据库原始类型名规范化为 SeaTunnel SQL Transform 支持的 CAST 类型。

    PostgreSQL / MySQL 的元数据会返回 ``character varying``、``timestamp with time
    zone``、``numeric`` 等类型；SeaTunnel 3.1 的 ``CastFunction`` 只接受
    ``STRING`` / ``INT`` / ``BIGINT`` / ``DECIMAL`` / ``TIMESTAMP`` 等族名。
    """
    normalized = " ".join(cast_to.strip().lower().split())
    match = _CAST_TYPE_WITH_PARAMS_RE.fullmatch(normalized)
    if match is None:
        return cast_to
    base = match.group("base").strip()
    params = (match.group("params") or "").replace(" ", "")
    family = _SEATUNNEL_CAST_FAMILIES.get(base)
    if family is None:
        return cast_to
    if family == "DECIMAL" and params:
        return f"DECIMAL{params}"
    return family


def _sql_json_scalar(expression: str, value_kind: JsonValueKind) -> str:
    """把表达式渲染为错误表 ``raw_record_json`` 中的 JSON 标量。

    字符串使用 ``CHR(92)/CHR(34)`` 完成 JSON 转义，避免生成反斜杠字面量。
    """
    as_text = f"CAST({expression} AS STRING)"
    if value_kind == "STRING":
        escaped = (
            f"REPLACE(REPLACE({as_text}, CHR(92), CONCAT(CHR(92), CHR(92))), "
            f"CHR(34), CONCAT(CHR(92), CHR(34)))"
        )
        quote = _sql_string_literal('"')
        return f"COALESCE(CONCAT({quote}, {escaped}, {quote}), 'null')"
    return f"COALESCE({as_text}, 'null')"


def _mask_expression(transform: PiiTransform, expression: str) -> str:
    """PII 脱敏 SQL；仅使用标准字符串函数，避免依赖特定数据库方言。"""
    if transform == "NONE":
        return expression
    templates = {
        "MASK_PHONE": (
            f"CONCAT(SUBSTRING({expression}, 1, 3), '****', "
            f"SUBSTRING({expression}, LENGTH({expression}) - 3, 4))"
        ),
        "MASK_ID_CARD": (
            f"CONCAT(SUBSTRING({expression}, 1, 6), '********', "
            f"SUBSTRING({expression}, LENGTH({expression}) - 3, 4))"
        ),
        "MASK_EMAIL": (
            f"CONCAT(SUBSTRING({expression}, 1, 1), '***', "
            f"SUBSTRING({expression}, POSITION('@' IN {expression})))"
        ),
        "MASK_NAME": (
            f"CONCAT(SUBSTRING({expression}, 1, 1), '***', "
            f"SUBSTRING({expression}, LENGTH({expression}), 1))"
        ),
    }
    rendered = templates.get(transform)
    if rendered is None:
        raise HoconCompilationError("UNSUPPORTED_PII_TRANSFORM", f"不支持的脱敏策略：{transform}")
    return rendered


def _render_mapping_expression(
    mapping: FieldMapping, source_alias: str, *, apply_cast: bool = True
) -> str:
    """渲染单列映射表达式：源列 → 脱敏 →（可选）显式 CAST。"""
    base = (
        mapping.expression
        if mapping.expression is not None
        else f"{source_alias}.{mapping.source_column}"
    )
    expression = _mask_expression(mapping.pii_transform, base)
    if apply_cast and mapping.cast_to is not None:
        return f"CAST({expression} AS {_seatunnel_cast_type(mapping.cast_to)})"
    return expression


def _source_alias(index: int) -> str:
    return f"src_{index}"


def _needs_wildcard(plan: EtlPlan, table: str) -> bool:
    """存在自由表达式/附加 Join 谓词时，该表必须整行读取以暴露依赖列。"""
    if any(m.source_table == table and m.expression is not None for m in plan.field_mappings):
        return True
    return any(
        j.extra_predicates and table in (j.left_table, j.right_table) for j in plan.join_conditions
    )


def _required_source_columns(plan: EtlPlan, table: str) -> list[str]:
    columns: list[str] = []
    for mapping in plan.field_mappings:
        if mapping.source_table == table and mapping.source_column not in columns:
            columns.append(mapping.source_column)
    for join in plan.join_conditions:
        if join.left_table == table and join.left_column not in columns:
            columns.append(join.left_column)
        if join.right_table == table and join.right_column not in columns:
            columns.append(join.right_column)
    return columns


def _source_column_for_target(plan: EtlPlan, target_column: str) -> str | None:
    mapping = plan.mapping_for_target(target_column)
    if mapping is None or mapping.expression is not None or mapping.pii_transform != "NONE":
        return None
    return mapping.source_column


def _can_pushdown_dedup(plan: EtlPlan) -> bool:
    """单表 + 直接列映射时，把去重下推为源端查询（SeaTunnel Zeta 不支持窗口函数）。"""
    if plan.dedup_strategy is None or len(plan.source_tables) != 1:
        return False
    if _needs_wildcard(plan, plan.source_tables[0]):
        return False
    keys = list(plan.dedup_strategy.partition_keys)
    order_column = plan.dedup_strategy.order_by_column
    if not keys or not order_column:
        return False
    return all(_source_column_for_target(plan, key) for key in [*keys, order_column])


def _render_source_query(plan: EtlPlan, table: str, *, dedup_pushed_down: bool = False) -> str:
    if _needs_wildcard(plan, table):
        return f"SELECT *\nFROM {table}"
    columns = _required_source_columns(plan, table)
    if not columns:
        raise HoconCompilationError(
            "SOURCE_TABLE_UNUSED",
            f"源表 {table} 未参与任何字段映射或 Join，禁止无意义全表扫描",
        )
    rendered = ",\n  ".join(columns)
    if dedup_pushed_down and plan.dedup_strategy is not None:
        # SeaTunnel 3.1 Zeta SQLTransform 不支持 ROW_NUMBER() 窗口函数；
        # 单表场景下把去重下推到源端 SQL（MySQL 8 / PostgreSQL 均原生支持）。
        partition_columns = [
            _source_column_for_target(plan, key) for key in plan.dedup_strategy.partition_keys
        ]
        order_column = _source_column_for_target(plan, plan.dedup_strategy.order_by_column)
        if all(partition_columns) and order_column:
            partition = ", ".join(str(column) for column in partition_columns)
            inner = (
                f"SELECT\n  {rendered},\n"
                f"  ROW_NUMBER() OVER (PARTITION BY {partition} "
                f"ORDER BY {order_column} {plan.dedup_strategy.order_direction}) "
                f"AS {DEDUP_ROW_NUMBER_COLUMN}\n"
                f"FROM {table}"
            )
            return (
                f"SELECT\n  {rendered}\n"
                f"FROM (\n{inner}\n) AS __etl_dedup\n"
                f"WHERE __etl_dedup.{DEDUP_ROW_NUMBER_COLUMN} = 1"
            )
    return f"SELECT\n  {rendered}\nFROM {table}"


def _render_target_expression(
    plan: EtlPlan, target_column: str, alias_by_table: dict[str, str]
) -> str:
    mapping = plan.mapping_for_target(target_column)
    if mapping is None:
        raise HoconCompilationError(
            "TARGET_COLUMN_NOT_MAPPED", f"目标列 {target_column} 未在 field_mappings 中定义"
        )
    return _render_mapping_expression(mapping, alias_by_table[mapping.source_table])


def _build_joined_sql(plan: EtlPlan, *, dedup_pushed_down: bool = False) -> str:
    alias_by_table = {table: _source_alias(index) for index, table in enumerate(plan.source_tables)}
    select_items = [
        f"{_render_mapping_expression(mapping, alias_by_table[mapping.source_table], apply_cast=False)} "  # noqa: E501
        f"AS {mapping.target_column}"
        for mapping in plan.field_mappings
    ]
    if plan.dedup_strategy is not None and not dedup_pushed_down:
        partition = ", ".join(
            _render_target_expression(plan, key, alias_by_table)
            for key in plan.dedup_strategy.partition_keys
        )
        order_by = _render_target_expression(
            plan, plan.dedup_strategy.order_by_column, alias_by_table
        )
        select_items.append(
            f"ROW_NUMBER() OVER (PARTITION BY {partition} ORDER BY {order_by} "
            f"{plan.dedup_strategy.order_direction}) AS {DEDUP_ROW_NUMBER_COLUMN}"
        )

    lines = ["SELECT"]
    for index, item in enumerate(select_items):
        suffix = "," if index < len(select_items) - 1 else ""
        lines.append(f"  {item}{suffix}")
    lines.append(f"FROM {alias_by_table[plan.source_tables[0]]}")
    for join in plan.join_conditions:
        left_alias = alias_by_table[join.left_table]
        right_alias = alias_by_table[join.right_table]
        on_clause = f"{left_alias}.{join.left_column} = {right_alias}.{join.right_column}"
        for predicate in join.extra_predicates:
            on_clause = f"{on_clause} AND ({predicate})"
        lines.append(f"{_JOIN_KEYWORDS[join.join_type]} {right_alias} ON {on_clause}")
    return "\n".join(lines)


_NEGATED_OPERATORS: Final[dict[type[exp.Expression], str]] = {
    exp.GTE: "<",
    exp.GT: "<=",
    exp.LTE: ">",
    exp.LT: ">=",
    exp.EQ: "<>",
    exp.NEQ: "=",
}


def _render_negated_expression(node: exp.Expression) -> str:
    """把谓词 AST 下推为「违约条件」SQL（不使用 NOT / COALESCE 包裹谓词）。

    SeaTunnel 3.1 Zeta 的 SQL Transform 不支持 ``NOT`` / ``COALESCE(predicate, ...)``，
    因此错误表分支必须直接生成反向比较（``>=`` -> ``<``）或德摩根展开后的 AND/OR。
    """
    if isinstance(node, exp.Paren):
        return _render_negated_expression(node.this)
    if isinstance(node, exp.And):
        return (
            f"({_render_negated_expression(node.this)}) "
            f"OR ({_render_negated_expression(node.expression)})"
        )
    if isinstance(node, exp.Or):
        return (
            f"({_render_negated_expression(node.this)}) "
            f"AND ({_render_negated_expression(node.expression)})"
        )
    if isinstance(node, exp.Not) and isinstance(node.this, exp.Is):
        return node.this.sql(dialect="mysql")
    if isinstance(node, exp.Is) and isinstance(node.expression, exp.Null):
        return f"{node.this.sql(dialect='mysql')} IS NOT NULL"
    if isinstance(node, exp.In):
        values = ", ".join(item.sql(dialect="mysql") for item in node.expressions)
        return f"{node.this.sql(dialect='mysql')} NOT IN ({values})"
    if isinstance(node, exp.Like):
        return f"{node.this.sql(dialect='mysql')} NOT LIKE {node.expression.sql(dialect='mysql')}"
    operator = _NEGATED_OPERATORS.get(type(node))
    if operator is not None:
        return f"{node.this.sql(dialect='mysql')} {operator} {node.expression.sql(dialect='mysql')}"
    # 兜底：保持语义正确（该形态可能不被 SeaTunnel 支持，由门禁/集成测试暴露）。
    return f"NOT ({node.sql(dialect='mysql')})"


def negate_sql_predicate(predicate: str) -> str:
    """把质量规则谓词转换为 SeaTunnel Zeta 可执行的反向条件。"""
    try:
        parsed = parse_one(f"SELECT 1 WHERE {predicate}", read="mysql")
        where = parsed.args.get("where")
        if where is None or where.this is None:
            return f"NOT ({predicate})"
        return _render_negated_expression(where.this)
    except Exception:  # noqa: BLE001 —— 解析失败时保持保守回退
        return f"NOT ({predicate})"


def _build_valid_sql(
    plan: EtlPlan, quality: QualityContract, *, dedup_pushed_down: bool = False
) -> str:
    lines = ["SELECT"]
    columns = plan.target_columns
    for index, column in enumerate(columns):
        suffix = "," if index < len(columns) - 1 else ""
        mapping = plan.mapping_for_target(column)
        if mapping is not None and mapping.cast_to is not None:
            cast_type = _seatunnel_cast_type(mapping.cast_to)
            lines.append(f"  CAST({column} AS {cast_type}) AS {column}{suffix}")
        else:
            lines.append(f"  {column}{suffix}")
    lines.append(f"FROM {JOINED_VIEW}")

    conditions: list[str] = []
    if plan.dedup_strategy is not None and not dedup_pushed_down:
        conditions.append(f"{DEDUP_ROW_NUMBER_COLUMN} = 1")
    conditions.extend(f"({rule.sql_predicate})" for rule in quality.rules)
    if conditions:
        lines.append("WHERE " + "\n  AND ".join(conditions))
    return "\n".join(lines)


def _build_error_sql(
    plan: EtlPlan, quality: QualityContract, *, dedup_pushed_down: bool = False
) -> str:
    lines = ["SELECT"]
    for column in plan.primary_keys:
        lines.append(f"  {column},")

    if quality.rules:
        lines.append("  CASE")
        for rule in quality.rules:
            lines.append(
                f"    WHEN {negate_sql_predicate(rule.sql_predicate)} "
                f"THEN {_sql_string_literal(rule.error_code)}"
            )
        lines.extend(["    ELSE NULL", "  END AS error_code,", "  CASE"])
        for rule in quality.rules:
            lines.append(
                f"    WHEN {negate_sql_predicate(rule.sql_predicate)} "
                f"THEN {_sql_string_literal(rule.sql_predicate)}"
            )
        lines.extend(["    ELSE NULL", "  END AS rule_expr,"])
    else:
        lines.extend(
            ["  CAST(NULL AS STRING) AS error_code,", "  CAST(NULL AS STRING) AS rule_expr,"]
        )

    json_parts: list[str] = [_sql_string_literal("{")]
    for index, mapping in enumerate(plan.field_mappings):
        if index > 0:
            json_parts.append(_sql_string_literal(","))
        col_key = json.dumps(mapping.target_column, ensure_ascii=False) + ":"
        json_parts.append(_sql_string_literal(col_key))
        json_parts.append(_sql_json_scalar(mapping.target_column, mapping.json_value_kind))
    json_parts.append(_sql_string_literal("}"))
    lines.extend(
        [
            f"  CONCAT({', '.join(json_parts)}) AS raw_record_json,",
            "  CURRENT_TIMESTAMP AS captured_at",
            f"FROM {JOINED_VIEW}",
        ]
    )

    conditions: list[str] = []
    if plan.dedup_strategy is not None and not dedup_pushed_down:
        conditions.append(f"{DEDUP_ROW_NUMBER_COLUMN} = 1")
    if quality.rules:
        violations = " OR ".join(
            f"({negate_sql_predicate(rule.sql_predicate)})" for rule in quality.rules
        )
        conditions.append(f"({violations})")
    else:
        conditions.append("FALSE")
    lines.append("WHERE " + "\n  AND ".join(conditions))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 数据源端点解析
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _JdbcEndpoint:
    role: str
    ds_type: DataSourceTypeEnum
    url: str
    driver: str
    username: str
    database_name: str


def _require_datasource_attribute(datasource: Any, attribute: str, *, role: str) -> str:
    raw = getattr(datasource, attribute, None)
    if not isinstance(raw, str) or not raw.strip():
        raise HoconCompilationError(
            "MISSING_DATASOURCE_ATTRIBUTE", f"{role} 数据源缺少必填属性 {attribute}"
        )
    return raw.strip()


def _jdbc_url(ds_type: DataSourceTypeEnum, host: str, port: int, database: str) -> str:
    if ds_type is DataSourceTypeEnum.MYSQL:
        return (
            f"jdbc:mysql://{host}:{port}/{database}"
            "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"
            "&characterEncoding=utf8&rewriteBatchedStatements=true"
        )
    if ds_type is DataSourceTypeEnum.DORIS:
        return (
            f"jdbc:mysql://{host}:{port}/{database}"
            "?useSSL=false&characterEncoding=utf8&rewriteBatchedStatements=true"
        )
    if ds_type is DataSourceTypeEnum.POSTGRESQL:
        return (
            f"jdbc:postgresql://{host}:{port}/{database}"
            "?reWriteBatchedInserts=true&ApplicationName=etl-agent"
            # 错误表 raw_record_json 是 JSONB；stringtype=unspecified 让 PG 按目标列类型
            # 隐式转换 JDBC 字符串参数，避免 character varying -> jsonb 类型不匹配。
            "&stringtype=unspecified"
        )
    raise HoconCompilationError(
        "UNSUPPORTED_DATASOURCE_TYPE", f"不支持的 JDBC 数据源类型：{ds_type}"
    )


def _describe_datasource(datasource: Any, *, role: str) -> _JdbcEndpoint:
    raw_type = getattr(datasource, "ds_type", None)
    try:
        ds_type = DataSourceTypeEnum(raw_type)
    except (TypeError, ValueError):
        raise HoconCompilationError(
            "INVALID_DATASOURCE_TYPE", f"{role} 数据源的 ds_type 不是合法枚举值：{raw_type!r}"
        ) from None
    if ds_type not in SUPPORTED_JDBC_DATASOURCE_TYPES:
        raise HoconCompilationError(
            f"UNSUPPORTED_{role.upper()}_DATASOURCE_TYPE",
            f"{role} 数据源类型 {ds_type} 不支持 JDBC 编译（请使用专用连接器）",
        )
    host = _require_datasource_attribute(datasource, "host", role=role)
    database_name = _require_datasource_attribute(datasource, "database_name", role=role)
    username = _require_datasource_attribute(datasource, "username", role=role)
    raw_port = getattr(datasource, "port", None)
    if not isinstance(raw_port, int) or isinstance(raw_port, bool):
        raise HoconCompilationError(
            "MISSING_DATASOURCE_ATTRIBUTE", f"{role} 数据源缺少合法的整型端口"
        )
    if not 1 <= raw_port <= 65535:
        raise HoconCompilationError(
            "INVALID_DATASOURCE_PORT", f"{role} 数据源端口超出 1..65535：{raw_port}"
        )

    # 控制面（宿主机）与数据面（Docker 网络中的 Zeta）看到的地址可能不同：
    # 通过 extra_params.jdbc_host / jdbc_port 显式覆盖容器网络地址。
    extra_params = getattr(datasource, "extra_params", None)
    jdbc_host, jdbc_port = host, raw_port
    if isinstance(extra_params, Mapping):
        candidate_host = extra_params.get("jdbc_host")
        if isinstance(candidate_host, str) and candidate_host.strip():
            jdbc_host = candidate_host.strip()
        candidate_port = extra_params.get("jdbc_port")
        if candidate_port is not None:
            if (
                isinstance(candidate_port, bool)
                or not isinstance(candidate_port, int)
                or not 1 <= candidate_port <= 65535
            ):
                raise HoconCompilationError(
                    "INVALID_JDBC_PORT_OVERRIDE",
                    f"{role} 数据源 extra_params.jdbc_port 不是合法端口：{candidate_port!r}",
                )
            jdbc_port = candidate_port

    return _JdbcEndpoint(
        role=role,
        ds_type=ds_type,
        url=_jdbc_url(ds_type, jdbc_host, jdbc_port, database_name),
        driver=_JDBC_DRIVERS[ds_type],
        username=username,
        database_name=database_name,
    )


# ---------------------------------------------------------------------------
# 编译器入口
# ---------------------------------------------------------------------------
def _validate_quality_alignment(plan: EtlPlan, quality: QualityContract) -> None:
    target_columns = set(plan.target_columns)
    for rule in quality.rules:
        if rule.column not in target_columns:
            raise HoconCompilationError(
                "QUALITY_RULE_COLUMN_NOT_MAPPED",
                f"质量规则 {rule.rule_id} 引用了未映射的目标列 {rule.column}",
            )


def _job_name(plan: EtlPlan, quality: QualityContract) -> str:
    digest = compute_sha256_hex(
        {
            "plan": plan.model_dump(mode="json"),
            "quality_contract": quality.model_dump(mode="json"),
        }
    )[:10]
    slug = re.sub(r"[^A-Za-z0-9]+", "_", plan.target_table).strip("_").lower() or "pipeline"
    return f"etl-agent-{slug[:40]}-{digest}"


def _ensure_multiline_safe(sql: str) -> None:
    if '"""' in sql:
        raise HoconCompilationError(
            "UNSAFE_HOCON_LITERAL", "SQL 片段不得包含三引号，否则会破坏 HOCON 多行字符串边界"
        )


def _emit_multiline(lines: list[str], indent: str, key: str, text: str) -> None:
    _ensure_multiline_safe(text)
    lines.append(f'{indent}{key} = """')
    for raw_line in text.splitlines():
        escaped = raw_line.replace("\\", "\\\\")
        lines.append(f"{indent}  {escaped}" if escaped else "")
    lines.append(f'{indent}"""')


def _render_plugin_input(plugin_input: str) -> list[str]:
    """同时渲染 3.x (``plugin_input``) 与 2.3.x (``source_table_name``) 输入声明。"""
    quoted = _hocon_string(plugin_input)
    return [f"    plugin_input = {quoted}", f"    source_table_name = {quoted}"]


def _render_plugin_output(plugin_output: str) -> list[str]:
    """同时渲染 3.x (``plugin_output``) 与 2.3.x (``result_table_name``) 输出声明。"""
    quoted = _hocon_string(plugin_output)
    return [f"    plugin_output = {quoted}", f"    result_table_name = {quoted}"]


def _render_jdbc_sink(
    *,
    plugin_input: str,
    endpoint: _JdbcEndpoint,
    table: str,
    data_save_mode: Literal["DROP_DATA", "APPEND_DATA"],
    primary_keys: list[str],
) -> list[str]:
    lines = ["  Jdbc {"]
    lines.extend(_render_plugin_input(plugin_input))
    lines.extend(
        [
            f"    url = {_hocon_string(endpoint.url)}",
            f"    driver = {_hocon_string(endpoint.driver)}",
            f"    user = {_hocon_string(endpoint.username)}",
            f"    password = {TARGET_CREDENTIAL_PLACEHOLDER}",
            f"    database = {_hocon_string(endpoint.database_name)}",
            f"    table = {_hocon_string(table)}",
            "    generate_sink_sql = true",
            '    schema_save_mode = "ERROR_WHEN_SCHEMA_NOT_EXIST"',
            f"    data_save_mode = {_hocon_string(data_save_mode)}",
            "    batch_size = 1000",
            "    batch_interval_ms = 1000",
            "    max_retries = 3",
            "    connection_check_timeout_sec = 30",
        ]
    )
    if primary_keys:
        rendered_keys = ", ".join(_hocon_string(key) for key in primary_keys)
        lines.append(f"    primary_keys = [{rendered_keys}]")
    lines.append("  }")
    return lines


def compile_etl_plan_to_seatunnel_hocon(
    plan: EtlPlan, quality: QualityContract, source_ds: DataSource, target_ds: DataSource
) -> str:
    """把结构化计划编译为确定性 SeaTunnel HOCON 文本。

    编译结果仅包含 ``${SECRET_SOURCE_PASSWORD}`` / ``${SECRET_TARGET_PASSWORD}``
    两个口令占位符，任何真实凭据都不会出现在返回文本中。
    """
    if not isinstance(plan, EtlPlan):
        raise TypeError("plan 必须是 EtlPlan 实例")
    if not isinstance(quality, QualityContract):
        raise TypeError("quality 必须是 QualityContract 实例")

    source_endpoint = _describe_datasource(source_ds, role="source")
    target_endpoint = _describe_datasource(target_ds, role="target")
    _validate_quality_alignment(plan, quality)
    dedup_pushed_down = _can_pushdown_dedup(plan)

    joined_sql = _build_joined_sql(plan, dedup_pushed_down=dedup_pushed_down)
    valid_sql = _build_valid_sql(plan, quality, dedup_pushed_down=dedup_pushed_down)
    error_sql = _build_error_sql(plan, quality, dedup_pushed_down=dedup_pushed_down)

    lines: list[str] = [
        "env {",
        '  job.mode = "BATCH"',
        f"  job.name = {_hocon_string(_job_name(plan, quality))}",
        "  parallelism = 1",
        "}",
        "",
        "source {",
    ]
    for index, table in enumerate(plan.source_tables):
        lines.append("  Jdbc {")
        lines.extend(_render_plugin_output(_source_alias(index)))
        lines.extend([
            f"    url = {_hocon_string(source_endpoint.url)}",
            f"    driver = {_hocon_string(source_endpoint.driver)}",
            f"    user = {_hocon_string(source_endpoint.username)}",
            f"    password = {SOURCE_CREDENTIAL_PLACEHOLDER}",
            "    connection_check_timeout_sec = 30",
        ])
        source_query = _render_source_query(plan, table, dedup_pushed_down=dedup_pushed_down)
        _emit_multiline(lines, "    ", "query", source_query)
        lines.append("  }")
    lines.extend(["}", "", "transform {"])

    source_inputs = ",".join(_source_alias(i) for i in range(len(plan.source_tables)))
    for plugin_input, plugin_output, sql in (
        (source_inputs, JOINED_VIEW, joined_sql),
        (JOINED_VIEW, VALID_VIEW, valid_sql),
        (JOINED_VIEW, ERROR_VIEW, error_sql),
    ):
        lines.append("  Sql {")
        lines.extend(_render_plugin_input(plugin_input))
        lines.extend(_render_plugin_output(plugin_output))
        _emit_multiline(lines, "    ", "query", sql)
        lines.append("  }")
    lines.extend(["}", "", "sink {"])

    is_swap = plan.write_mode == "SHADOW_ATOMIC_SWAP"
    valid_target_table = plan.shadow_table if is_swap else plan.target_table
    valid_data_save_mode: Literal["DROP_DATA", "APPEND_DATA"] = (
        "DROP_DATA" if is_swap else "APPEND_DATA"
    )
    lines.extend(
        _render_jdbc_sink(
            plugin_input=VALID_VIEW,
            endpoint=target_endpoint,
            table=valid_target_table,
            data_save_mode=valid_data_save_mode,
            primary_keys=list(plan.primary_keys),
        )
    )
    lines.extend(
        _render_jdbc_sink(
            plugin_input=ERROR_VIEW,
            endpoint=target_endpoint,
            table=plan.error_table,
            data_save_mode="APPEND_DATA",
            primary_keys=[],
        )
    )
    lines.append("}")
    return "\n".join(lines) + "\n"


# 延迟至模块末尾导入模型类，避免与 etl_plan 的向后兼容 re-export 产生循环导入。
from app.schemas.etl_plan import EtlPlan, QualityContract  # noqa: E402
