"""结构化 EtlPlan / QualityContract / RuntimeSupervisionContract 与 SeaTunnel HOCON 编译器。

本模块是 LangGraph 编排层与控制面之间的确定性契约边界：

1. ``EtlPlan`` / ``QualityContract`` / ``RuntimeSupervisionContract`` 使用 Pydantic v2
   强类型约束，任何不合法的制品在进入门禁与审批之前就会被拒绝；
2. ``compile_etl_plan_to_seatunnel_hocon`` 是**纯函数**：相同输入必然得到逐字节相同的
   HOCON 文本（无时间戳、无随机数、无数据库访问），从而可被 SHA256 冻结；
3. 编译产物中的数据库口令位置**只允许**出现占位符
   ``${SECRET_SOURCE_PASSWORD}`` / ``${SECRET_TARGET_PASSWORD}``，真实口令由 Worker 在
   验签通过后的执行瞬间通过 SeaTunnel ``-i`` 变量替换注入内存，绝不落盘（红线第 2 条）；
4. ``transform`` 块固定生成三路 SQL 视图：
   - ``joined_records_view``：多表 Join + 主键去重（``ROW_NUMBER()``）；
   - ``valid_records_view``：去重后且满足全部 ``QualityContract.rules`` 的记录；
   - ``error_records_view``：违反质量规则（含 NULL 视为不满足）的记录，附带
     ``error_code`` / ``rule_expr`` / ``raw_record_json`` / ``captured_at`` 四列。
5. **双版本兼容**：每个插件块的输出同时写入 ``plugin_output``（SeaTunnel 3.x /
   高版本规范）与 ``result_table_name``（2.3.x 兼容规范）；每个下游输入同时写入
   ``plugin_input``（3.x）与 ``source_table_name``（2.3.x）。两代 Zeta 解析器与
   ``DeterministicStaticGate`` 均以 ``plugin_*`` 为准，因此同一份冻结制品可在
   SeaTunnel 2.3.x 与 3.1.0 上等价执行，且不会因版本差异改变 SHA256 语义。

安全说明：SeaTunnel 官方 HOCON 通过**重复插件块**表达多个同类型 source/transform/sink，
标准 HOCON 解析器（含 ``pyhocon``）会把同名对象块合并，因此本模块额外提供
``iter_hocon_plugin_blocks``，用于在不依赖解析器合并语义的前提下逐一读取插件块——该工具
同时被静态门禁（DeterministicStaticGate）与测试复用。
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator
from pyhocon import ConfigFactory
from sqlglot import exp, parse_one

from app.core.crypto_canonical import compute_sha256_hex
from app.models.enums import DataSourceTypeEnum

if TYPE_CHECKING:
    from pyhocon.config_tree import ConfigTree

    from app.models.datasource import DataSource

__all__ = [
    "DEDUP_ROW_NUMBER_COLUMN",
    "EtlPlan",
    "FieldMapping",
    "HoconCompilationError",
    "HoconPluginBlock",
    "JoinClause",
    "DedupStrategy",
    "PiiWaiver",
    "QualityContract",
    "QualityRule",
    "RuntimeSupervisionContract",
    "SOURCE_CREDENTIAL_PLACEHOLDER",
    "SUPPORTED_JDBC_DATASOURCE_TYPES",
    "TARGET_CREDENTIAL_PLACEHOLDER",
    "compile_etl_plan_to_seatunnel_hocon",
    "iter_hocon_plugin_blocks",
    "negate_sql_predicate",
    "parse_hocon_template",
]

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
#: SeaTunnel HOCON 中的源端口令占位符；Worker 通过 ``-i SECRET_SOURCE_PASSWORD=...`` 注入。
SOURCE_CREDENTIAL_PLACEHOLDER: Final[str] = "${SECRET_SOURCE_PASSWORD}"
#: SeaTunnel HOCON 中的目标端口令占位符。
TARGET_CREDENTIAL_PLACEHOLDER: Final[str] = "${SECRET_TARGET_PASSWORD}"
#: 允许编译为 JDBC 作业的数据源类型（其余类型必须走独立连接器实现，禁止静默降级）。
SUPPORTED_JDBC_DATASOURCE_TYPES: Final[frozenset[DataSourceTypeEnum]] = frozenset(
    {
        DataSourceTypeEnum.MYSQL,
        DataSourceTypeEnum.POSTGRESQL,
        DataSourceTypeEnum.DORIS,
        DataSourceTypeEnum.CLICKHOUSE,
        DataSourceTypeEnum.ORACLE,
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
    DataSourceTypeEnum.CLICKHOUSE: "com.clickhouse.jdbc.ClickHouseDriver",
    DataSourceTypeEnum.ORACLE: "oracle.jdbc.OracleDriver",
}

_JOIN_KEYWORDS: Final[dict[str, str]] = {
    "INNER": "INNER JOIN",
    "LEFT": "LEFT JOIN",
    "RIGHT": "RIGHT JOIN",
    "FULL": "FULL OUTER JOIN",
}

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RELATION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,2}$")
_CAST_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_ ]*(\(\s*\d{1,4}(\s*,\s*\d{1,4})?\s*\))?$")
_RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}$")
_ERROR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_BLOCK_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")
_MAX_TEXT_LENGTH: Final[int] = 4096
_MAX_SQL_FRAGMENT_LENGTH: Final[int] = 2000

_HOCON_SECTIONS: Final[frozenset[str]] = frozenset({"env", "source", "transform", "sink"})

JoinType = Literal["INNER", "LEFT", "RIGHT", "FULL"]
WriteMode = Literal["SHADOW_ATOMIC_SWAP", "APPEND"]
PiiTransform = Literal["NONE", "MASK_PHONE", "MASK_ID_CARD", "MASK_EMAIL", "MASK_NAME"]
JsonValueKind = Literal["STRING", "NUMBER", "BOOLEAN"]


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class HoconCompilationError(RuntimeError):
    """确定性编译失败；``code`` 供门禁/前端做结构化提示，消息中不得包含凭据。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# 通用校验工具
# ---------------------------------------------------------------------------
def _require_identifier(value: object, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} 必须是字符串")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} 不得为空白字符串")
    if not _IDENTIFIER_RE.fullmatch(stripped):
        raise ValueError(f"{field_name} 必须是安全的 SQL 标识符：{stripped!r}")
    return stripped


def _require_relation(value: object, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} 必须是字符串")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} 不得为空白字符串")
    if not _RELATION_RE.fullmatch(stripped):
        raise ValueError(f"{field_name} 必须是 [schema.]table 形式的安全标识符：{stripped!r}")
    return stripped


def _require_sql_fragment(value: object, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} 必须是字符串")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} 不得为空白字符串")
    if len(stripped) > _MAX_SQL_FRAGMENT_LENGTH:
        raise ValueError(f"{field_name} 长度不得超过 {_MAX_SQL_FRAGMENT_LENGTH}")
    return stripped


def _require_text(value: object, *, field_name: str, max_length: int = _MAX_TEXT_LENGTH) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} 必须是字符串")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} 不得为空白字符串")
    if len(stripped) > max_length:
        raise ValueError(f"{field_name} 长度不得超过 {max_length}")
    return stripped


def _require_unique(values: list[str], *, field_name: str) -> None:
    if len(set(values)) != len(values):
        raise ValueError(f"{field_name} 不得包含重复项")


# ---------------------------------------------------------------------------
# 结构化契约模型
# ---------------------------------------------------------------------------
class JoinClause(BaseModel):
    """一次确定性 Join：左侧必须已出现在 FROM 链中，右侧为本次引入的新表。"""

    model_config = ConfigDict(extra="forbid")

    left_table: Annotated[str, Field(min_length=1, max_length=255)]
    left_column: Annotated[str, Field(min_length=1, max_length=128)]
    right_table: Annotated[str, Field(min_length=1, max_length=255)]
    right_column: Annotated[str, Field(min_length=1, max_length=128)]
    join_type: JoinType = "INNER"
    extra_predicates: list[str] = Field(default_factory=list)

    @field_validator("left_table", "right_table")
    @classmethod
    def _validate_tables(cls, value: str, info: ValidationInfo) -> str:
        return _require_relation(value, field_name=info.field_name or "table")

    @field_validator("left_column", "right_column")
    @classmethod
    def _validate_columns(cls, value: str, info: ValidationInfo) -> str:
        return _require_identifier(value, field_name=info.field_name or "column")

    @field_validator("extra_predicates")
    @classmethod
    def _validate_predicates(cls, value: list[str]) -> list[str]:
        return [_require_sql_fragment(item, field_name="extra_predicates") for item in value]


class DedupStrategy(BaseModel):
    """主键去重策略：按 ``partition_keys`` 分组，取排序键最值的一条。"""

    model_config = ConfigDict(extra="forbid")

    partition_keys: list[str] = Field(min_length=1, max_length=16)
    order_by_column: Annotated[str, Field(min_length=1, max_length=128)]
    order_direction: Literal["ASC", "DESC"] = "DESC"

    @field_validator("partition_keys")
    @classmethod
    def _validate_partition_keys(cls, value: list[str]) -> list[str]:
        keys = [_require_identifier(item, field_name="partition_keys") for item in value]
        _require_unique(keys, field_name="partition_keys")
        return keys

    @field_validator("order_by_column")
    @classmethod
    def _validate_order_column(cls, value: str) -> str:
        return _require_identifier(value, field_name="order_by_column")


class PiiWaiver(BaseModel):
    """PII 安全豁免声明：仅允许审批角色声明，且必须给出可审计理由。"""

    model_config = ConfigDict(extra="forbid")

    source_table: Annotated[str, Field(min_length=1, max_length=255)]
    column: Annotated[str, Field(min_length=1, max_length=128)]
    justification: Annotated[str, Field(min_length=10, max_length=1024)]
    declared_by_role: Literal["DATA_APPROVER", "SECURITY_APPROVER"] = "SECURITY_APPROVER"

    @field_validator("source_table")
    @classmethod
    def _validate_table(cls, value: str) -> str:
        return _require_relation(value, field_name="source_table")

    @field_validator("column")
    @classmethod
    def _validate_column(cls, value: str) -> str:
        return _require_identifier(value, field_name="column")

    @field_validator("justification")
    @classmethod
    def _validate_justification(cls, value: str) -> str:
        return _require_text(value, field_name="justification", max_length=1024)


class FieldMapping(BaseModel):
    """一列映射：``source_table.source_column`` → ``target_column``。

    - ``expression``：可选的自由 SQL 表达式（门禁会用 sqlglot 解析并拦截 DDL/DML）；
    - ``cast_to``：可选的目标类型，编译器生成显式 ``CAST(...)``，禁止隐式类型漂移；
    - ``pii_transform``：非 ``NONE`` 时生成确定性脱敏 SQL；
    - ``json_value_kind``：错误表 ``raw_record_json`` 中该列的值类型（决定是否加引号）。
    """

    model_config = ConfigDict(extra="forbid")

    source_table: Annotated[str, Field(min_length=1, max_length=255)]
    source_column: Annotated[str, Field(min_length=1, max_length=128)]
    target_column: Annotated[str, Field(min_length=1, max_length=128)]
    cast_to: Annotated[str, Field(min_length=1, max_length=64)] | None = None
    expression: Annotated[str, Field(min_length=1, max_length=_MAX_SQL_FRAGMENT_LENGTH)] | None = (
        None
    )
    pii_transform: PiiTransform = "NONE"
    json_value_kind: JsonValueKind = "STRING"

    @field_validator("source_table")
    @classmethod
    def _validate_source_table(cls, value: str) -> str:
        return _require_relation(value, field_name="source_table")

    @field_validator("source_column", "target_column")
    @classmethod
    def _validate_columns(cls, value: str, info: ValidationInfo) -> str:
        return _require_identifier(value, field_name=info.field_name or "column")

    @field_validator("cast_to")
    @classmethod
    def _validate_cast_type(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped or not _CAST_TYPE_RE.fullmatch(stripped):
            raise ValueError(f"cast_to 不是安全的 SQL 类型：{value!r}")
        return stripped

    @field_validator("expression")
    @classmethod
    def _validate_expression(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_sql_fragment(value, field_name="expression")


class EtlPlan(BaseModel):
    """结构化 ETL 计划：源表、Join、去重、字段映射与影子/错误表目标。"""

    model_config = ConfigDict(extra="forbid")

    source_tables: list[str] = Field(min_length=1, max_length=16)
    join_conditions: list[JoinClause] = Field(default_factory=list, max_length=15)
    dedup_strategy: DedupStrategy | None = None
    field_mappings: list[FieldMapping] = Field(min_length=1, max_length=512)
    target_table: Annotated[str, Field(min_length=1, max_length=255)]
    shadow_table: Annotated[str, Field(min_length=1, max_length=255)]
    error_table: Annotated[str, Field(min_length=1, max_length=255)]
    primary_keys: list[str] = Field(default_factory=list, max_length=16)
    write_mode: WriteMode = "SHADOW_ATOMIC_SWAP"
    pii_waivers: list[PiiWaiver] = Field(default_factory=list, max_length=128)

    @field_validator("source_tables")
    @classmethod
    def _validate_source_tables(cls, value: list[str]) -> list[str]:
        tables = [_require_relation(item, field_name="source_tables") for item in value]
        _require_unique(tables, field_name="source_tables")
        return tables

    @field_validator("target_table", "shadow_table", "error_table")
    @classmethod
    def _validate_target_tables(cls, value: str, info: ValidationInfo) -> str:
        return _require_relation(value, field_name=info.field_name or "table")

    @field_validator("primary_keys")
    @classmethod
    def _validate_primary_keys(cls, value: list[str]) -> list[str]:
        keys = [_require_identifier(item, field_name="primary_keys") for item in value]
        _require_unique(keys, field_name="primary_keys")
        return keys

    @model_validator(mode="after")
    def _validate_plan_consistency(self) -> Self:
        tables = set(self.source_tables)
        target_columns = [mapping.target_column for mapping in self.field_mappings]
        _require_unique(target_columns, field_name="field_mappings.target_column")
        target_column_set = set(target_columns)

        for mapping in self.field_mappings:
            if mapping.source_table not in tables:
                raise ValueError(f"field_mappings 引用了未声明的源表：{mapping.source_table}")

        for key in self.primary_keys:
            if key not in target_column_set:
                raise ValueError(f"primary_keys 引用了未映射的目标列：{key}")

        introduced = {self.source_tables[0]}
        for join in self.join_conditions:
            if join.left_table not in introduced:
                raise ValueError(f"join_conditions 左侧表 {join.left_table} 尚未在 FROM 链中引入")
            if join.right_table in introduced:
                raise ValueError(
                    f"join_conditions 右侧表 {join.right_table} 已被引入，禁止重复/自连接"
                )
            introduced.add(join.right_table)
        if introduced != tables:
            missing = sorted(tables - introduced)
            raise ValueError(f"join_conditions 未能引入全部源表，缺少：{missing}")

        if self.dedup_strategy is not None:
            for key in self.dedup_strategy.partition_keys:
                if key not in target_column_set:
                    raise ValueError(f"dedup_strategy.partition_keys 引用了未映射的目标列：{key}")
            if self.dedup_strategy.order_by_column not in target_column_set:
                raise ValueError(
                    "dedup_strategy.order_by_column 引用了未映射的目标列："
                    f"{self.dedup_strategy.order_by_column}"
                )

        if self.shadow_table != f"{self.target_table}__shadow":
            raise ValueError(
                f"shadow_table 必须为 {{target_table}}__shadow：期望 {self.target_table}__shadow"
            )
        if self.error_table != f"{self.target_table}_err":
            raise ValueError(
                f"error_table 必须为 {{target_table}}_err：期望 {self.target_table}_err"
            )

        mapped_sources = {(m.source_table, m.source_column) for m in self.field_mappings}
        waiver_keys: list[tuple[str, str]] = []
        for waiver in self.pii_waivers:
            if waiver.source_table not in tables:
                raise ValueError(f"pii_waivers 引用了未声明的源表：{waiver.source_table}")
            key = (waiver.source_table, waiver.column)
            if key in waiver_keys:
                raise ValueError(f"pii_waivers 重复声明：{waiver.source_table}.{waiver.column}")
            waiver_keys.append(key)
            if key not in mapped_sources:
                raise ValueError(
                    f"pii_waivers 只能豁免已映射的源列：{waiver.source_table}.{waiver.column}"
                )
        return self

    @property
    def target_columns(self) -> tuple[str, ...]:
        """目标列顺序（与 HOCON 中 valid 视图列顺序一致）。"""
        return tuple(mapping.target_column for mapping in self.field_mappings)

    def mapping_for_target(self, target_column: str) -> FieldMapping | None:
        for mapping in self.field_mappings:
            if mapping.target_column == target_column:
                return mapping
        return None


class QualityRule(BaseModel):
    """单条质量规则：``sql_predicate`` 为真表示通过，否则分流到错误表。"""

    model_config = ConfigDict(extra="forbid")

    rule_id: Annotated[str, Field(min_length=2, max_length=64)]
    column: Annotated[str, Field(min_length=1, max_length=128)]
    sql_predicate: Annotated[str, Field(min_length=1, max_length=_MAX_SQL_FRAGMENT_LENGTH)]
    error_code: Annotated[str, Field(min_length=2, max_length=64)]
    description: Annotated[str, Field(min_length=1, max_length=1024)]

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        stripped = value.strip()
        if not _RULE_ID_RE.fullmatch(stripped):
            raise ValueError(f"rule_id 必须匹配 {_RULE_ID_RE.pattern}：{value!r}")
        return stripped

    @field_validator("column")
    @classmethod
    def _validate_column(cls, value: str) -> str:
        return _require_identifier(value, field_name="column")

    @field_validator("sql_predicate")
    @classmethod
    def _validate_predicate(cls, value: str) -> str:
        return _require_sql_fragment(value, field_name="sql_predicate")

    @field_validator("error_code")
    @classmethod
    def _validate_error_code(cls, value: str) -> str:
        stripped = value.strip()
        if not _ERROR_CODE_RE.fullmatch(stripped):
            raise ValueError(f"error_code 必须匹配 {_ERROR_CODE_RE.pattern}：{value!r}")
        return stripped

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        return _require_text(value, field_name="description", max_length=1024)


class QualityContract(BaseModel):
    """质量契约：规则集合 + 最大拒绝率阈值（运行时监督与质量报告共同使用）。"""

    model_config = ConfigDict(extra="forbid")

    rules: list[QualityRule] = Field(default_factory=list, max_length=64)
    max_rejection_rate: Annotated[float, Field(default=0.20, ge=0.0, le=1.0)]

    @model_validator(mode="after")
    def _validate_rules(self) -> Self:
        rule_ids = [rule.rule_id for rule in self.rules]
        _require_unique(rule_ids, field_name="rules.rule_id")
        signatures = [(rule.column, rule.sql_predicate) for rule in self.rules]
        if len(set(signatures)) != len(signatures):
            raise ValueError("rules 不得包含重复的 (column, sql_predicate) 规则")
        return self


class RuntimeSupervisionContract(BaseModel):
    """运行时监督契约：由 Prepare 阶段冻结为 ``budget_quota_json``。"""

    model_config = ConfigDict(extra="forbid")

    max_read_rows: Annotated[int, Field(gt=0)]
    max_write_bytes: Annotated[int, Field(gt=0)]
    max_execution_seconds: Annotated[int, Field(gt=0)]
    max_amplification_ratio: Annotated[float, Field(default=1.2, gt=0.0)]
    max_rejection_rate: Annotated[float, Field(default=0.20, ge=0.0, le=1.0)]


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

    模板中的占位符在 Worker 执行瞬间才会被物化；控制面解析必须使用
    ``resolve=False``，否则 ``pyhocon`` 会因为变量尚未注入而抛
    ``ConfigSubstitutionException``。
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


def _iter_braced_blocks(
    text: str,
    start: int,
    end: int,
) -> list[tuple[str, int, int]]:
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
    hocon_text: str,
    section: str | None = None,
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
    "character varying": "STRING",
    "character": "STRING",
    "varchar": "STRING",
    "varchar2": "STRING",
    "nvarchar": "STRING",
    "char": "STRING",
    "nchar": "STRING",
    "text": "STRING",
    "tinytext": "STRING",
    "mediumtext": "STRING",
    "longtext": "STRING",
    "string": "STRING",
    "bigint": "BIGINT",
    "int8": "BIGINT",
    "integer": "INT",
    "int": "INT",
    "int4": "INT",
    "mediumint": "INT",
    "smallint": "SMALLINT",
    "int2": "SMALLINT",
    "tinyint": "TINYINT",
    "int1": "TINYINT",
    "decimal": "DECIMAL",
    "numeric": "DECIMAL",
    "number": "DECIMAL",
    "double": "DOUBLE",
    "double precision": "DOUBLE",
    "float8": "DOUBLE",
    "real": "FLOAT",
    "float": "FLOAT",
    "float4": "FLOAT",
    "boolean": "BOOLEAN",
    "bool": "BOOLEAN",
    "timestamp": "TIMESTAMP",
    "timestamp with time zone": "TIMESTAMP_TZ",
    "timestamp without time zone": "TIMESTAMP",
    "timestamptz": "TIMESTAMP_TZ",
    "datetime": "TIMESTAMP",
    "date": "DATE",
    "time": "TIME",
    "bytea": "BYTES",
    "blob": "BYTES",
    "binary": "BYTES",
    "varbinary": "BYTES",
    "bytes": "BYTES",
}
_CAST_TYPE_WITH_PARAMS_RE = re.compile(
    r"^(?P<base>[A-Za-z][A-Za-z0-9_ ]*?)\s*(?P<params>\(\s*\d+(?:\s*,\s*\d+)?\s*\))?$"
)


def _seatunnel_cast_type(cast_to: str) -> str:
    """把数据库原始类型名规范化为 SeaTunnel SQL Transform 支持的 CAST 类型。

    PostgreSQL / MySQL 的元数据会返回 ``character varying``、``timestamp with time
    zone``、``numeric`` 等类型；SeaTunnel 3.1 的 ``CastFunction`` 只接受
    ``STRING`` / ``INT`` / ``BIGINT`` / ``DECIMAL`` / ``TIMESTAMP`` 等族名，
    直接下发会导致 ``COMMON-05 Unsupported CAST`` 提交失败。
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

    字符串使用 ``CHR(92)/CHR(34)`` 完成 JSON 转义，避免生成任何反斜杠字面量，
    从而不依赖执行引擎的字符串转义策略。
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
    if transform == "MASK_PHONE":
        return (
            f"CONCAT(SUBSTRING({expression}, 1, 3), '****', "
            f"SUBSTRING({expression}, LENGTH({expression}) - 3, 4))"
        )
    if transform == "MASK_ID_CARD":
        return (
            f"CONCAT(SUBSTRING({expression}, 1, 6), '********', "
            f"SUBSTRING({expression}, LENGTH({expression}) - 3, 4))"
        )
    if transform == "MASK_EMAIL":
        return (
            f"CONCAT(SUBSTRING({expression}, 1, 1), '***', "
            f"SUBSTRING({expression}, POSITION('@' IN {expression})))"
        )
    if transform == "MASK_NAME":
        return (
            f"CONCAT(SUBSTRING({expression}, 1, 1), '***', "
            f"SUBSTRING({expression}, LENGTH({expression}), 1))"
        )
    if transform == "NONE":
        return expression
    raise HoconCompilationError(
        "UNSUPPORTED_PII_TRANSFORM",
        f"不支持的脱敏策略：{transform}",
    )


def _render_mapping_expression(
    mapping: FieldMapping,
    source_alias: str,
    *,
    apply_cast: bool = True,
) -> str:
    """渲染单列映射表达式：源列 → 脱敏 →（可选）显式 CAST。"""
    base = (
        mapping.expression
        if mapping.expression is not None
        else (f"{source_alias}.{mapping.source_column}")
    )
    expression = _mask_expression(mapping.pii_transform, base)
    if apply_cast and mapping.cast_to is not None:
        return f"CAST({expression} AS {_seatunnel_cast_type(mapping.cast_to)})"
    return expression


def _source_alias(index: int) -> str:
    return f"src_{index}"


def _needs_wildcard(plan: EtlPlan, table: str) -> bool:
    """存在自由表达式/附加 Join 谓词时，该表必须整行读取以暴露依赖列。"""
    for mapping in plan.field_mappings:
        if mapping.source_table == table and mapping.expression is not None:
            return True
    for join in plan.join_conditions:
        if join.extra_predicates and table in (join.left_table, join.right_table):
            return True
    return False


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
            _source_column_for_target(plan, key)
            for key in plan.dedup_strategy.partition_keys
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
    plan: EtlPlan,
    target_column: str,
    alias_by_table: dict[str, str],
) -> str:
    mapping = plan.mapping_for_target(target_column)
    if mapping is None:
        raise HoconCompilationError(
            "TARGET_COLUMN_NOT_MAPPED",
            f"目标列 {target_column} 未在 field_mappings 中定义",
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
            plan,
            plan.dedup_strategy.order_by_column,
            alias_by_table,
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


_NEGATED_COMPARISONS: Final[dict[type[exp.Expression], type[exp.Expression]]] = {
    exp.GTE: exp.LT,
    exp.GT: exp.LTE,
    exp.LTE: exp.GT,
    exp.LT: exp.GTE,
    exp.EQ: exp.NEQ,
    exp.NEQ: exp.EQ,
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
    negated = _NEGATED_COMPARISONS.get(type(node))
    if negated is not None:
        operator = {
            exp.LT: "<",
            exp.LTE: "<=",
            exp.GT: ">",
            exp.GTE: ">=",
            exp.EQ: "=",
            exp.NEQ: "<>",
        }[negated]
        return (
            f"{node.this.sql(dialect='mysql')} {operator} "
            f"{node.expression.sql(dialect='mysql')}"
        )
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
    plan: EtlPlan,
    quality: QualityContract,
    *,
    dedup_pushed_down: bool = False,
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
    plan: EtlPlan,
    quality: QualityContract,
    *,
    dedup_pushed_down: bool = False,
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
        lines.append("    ELSE NULL")
        lines.append("  END AS error_code,")
        lines.append("  CASE")
        for rule in quality.rules:
            lines.append(
                f"    WHEN {negate_sql_predicate(rule.sql_predicate)} "
                f"THEN {_sql_string_literal(rule.sql_predicate)}"
            )
        lines.append("    ELSE NULL")
        lines.append("  END AS rule_expr,")
    else:
        lines.append("  CAST(NULL AS STRING) AS error_code,")
        lines.append("  CAST(NULL AS STRING) AS rule_expr,")

    json_parts: list[str] = [_sql_string_literal("{")]
    for index, mapping in enumerate(plan.field_mappings):
        prefix = json.dumps(mapping.target_column, ensure_ascii=False) + ":"
        if index > 0:
            json_parts.append(_sql_string_literal(","))
        json_parts.append(_sql_string_literal(prefix))
        json_parts.append(_sql_json_scalar(mapping.target_column, mapping.json_value_kind))
    json_parts.append(_sql_string_literal("}"))
    lines.append(f"  CONCAT({', '.join(json_parts)}) AS raw_record_json,")
    lines.append("  CURRENT_TIMESTAMP AS captured_at")
    lines.append(f"FROM {JOINED_VIEW}")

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
            "MISSING_DATASOURCE_ATTRIBUTE",
            f"{role} 数据源缺少必填属性 {attribute}",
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
    if ds_type is DataSourceTypeEnum.CLICKHOUSE:
        return f"jdbc:clickhouse://{host}:{port}/{database}"
    if ds_type is DataSourceTypeEnum.ORACLE:
        return f"jdbc:oracle:thin:@//{host}:{port}/{database}"
    raise HoconCompilationError(
        "UNSUPPORTED_DATASOURCE_TYPE",
        f"不支持的 JDBC 数据源类型：{ds_type}",
    )


def _describe_datasource(datasource: Any, *, role: str) -> _JdbcEndpoint:
    raw_type = getattr(datasource, "ds_type", None)
    try:
        ds_type = DataSourceTypeEnum(raw_type)
    except (TypeError, ValueError):
        raise HoconCompilationError(
            "INVALID_DATASOURCE_TYPE",
            f"{role} 数据源的 ds_type 不是合法枚举值：{raw_type!r}",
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
            "MISSING_DATASOURCE_ATTRIBUTE",
            f"{role} 数据源缺少合法的整型端口",
        )
    if not 1 <= raw_port <= 65535:
        raise HoconCompilationError(
            "INVALID_DATASOURCE_PORT",
            f"{role} 数据源端口超出 1..65535：{raw_port}",
        )

    # 控制面（宿主机）与数据面（Docker 网络中的 Zeta）看到的地址可能不同：
    # 探查/连通性测试走 host:port，而 HOCON 中的 JDBC URL 需要容器网络地址。
    # 通过 extra_params 的 jdbc_host / jdbc_port 显式覆盖，避免把 127.0.0.1
    # 写进容器内 HOCON 造成 Connection refused。
    extra_params = getattr(datasource, "extra_params", None)
    jdbc_host = host
    jdbc_port = raw_port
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
            "UNSAFE_HOCON_LITERAL",
            "SQL 片段不得包含三引号，否则会破坏 HOCON 多行字符串边界",
        )


def _emit_multiline(lines: list[str], indent: str, key: str, text: str) -> None:
    _ensure_multiline_safe(text)
    lines.append(f'{indent}{key} = """')
    for raw_line in text.splitlines():
        escaped = raw_line.replace("\\", "\\\\")
        lines.append(f"{indent}  {escaped}" if escaped else "")
    lines.append(f'{indent}"""')


def _render_plugin_input(plugin_input: str) -> list[str]:
    """同时渲染 3.x 与 2.3.x 两代输入声明，保证双版本 Zeta 解析器均可识别。

    - 3.x / 高版本规范：``plugin_input = "a, b"``
    - 2.3.x 兼容规范：  ``source_table_name = "a, b"``
    """
    quoted = _hocon_string(plugin_input)
    return [
        f"    plugin_input = {quoted}",
        f"    source_table_name = {quoted}",
    ]


def _render_plugin_output(plugin_output: str) -> list[str]:
    """同时渲染 3.x 与 2.3.x 两代输出声明（``result_table_name`` 为 2.3.x 别名）。"""
    quoted = _hocon_string(plugin_output)
    return [
        f"    plugin_output = {quoted}",
        f"    result_table_name = {quoted}",
    ]


def compile_etl_plan_to_seatunnel_hocon(
    plan: EtlPlan,
    quality: QualityContract,
    source_ds: DataSource,
    target_ds: DataSource,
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

    lines: list[str] = ["env {", '  job.mode = "BATCH"']
    lines.append(f"  job.name = {_hocon_string(_job_name(plan, quality))}")
    lines.append("  parallelism = 1")
    lines.append("}")
    lines.append("")

    lines.append("source {")
    for index, table in enumerate(plan.source_tables):
        lines.append("  Jdbc {")
        lines.extend(_render_plugin_output(_source_alias(index)))
        lines.append(f"    url = {_hocon_string(source_endpoint.url)}")
        lines.append(f"    driver = {_hocon_string(source_endpoint.driver)}")
        lines.append(f"    user = {_hocon_string(source_endpoint.username)}")
        lines.append(f"    password = {SOURCE_CREDENTIAL_PLACEHOLDER}")
        lines.append("    connection_check_timeout_sec = 30")
        _emit_multiline(
            lines,
            "    ",
            "query",
            _render_source_query(plan, table, dedup_pushed_down=dedup_pushed_down),
        )
        lines.append("  }")
    lines.append("}")
    lines.append("")

    lines.append("transform {")
    source_inputs = ",".join(_source_alias(i) for i in range(len(plan.source_tables)))
    transform_specs = [
        (source_inputs, JOINED_VIEW, joined_sql),
        (JOINED_VIEW, VALID_VIEW, valid_sql),
        (JOINED_VIEW, ERROR_VIEW, error_sql),
    ]
    for plugin_input, plugin_output, sql in transform_specs:
        lines.append("  Sql {")
        lines.extend(_render_plugin_input(plugin_input))
        lines.extend(_render_plugin_output(plugin_output))
        _emit_multiline(lines, "    ", "query", sql)
        lines.append("  }")
    lines.append("}")
    lines.append("")

    valid_target_table = (
        plan.shadow_table if plan.write_mode == "SHADOW_ATOMIC_SWAP" else plan.target_table
    )
    valid_data_save_mode = "DROP_DATA" if plan.write_mode == "SHADOW_ATOMIC_SWAP" else "APPEND_DATA"
    lines.append("sink {")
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


def _render_jdbc_sink(
    *,
    plugin_input: str,
    endpoint: _JdbcEndpoint,
    table: str,
    data_save_mode: Literal["DROP_DATA", "APPEND_DATA"],
    primary_keys: list[str],
) -> list[str]:
    lines = [
        "  Jdbc {",
    ]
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
