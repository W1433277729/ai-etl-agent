"""结构化 EtlPlan / QualityContract / RuntimeSupervisionContract 模型定义。

本模块是 LangGraph 编排层与控制面之间的确定性契约边界：

1. ``EtlPlan`` / ``QualityContract`` / ``RuntimeSupervisionContract`` 使用 Pydantic v2
   强类型约束，任何不合法的制品在进入门禁与审批之前就会被拒绝；
2. HOCON 解析、SQL 生成与 ``compile_etl_plan_to_seatunnel_hocon`` 已迁出至
   ``app.services.hocon_compiler``，本文件仅保留 Pydantic 模型与字段校验，并在文件
   末尾提供轻量向后兼容 re-export。
"""

from __future__ import annotations

import re
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

__all__ = [
    "DEDUP_ROW_NUMBER_COLUMN",
    "DedupStrategy",
    "ERROR_VIEW",
    "EtlPlan",
    "FieldMapping",
    "HoconCompilationError",
    "HoconPluginBlock",
    "JOINED_VIEW",
    "JoinClause",
    "JoinType",
    "JsonValueKind",
    "PiiTransform",
    "PiiWaiver",
    "QualityContract",
    "QualityRule",
    "RuntimeSupervisionContract",
    "SOURCE_CREDENTIAL_PLACEHOLDER",
    "SUPPORTED_JDBC_DATASOURCE_TYPES",
    "TARGET_CREDENTIAL_PLACEHOLDER",
    "VALID_VIEW",
    "WriteMode",
    "compile_etl_plan_to_seatunnel_hocon",
    "iter_hocon_plugin_blocks",
    "negate_sql_predicate",
    "parse_hocon_template",
]

# ---------------------------------------------------------------------------
# 校验常量与类型别名
# ---------------------------------------------------------------------------
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RELATION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,2}$")
_CAST_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_ ]*(\(\s*\d{1,4}(\s*,\s*\d{1,4})?\s*\))?$")
_RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}$")
_ERROR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_MAX_TEXT_LENGTH: Final[int] = 4096
_MAX_SQL_FRAGMENT_LENGTH: Final[int] = 2000

JoinType = Literal["INNER", "LEFT", "RIGHT", "FULL"]
WriteMode = Literal["SHADOW_ATOMIC_SWAP", "APPEND"]
PiiTransform = Literal["NONE", "MASK_PHONE", "MASK_ID_CARD", "MASK_EMAIL", "MASK_NAME"]
JsonValueKind = Literal["STRING", "NUMBER", "BOOLEAN"]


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
# 向后兼容 re-export（确保未迁出的外部调用方继续从 app.schemas.etl_plan 导入不中断）
# ---------------------------------------------------------------------------
from app.services.hocon_compiler import (  # noqa: E402
    DEDUP_ROW_NUMBER_COLUMN,
    ERROR_VIEW,
    JOINED_VIEW,
    SOURCE_CREDENTIAL_PLACEHOLDER,
    SUPPORTED_JDBC_DATASOURCE_TYPES,
    TARGET_CREDENTIAL_PLACEHOLDER,
    VALID_VIEW,
    HoconCompilationError,
    HoconPluginBlock,
    compile_etl_plan_to_seatunnel_hocon,
    iter_hocon_plugin_blocks,
    negate_sql_predicate,
    parse_hocon_template,
)
