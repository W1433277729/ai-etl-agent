"""确定性规则合成器、元数据快照视图、Join 推导与质量规则推导引擎。

在无外网 / CI 离线或 ``DETERMINISTIC`` 降级模式下，依据只读元数据快照与已解析槽位，
确定性地推导 ``EtlPlan`` / ``QualityContract`` / ``RuntimeSupervisionContract`` 的原始 JSON。
本模块零 LLM、零网络、零数据库连接、零随机数，且不做隐式类型强转
（跨族类型由确定性门禁识别，再由 ``auto_repair`` 节点补齐显式 ``CAST``）。
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

import sqlglot

__all__ = [
    "DEDUP_INTENT_PATTERN",
    "DeterministicSynthesizer",
    "PII_TRANSFORM_BY_TYPE",
    "ProfileColumn",
    "ProfileTable",
    "SynthesisError",
    "SynthesisRequest",
    "SynthesisResult",
    "build_profile_table",
    "build_profile_tables",
    "derive_quality_rules_from_request",
    "detect_dedup_intent",
    "infer_join_clauses",
    "select_order_column",
]

_TIMESTAMP_COLUMN_HINTS: Final[tuple[str, ...]] = (
    "updated_at",
    "updated_time",
    "last_modified",
    "modified_at",
    "last_update",
    "created_at",
    "event_time",
    "log_ts",
)
_AMOUNT_COLUMN_HINTS: Final[tuple[str, ...]] = (
    "amount",
    "price",
    "total",
    "quantity",
    "qty",
    "salary",
    "count",
)

#: 去重/仅保留最新记录的自然语言信号（确定性正则，不依赖 LLM）。
#:
#: 设计约束：
#: - 必须覆盖常见中文/英文改写（"保留最后一条""最后修改的那条""keep the latest"），
#:   避免用户明确要求去重却被静默忽略；
#: - **不能**把"只保留 response_latency_ms 合法的记录"这类**过滤**语义误判为去重——
#:   因此"只保留/只留"必须搭配"一条/1 条/最后/最新"才算去重意图。
DEDUP_INTENT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"去重|主键去重|dedup|deduplicate|distinct\s+on|duplicate"
    r"|重复(?:的|记录|数据|行|值)?"
    r"|取最新|保留最新|最新一条|最后一条"
    r"|最后(?:修改|更新|写入|产生)的那条"
    r"|只(?:保留|留)\s*(?:最后|最新)?\s*(?:一|1)\s*条"
    r"|keep\s+(?:the\s+)?latest|keep\s+last"
    r")",
    re.IGNORECASE,
)

#: 需求文本中可安全映射为 ``QualityRule`` 的谓词模式（保守集合）。
#:
#: 只接受"需求里点名了真实列 + 明确给出比较关系/字面量"的句式；"合法/非合法"这类
#: 语义模糊的表述**不会**被猜测为某个具体谓词（避免把过滤条件编造成错误规则）。
_REQUEST_COLUMN_REF: Final[str] = r"[A-Za-z_][A-Za-z0-9_]*"
_REQUEST_LITERAL_REF: Final[str] = (
    r"""(?:['"“”‘’][^'"“”‘’]{1,64}['"“”‘’]|[A-Za-z0-9_.\-]{1,64})"""
)
_DERIVED_RULE_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (
        re.compile(
            rf"(?:过滤掉?|剔除|排除|去掉|去除|filter\s+out)\s*(?:所有)?\s*"
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:为|等于|==|=)\s*"
            rf"(?P<literal>{_REQUEST_LITERAL_REF})",
            re.IGNORECASE,
        ),
        "FORBID",
    ),
    (
        re.compile(
            rf"(?:只保留|仅保留|只留)\s*(?:所有)?\s*"
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:为|等于|==|=)\s*"
            rf"(?P<literal>{_REQUEST_LITERAL_REF})",
            re.IGNORECASE,
        ),
        "REQUIRE",
    ),
    (
        re.compile(
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:不能|不得|禁止|不可)\s*(?:为|是)?\s*负",
            re.IGNORECASE,
        ),
        "NON_NEGATIVE",
    ),
    (
        re.compile(
            rf"(?:过滤掉?|剔除|排除|去掉|去除)\s*(?:所有)?\s*负(?:数)?\s*(?:的)?\s*"
            rf"(?P<column>{_REQUEST_COLUMN_REF})",
            re.IGNORECASE,
        ),
        "NON_NEGATIVE",
    ),
    (
        re.compile(
            rf"(?P<column>{_REQUEST_COLUMN_REF})\s*(?:不能|不得|不可|禁止)\s*(?:为)?\s*空",
            re.IGNORECASE,
        ),
        "NOT_NULL",
    ),
)

#: 推导规则的错误码后缀与中文说明。
_DERIVED_RULE_META: Final[dict[str, tuple[str, str]]] = {
    "FORBID": ("INVALID_VALUE", "不得等于需求中明确排除的取值"),
    "REQUIRE": ("UNEXPECTED_VALUE", "只允许等于需求中明确要求的取值"),
    "NON_NEGATIVE": ("NEGATIVE", "不得为负数"),
    "NOT_NULL": ("NULL", "不得为空"),
}
_TARGET_ALIASES: Final[dict[str, tuple[str, ...]]] = {
    "user_name": ("full_name", "name", "username", "customer_name", "user_name"),
    "customer_name": ("full_name", "name", "customer_name", "user_name"),
    "user_id": ("user_id", "id"),
    # 日志类目标表的代理主键命名（log_id / event_id / record_id ← 源端自增 id）
    "log_id": ("log_id", "id"),
    "event_id": ("event_id", "id"),
    "record_id": ("record_id", "id"),
    "phone": ("phone", "mobile", "phone_number", "mobile_number"),
    "email": ("email", "email_address", "mail"),
    "order_amount": ("order_amount", "amount", "total_amount", "price"),
    "amount": ("amount", "order_amount", "total_amount", "price"),
    "created_at": ("created_at", "create_time", "created_time", "ts"),
    "updated_at": ("updated_at", "update_time", "updated_time", "modified_at"),
}
_TYPE_FAMILY_MAP: Final[dict[str, str]] = {
    **{
        name: "TEXT"
        for name in (
            "varchar", "char", "nchar", "nvarchar", "text", "tinytext",
            "mediumtext", "longtext", "string", "uuid", "citext", "enum",
        )
    },
    **{
        name: "INTEGER"
        for name in (
            "tinyint", "smallint", "int", "int2", "int4", "int8", "integer",
            "bigint", "serial", "bigserial", "smallserial", "uint8", "uint16",
            "uint32", "uint64",
        )
    },
    **{name: "DECIMAL" for name in ("decimal", "numeric", "number", "money", "dec", "fixed")},
    **{name: "FLOAT" for name in ("float", "double", "real", "double precision")},
    **{name: "BOOLEAN" for name in ("bool", "boolean", "logical", "bit")},
    **{
        name: "TEMPORAL"
        for name in (
            "date", "datetime", "datetime2", "datetime64", "timestamp",
            "timestamptz", "timestamp with time zone", "timestamp without time zone",
            "time", "time with time zone", "time without time zone",
        )
    },
    **{name: "BINARY" for name in ("blob", "binary", "varbinary", "bytea", "raw", "clob")},
    **{name: "JSON" for name in ("json", "jsonb")},
}

#: PII 类型 → 脱敏策略（与 ``EtlPlan`` 的 ``pii_transform`` 字面量保持一致）。
PII_TRANSFORM_BY_TYPE: Final[dict[str, str]] = {
    "PHONE": "MASK_PHONE",
    "MOBILE": "MASK_PHONE",
    "ID_CARD": "MASK_ID_CARD",
    "EMAIL": "MASK_EMAIL",
    "PERSON_NAME": "MASK_NAME",
    "NAME": "MASK_NAME",
}


class SynthesisError(RuntimeError):
    """确定性合成失败（例如无法推导 Join 或字段映射）。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


# ---------------------------------------------------------------------------
# 只读元数据快照视图
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ProfileColumn:
    name: str
    data_type: str
    nullable: bool = True
    is_primary_key: bool = False

    @property
    def family(self) -> str:
        return _type_family(self.data_type)


@dataclass(frozen=True, slots=True)
class ProfileTable:
    table_name: str
    columns: tuple[ProfileColumn, ...]
    primary_keys: tuple[str, ...]
    pii_columns: Mapping[str, str]
    approx_row_count: int | None = None

    @property
    def basename(self) -> str:
        return self.table_name.rsplit(".", 1)[-1]

    def column(self, name: str) -> ProfileColumn | None:
        lowered = name.strip().lower()
        for column in self.columns:
            if column.name.lower() == lowered:
                return column
        return None

    def column_names(self) -> tuple[str, ...]:
        return tuple(column.name for column in self.columns)


def build_profile_table(snapshot: Mapping[str, Any]) -> ProfileTable:
    """把状态里的元数据快照（纯字典）解析为只读视图；非法快照立即抛出。"""
    if not isinstance(snapshot, Mapping):
        raise ValueError("元数据快照必须是对象")
    table_name = snapshot.get("table_name")
    if not isinstance(table_name, str) or not table_name.strip():
        raise ValueError("元数据快照缺少 table_name")
    raw_columns = snapshot.get("columns")
    if not isinstance(raw_columns, Sequence) or isinstance(raw_columns, (str, bytes)):
        raise ValueError(f"元数据快照 {table_name} 缺少 columns")

    columns: list[ProfileColumn] = []
    for raw_column in raw_columns:
        if not isinstance(raw_column, Mapping):
            raise ValueError(f"元数据快照 {table_name} 的列定义必须是对象")
        name = raw_column.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"元数据快照 {table_name} 存在无名列")
        data_type = raw_column.get("data_type")
        columns.append(
            ProfileColumn(
                name=name.strip(),
                data_type=data_type.strip() if isinstance(data_type, str) else "",
                nullable=bool(raw_column.get("nullable", True)),
                is_primary_key=bool(raw_column.get("is_primary_key", False)),
            )
        )
    if not columns:
        raise ValueError(f"元数据快照 {table_name} 的 columns 不得为空")

    raw_primary_keys = snapshot.get("primary_keys")
    primary_keys: list[str] = []
    if isinstance(raw_primary_keys, Sequence) and not isinstance(raw_primary_keys, (str, bytes)):
        primary_keys = [
            item.strip() for item in raw_primary_keys if isinstance(item, str) and item.strip()
        ]

    raw_pii = snapshot.get("detected_pii_columns")
    if not isinstance(raw_pii, Sequence) or isinstance(raw_pii, (str, bytes)):
        raw_pii = snapshot.get("pii_columns")
    pii_columns: dict[str, str] = {}
    if isinstance(raw_pii, Sequence) and not isinstance(raw_pii, (str, bytes)):
        for entry in raw_pii:
            if not isinstance(entry, Mapping):
                continue
            column_name = entry.get("column_name")
            if not isinstance(column_name, str) or not column_name.strip():
                continue
            pii_type = entry.get("pii_type")
            pii_columns[column_name.strip().lower()] = (
                pii_type if isinstance(pii_type, str) and pii_type else "UNKNOWN"
            )

    approx_row_count = snapshot.get("approx_row_count")
    if not isinstance(approx_row_count, int) or isinstance(approx_row_count, bool):
        approx_row_count = None

    return ProfileTable(
        table_name=table_name.strip(),
        columns=tuple(columns),
        primary_keys=tuple(primary_keys),
        pii_columns=pii_columns,
        approx_row_count=approx_row_count,
    )


def build_profile_tables(snapshots: Sequence[Mapping[str, Any]] | None) -> tuple[ProfileTable, ...]:
    return tuple(build_profile_table(snapshot) for snapshot in (snapshots or []))


def _type_family(raw_type: str) -> str:
    normalized = re.sub(r"\s+", " ", raw_type.strip().lower())
    if not normalized:
        return ""
    normalized = re.sub(r"\(.*\)$", "", normalized).strip()
    normalized = re.sub(r"^nullable\((.*)\)$", r"\1", normalized)
    return _TYPE_FAMILY_MAP.get(normalized, "OTHER")


def _is_numeric_family(family: str) -> bool:
    return family in {"INTEGER", "DECIMAL", "FLOAT"}


def detect_dedup_intent(text: object) -> bool:
    """判断需求文本是否表达了去重 / 仅保留最新记录的意图。

    供意图解析（是否触发去重槽位）与确定性门禁（是否必须存在 dedup_strategy）共用，
    保证"用户说了要只留一条"与"制品必须真的去重"之间不存在静默缺口。
    """
    if not isinstance(text, str):
        return False
    return bool(DEDUP_INTENT_PATTERN.search(text))


def _json_value_kind(family: str) -> str:
    if _is_numeric_family(family):
        return "NUMBER"
    if family == "BOOLEAN":
        return "BOOLEAN"
    return "STRING"


def _singular(name: str) -> str:
    return name[:-1] if name.endswith("s") and len(name) > 1 else name


# ---------------------------------------------------------------------------
# Join 推导
# ---------------------------------------------------------------------------
def infer_join_clauses(
    profiles: Sequence[ProfileTable],
) -> list[dict[str, Any]]:
    """按输入顺序为后续表推导等值 Join；无法推导时返回空列表。"""
    if not profiles:
        return []
    introduced = [profiles[0]]
    clauses: list[dict[str, Any]] = []
    for profile in profiles[1:]:
        clause = _infer_single_join(profile, introduced)
        if clause is None:
            return []
        clauses.append(clause)
        introduced.append(profile)
    return clauses


def _infer_single_join(
    new_profile: ProfileTable,
    introduced: Sequence[ProfileTable],
) -> dict[str, Any] | None:
    new_basename = _singular(new_profile.basename.lower())

    # 1) 公共列同名等值 Join（排除两边恰好都是主键 id 的情况；跳过时间戳列避免笛卡尔积放大）
    for previous in introduced:
        common = {column.name.lower() for column in new_profile.columns} & set(
            previous.column_names()
        )
        for candidate in sorted(common):
            if candidate == "id" or candidate in _TIMESTAMP_COLUMN_HINTS:
                continue
            left = previous.column(candidate)
            right = new_profile.column(candidate)
            if left is not None and right is not None:
                return _join_payload(previous, left.name, new_profile, right.name)

    # 2) 新表主键 id ← 前序表的 {表名}_id 外键
    new_primary = new_profile.primary_keys[0] if new_profile.primary_keys else None
    if new_primary:
        for previous in introduced:
            for pattern in (
                f"{new_basename}_id",
                f"{_singular(previous.basename.lower())}_id",
            ):
                left = previous.column(pattern)
                right = new_profile.column(new_primary)
                if left is not None and right is not None and pattern != new_primary.lower():
                    return _join_payload(previous, left.name, new_profile, right.name)

    # 3) 新表的 {前序表单数}_id 外键 ← 前序表主键
    for previous in introduced:
        previous_primary = previous.primary_keys[0] if previous.primary_keys else None
        if not previous_primary:
            continue
        for pattern in (
            f"{_singular(previous.basename.lower())}_id",
            f"{new_basename}_id",
        ):
            right = new_profile.column(pattern)
            left = previous.column(previous_primary)
            if right is not None and left is not None:
                return _join_payload(previous, left.name, new_profile, right.name)
    return None


def _join_payload(
    left_profile: ProfileTable,
    left_column: str,
    right_profile: ProfileTable,
    right_column: str,
) -> dict[str, Any]:
    return {
        "left_table": left_profile.table_name,
        "left_column": left_column,
        "right_table": right_profile.table_name,
        "right_column": right_column,
        "join_type": "INNER",
        "extra_predicates": [],
    }


# ---------------------------------------------------------------------------
# 确定性规则合成引擎
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class SynthesisRequest:
    user_request: str
    slots: Mapping[str, Any]
    source_profiles: tuple[ProfileTable, ...]
    target_profile: ProfileTable


@dataclass(frozen=True, slots=True)
class SynthesisResult:
    plan: dict[str, Any]
    quality_contract: dict[str, Any]
    supervision_contract: dict[str, Any]


class DeterministicSynthesizer:
    """规则驱动的确定性合成器：无 LLM、无网络、无随机数。"""

    def synthesize(self, request: SynthesisRequest) -> SynthesisResult:
        source_profiles = self._select_source_profiles(request)
        target = request.target_profile
        if not source_profiles:
            raise SynthesisError("NO_SOURCE_PROFILES", "至少需要一个源端元数据快照")

        mappings = self._build_mappings(source_profiles, target)
        mapped_targets = {mapping["target_column"] for mapping in mappings}
        if not mappings:
            raise SynthesisError(
                "NO_FIELD_MAPPING",
                "源表与目标表之间不存在可推导的字段映射",
            )
        missing_primary_keys = [
            key
            for key in target.primary_keys
            if key.lower() not in {m.lower() for m in mapped_targets}
        ]
        if missing_primary_keys:
            raise SynthesisError(
                "TARGET_PRIMARY_KEY_NOT_MAPPED",
                f"目标主键列无法从源表推导：{missing_primary_keys}",
            )

        join_conditions = request.slots.get("join_conditions") or infer_join_clauses(
            source_profiles
        )
        if len(source_profiles) > 1 and not join_conditions:
            raise SynthesisError(
                "JOIN_INFERENCE_FAILED",
                "多源表场景无法推导等值 Join 条件",
            )

        dedup_strategy = self._build_dedup(request, mappings)
        write_mode = str(request.slots.get("write_mode") or "SHADOW_ATOMIC_SWAP").upper()
        if write_mode not in {"SHADOW_ATOMIC_SWAP", "APPEND"}:
            raise SynthesisError("UNSUPPORTED_WRITE_MODE", f"不支持的写入模式：{write_mode}")

        target_table = target.table_name
        plan = {
            "source_tables": [profile.table_name for profile in source_profiles],
            "join_conditions": join_conditions,
            "dedup_strategy": dedup_strategy,
            "field_mappings": mappings,
            "target_table": target_table,
            "shadow_table": f"{target_table}__shadow",
            "error_table": f"{target_table}_err",
            "primary_keys": list(target.primary_keys),
            "write_mode": write_mode,
            "pii_waivers": [],
        }
        quality = self._build_quality_contract(
            source_profiles, target, mappings, request.user_request
        )
        supervision = self._build_supervision_contract(source_profiles, quality)
        return SynthesisResult(
            plan=plan,
            quality_contract=quality,
            supervision_contract=supervision,
        )

    @staticmethod
    def _select_source_profiles(request: SynthesisRequest) -> tuple[ProfileTable, ...]:
        raw_tables = request.slots.get("source_tables")
        if not raw_tables:
            return request.source_profiles
        names = [str(item).strip().lower() for item in raw_tables]
        selected: list[ProfileTable] = []
        for name in names:
            for profile in request.source_profiles:
                if (
                    profile.table_name.lower() == name or profile.basename.lower() == name
                ) and profile not in selected:
                    selected.append(profile)
                    break
        return tuple(selected) or request.source_profiles

    @staticmethod
    def _build_mappings(
        source_profiles: Sequence[ProfileTable],
        target: ProfileTable,
    ) -> list[dict[str, Any]]:
        mappings_by_target: dict[str, dict[str, Any]] = {}
        used: set[tuple[str, str]] = set()

        def assign(
            target_column: ProfileColumn, profile: ProfileTable, source_column: ProfileColumn
        ) -> None:
            key = (profile.table_name.lower(), source_column.name.lower())
            if key in used:
                return
            used.add(key)
            pii_type = profile.pii_columns.get(source_column.name.lower())
            mappings_by_target[target_column.name] = {
                "source_table": profile.table_name,
                "source_column": source_column.name,
                "target_column": target_column.name,
                "cast_to": None,
                "expression": None,
                "pii_transform": PII_TRANSFORM_BY_TYPE.get(pii_type or "", "NONE"),
                "json_value_kind": _json_value_kind(source_column.family),
            }

        # 第一轮：同名精确匹配，避免别名规则抢占正确列
        for target_column in target.columns:
            for profile in source_profiles:
                source_column = profile.column(target_column.name)
                if source_column is not None:
                    assign(target_column, profile, source_column)
                    break

        # 第二轮：语义别名匹配（例如 full_name -> user_name）
        for target_column in target.columns:
            if target_column.name in mappings_by_target:
                continue
            for alias in _TARGET_ALIASES.get(target_column.name.lower(), ()):
                assigned = False
                for profile in source_profiles:
                    source_column = profile.column(alias)
                    if source_column is None:
                        continue
                    before = len(mappings_by_target)
                    assign(target_column, profile, source_column)
                    if len(mappings_by_target) > before:
                        assigned = True
                        break
                if assigned:
                    break

        return [
            mappings_by_target[column.name]
            for column in target.columns
            if column.name in mappings_by_target
        ]

    @staticmethod
    def _build_dedup(
        request: SynthesisRequest,
        mappings: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any] | None:
        dedup_required = len(request.source_profiles) > 1 or bool(
            request.slots.get("dedup_required")
        )
        if not dedup_required:
            return None
        mapped_targets = {str(mapping["target_column"]).lower() for mapping in mappings}
        raw_keys = request.slots.get("dedup_partition_keys") or list(
            request.target_profile.primary_keys
        )
        partition_keys = [str(key) for key in raw_keys if str(key).lower() in mapped_targets]
        order_column = request.slots.get("dedup_order_by_column")
        if not partition_keys or not isinstance(order_column, str) or not order_column.strip():
            return None
        if order_column.strip().lower() not in mapped_targets:
            return None
        direction = str(request.slots.get("dedup_order_direction") or "DESC").upper()
        if direction not in {"ASC", "DESC"}:
            direction = "DESC"
        return {
            "partition_keys": partition_keys,
            "order_by_column": order_column.strip(),
            "order_direction": direction,
        }

    @staticmethod
    def _build_quality_contract(
        source_profiles: Sequence[ProfileTable],
        target: ProfileTable,
        mappings: Sequence[Mapping[str, Any]],
        user_request: str = "",
    ) -> dict[str, Any]:
        # 需求文本中显式声明的谓词优先，其后追加 Schema 启发式规则（金额非负 / 非空）。
        rules: list[dict[str, Any]] = derive_quality_rules_from_request(
            user_request, mappings, target
        )
        seen: set[tuple[str, str]] = {
            (str(rule["column"]), str(rule["sql_predicate"])) for rule in rules
        }
        profiles_by_table = {profile.table_name: profile for profile in source_profiles}
        for mapping in mappings:
            target_column = target.column(str(mapping["target_column"]))
            source_profile = profiles_by_table.get(str(mapping["source_table"]))
            source_column = (
                source_profile.column(str(mapping["source_column"]))
                if source_profile is not None
                else None
            )
            if target_column is None:
                continue
            target_name = target_column.name
            if any(hint in target_name.lower() for hint in _AMOUNT_COLUMN_HINTS):
                rule = _heuristic_rule("NEGATIVE", target_name, f"{target_name} >= 0", "不得为负数")
                if (rule["column"], rule["sql_predicate"]) not in seen:
                    seen.add((rule["column"], rule["sql_predicate"]))
                    rules.append(rule)
            if source_column is not None and not target_column.nullable and source_column.nullable:
                rule = _heuristic_rule(
                    "NULL",
                    target_name,
                    f"{target_name} IS NOT NULL",
                    "为目标表非空列，必须存在有效值",
                )
                if (rule["column"], rule["sql_predicate"]) not in seen:
                    seen.add((rule["column"], rule["sql_predicate"]))
                    rules.append(rule)
            if len(rules) >= 8:
                break
        return {"rules": rules, "max_rejection_rate": 0.20}

    @staticmethod
    def _build_supervision_contract(
        source_profiles: Sequence[ProfileTable],
        quality_contract: Mapping[str, Any],
    ) -> dict[str, Any]:
        approx_rows = sum(profile.approx_row_count or 0 for profile in source_profiles)
        max_read_rows = max(1000, approx_rows * 10)
        max_write_bytes = max(1_048_576, max_read_rows * 1024)
        return {
            "max_read_rows": max_read_rows,
            "max_write_bytes": max_write_bytes,
            "max_execution_seconds": 600,
            "max_amplification_ratio": 1.2,
            "max_rejection_rate": float(quality_contract.get("max_rejection_rate", 0.20)),
        }


# ---------------------------------------------------------------------------
# 质量规则推导与修复辅助
# ---------------------------------------------------------------------------
def _unquote_literal(raw: str) -> str:
    """去掉需求文本中值两端的引号（中英文引号均可）。"""
    text = raw.strip()
    if len(text) >= 2 and text[0] in "\"'“”‘’" and text[-1] in "\"'“”‘’":
        text = text[1:-1].strip()
    return text


def _comparison_literal(target: ProfileTable, column_name: str, value: str) -> str:
    """按目标列类型渲染字面量：数值列用裸数字，其余用转义后的 SQL 字符串。"""
    column = target.column(column_name)
    family = column.family if column is not None else "OTHER"
    if _is_numeric_family(family) and re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        return value
    return "'" + value.replace("'", "''") + "'"


def _predicate_parses(predicate: str) -> bool:
    """用 sqlglot 预校验谓词可解析，避免把不可编译片段写进制品。"""
    try:
        sqlglot.parse_one(
            f"SELECT 1 FROM __quality_probe WHERE {predicate}"  # noqa: S608 - 仅静态解析，绝不执行
        )
    except Exception:  # noqa: BLE001 —— 任何解析失败都视为不安全
        return False
    return True


def _heuristic_rule(
    prefix: str,
    target_column: str,
    predicate: str,
    description_suffix: str,
) -> dict[str, Any]:
    suffix = re.sub(r"[^A-Za-z0-9_]", "_", target_column).upper()
    return {
        "rule_id": f"{prefix}_{suffix}"[:64],
        "column": target_column,
        "sql_predicate": predicate,
        "error_code": f"ERR_{prefix}_{suffix}"[:64],
        "description": f"{target_column} {description_suffix}",
    }


def derive_quality_rules_from_request(
    user_request: str,
    mappings: Sequence[Mapping[str, Any]],
    target: ProfileTable,
) -> list[dict[str, Any]]:
    """从需求文本确定性推导质量规则（保守、可解释、绝不猜测）。

    仅处理同时满足三个条件的句子：
    1. 明确点名了**已映射的真实列**（源列或目标列，大小写不敏感）；
    2. 明确给出比较关系（``为/等于/==``）与字面量，或明确的否定语义（负数/空）；
    3. 生成的谓词能被 ``sqlglot`` 解析（否则放弃，交由门禁/PDP 处理）。
    """
    request = user_request if isinstance(user_request, str) else ""
    if not request.strip() or not mappings:
        return []

    by_target: dict[str, str] = {}
    by_source: dict[str, str] = {}
    for mapping in mappings:
        target_column = str(mapping.get("target_column") or "").strip()
        source_column = str(mapping.get("source_column") or "").strip()
        if target_column:
            by_target.setdefault(target_column.lower(), target_column)
        if source_column and target_column:
            by_source.setdefault(source_column.lower(), target_column)

    def resolve(raw: str) -> str | None:
        key = raw.strip().strip("`").lower()
        return by_target.get(key) or by_source.get(key) if key else None

    rules: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for pattern, kind in _DERIVED_RULE_PATTERNS:
        for match in pattern.finditer(request):
            column = resolve(match.group("column") or "")
            if column is None:
                continue
            if kind in {"FORBID", "REQUIRE"}:
                value = _unquote_literal(match.group("literal") or "")
                if not value:
                    continue
                operator = "<>" if kind == "FORBID" else "="
                predicate = f"{column} {operator} {_comparison_literal(target, column, value)}"
            elif kind == "NON_NEGATIVE":
                predicate = f"{column} >= 0"
            else:
                predicate = f"{column} IS NOT NULL"

            if not _predicate_parses(predicate):
                continue
            signature = (column, predicate)
            if signature in seen:
                continue
            seen.add(signature)
            suffix = re.sub(r"[^A-Za-z0-9_]", "_", column).upper()
            code_kind, description = _DERIVED_RULE_META[kind]
            rules.append(
                {
                    "rule_id": f"{code_kind}_{suffix}"[:64],
                    "column": column,
                    "sql_predicate": predicate,
                    "error_code": f"ERR_{suffix}_{code_kind}"[:64],
                    "description": f"{column} {description}（由需求文本确定性推导）",
                }
            )
            if len(rules) >= 8:
                return rules
    return rules


def select_order_column(target: ProfileTable, mappings: Sequence[Mapping[str, Any]]) -> str | None:
    """为自动修复选择确定性去重排序键：优先时间戳列，其次主键。"""
    mapped = {str(mapping["target_column"]).lower() for mapping in mappings}
    for hint in _TIMESTAMP_COLUMN_HINTS:
        if hint in mapped:
            return hint
    for primary_key in target.primary_keys:
        if primary_key.lower() in mapped:
            return primary_key
    return next(iter(sorted(mapped)), None)
