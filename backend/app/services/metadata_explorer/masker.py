"""PII 敏感数据自动识别与脱敏引擎。

本模块是 Agent.md 红线第 2 条在"元数据探查"链路上的落地实现：

1. **双重识别**：既按字段名语义（``phone`` / ``mobile`` / ``id_card`` / ``ssn`` /
   ``email`` / ``bank_card`` / ``password`` / ``secret`` / ``full_name`` /
   ``address`` 等）识别，也对样本值做正则 / Luhn 校验匹配；
2. **不可逆脱敏**：手机号、身份证、邮箱、姓名、银行卡、地址、凭据分别按固定规则
   打码，脱敏后不可反推原文；
3. **整表分级**：身份证 / 银行卡 / 凭据 => ``L4_RESTRICTED``，手机号 / 邮箱 /
   地址 / 姓名 / 薪资 => ``L3_CONFIDENTIAL``，无 PII 的普通业务表 =>
   ``L2_INTERNAL``；
4. **JSON 安全**：非 PII 样本也会做类型归一（Decimal / 日期 / bytes / 嵌套结构）
   与长度截断，保证 ``masked_samples`` 能安全写入 PostgreSQL ``JSONB``。

探查器必须在把任何样本交给持久化层之前调用 :meth:`DataMasker.mask_rows`。
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from datetime import date, datetime, time
from decimal import Decimal
from typing import Any, Final
from uuid import UUID

from app.core.secret_provider import MASKED_SECRET
from app.models.enums import SensitivityLevelEnum
from app.schemas.datasource import (
    ColumnMeta,
    PiiColumnInfo,
    PiiDetectionMethod,
    PiiType,
)

__all__ = [
    "MAX_SAMPLE_VALUE_LENGTH",
    "DataMasker",
    "detect_pii_type_from_column_name",
    "detect_pii_type_from_value",
    "infer_sensitivity_from_pii_types",
    "mask_value_for_pii_type",
    "sanitize_columns_and_samples",
    "sanitize_error_message",
    "sanitize_header_names",
    "sanitize_text_for_pii",
    "scrub_masked_samples",
]

MAX_SAMPLE_VALUE_LENGTH: Final[int] = 256
MAX_NESTED_DEPTH: Final[int] = 3
VALUE_DETECTION_RATIO: Final[float] = 0.6

_SENSITIVITY_RANK: Final[dict[SensitivityLevelEnum, int]] = {
    SensitivityLevelEnum.L1_PUBLIC: 1,
    SensitivityLevelEnum.L2_INTERNAL: 2,
    SensitivityLevelEnum.L3_CONFIDENTIAL: 3,
    SensitivityLevelEnum.L4_RESTRICTED: 4,
}

#: PII 类型 => 整表敏感分级的映射。
PII_TYPE_SENSITIVITY: Final[dict[PiiType, SensitivityLevelEnum]] = {
    "CREDENTIAL": SensitivityLevelEnum.L4_RESTRICTED,
    "ID_CARD": SensitivityLevelEnum.L4_RESTRICTED,
    "BANK_CARD": SensitivityLevelEnum.L4_RESTRICTED,
    "PHONE": SensitivityLevelEnum.L3_CONFIDENTIAL,
    "EMAIL": SensitivityLevelEnum.L3_CONFIDENTIAL,
    "ADDRESS": SensitivityLevelEnum.L3_CONFIDENTIAL,
    "PERSON_NAME": SensitivityLevelEnum.L3_CONFIDENTIAL,
    # 薪资 / 收入等数值型敏感列在 PiiType 中归类为 UNKNOWN，但分级仍为 L3。
    "UNKNOWN": SensitivityLevelEnum.L3_CONFIDENTIAL,
}

#: 字段名语义规则（按特异性从高到低排列，关键字已去掉分隔符）。
_SEMANTIC_RULES: Final[tuple[tuple[str, SensitivityLevelEnum, tuple[str, ...]], ...]] = (
    (
        "CREDENTIAL",
        SensitivityLevelEnum.L4_RESTRICTED,
        (
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "apikey",
            "privatekey",
            "accesskey",
            "credential",
        ),
    ),
    (
        "ID_CARD",
        SensitivityLevelEnum.L4_RESTRICTED,
        (
            "idcard",
            "identitycard",
            "citizenid",
            "nationalid",
            "ssn",
            "passport",
        ),
    ),
    (
        "BANK_CARD",
        SensitivityLevelEnum.L4_RESTRICTED,
        ("bankcard", "creditcard", "debitcard", "cardno"),
    ),
    ("EMAIL", SensitivityLevelEnum.L3_CONFIDENTIAL, ("email", "mailaddress")),
    (
        "PHONE",
        SensitivityLevelEnum.L3_CONFIDENTIAL,
        ("phone", "mobile", "telephone", "cellphone", "msisdn"),
    ),
    (
        "ADDRESS",
        SensitivityLevelEnum.L3_CONFIDENTIAL,
        ("address", "addr", "street", "residence"),
    ),
    (
        "PERSON_NAME",
        SensitivityLevelEnum.L3_CONFIDENTIAL,
        (
            "fullname",
            "realname",
            "personname",
            "customername",
            "employeename",
            "contactname",
            "firstname",
            "lastname",
            "surname",
            "givenname",
        ),
    ),
    (
        "SALARY",
        SensitivityLevelEnum.L3_CONFIDENTIAL,
        ("salary", "income", "wage", "bonus", "payamount", "compensation"),
    ),
)

#: 语义类别到对外 ``PiiType`` 的映射（薪资归入 UNKNOWN）。
_SEMANTIC_TO_PII_TYPE: Final[dict[str, PiiType]] = {"SALARY": "UNKNOWN"}

_PHONE_VALUE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^(?:\+?86)?1[3-9]\d{9}$")
_PHONE_SEPARATOR_PATTERN: Final[re.Pattern[str]] = re.compile(r"[\s\-()]")
_ID_CARD_18_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{17}[\dXx]$")
_ID_CARD_15_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{15}$")
_EMAIL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$"
)
_BANK_CARD_DIGITS_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{16,19}$")
_CJK_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[\u4e00-\u9fa5]{2,4}$")
_NON_ALNUM_PATTERN: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9]")
_DIGITS_PATTERN: Final[re.Pattern[str]] = re.compile(r"\D")
_SECRET_ASSIGNMENT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret)\b\s*=\s*[^\s;&,]+"
)
_INLINE_CREDENTIAL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|pwd|token|secret|api_key|apikey|private_key|master_key))\b\s*([:=])\s*([^\s;&,]+)"
)
_INLINE_EMAIL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+\-*])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
_INLINE_ID_CARD_PATTERN: Final[re.Pattern[str]] = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
_INLINE_PHONE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d{9}(?!\d)"
)
_INLINE_BANK_CARD_PATTERN: Final[re.Pattern[str]] = re.compile(r"(?<!\d)\d{16,19}(?!\d)")


# ---------------------------------------------------------------------------
# 字段名语义识别
# ---------------------------------------------------------------------------
def _normalize_column_name(name: str) -> str:
    """把字段名归一为"小写 + 仅字母数字"，便于跨命名风格匹配。"""
    return _NON_ALNUM_PATTERN.sub("", name.lower())


def _detect_semantic_hint(name: str) -> tuple[PiiType, SensitivityLevelEnum] | None:
    if not isinstance(name, str) or not name.strip():
        return None
    compact = _normalize_column_name(name)
    if not compact:
        return None
    for category, sensitivity, keywords in _SEMANTIC_RULES:
        if any(keyword in compact for keyword in keywords):
            return _SEMANTIC_TO_PII_TYPE.get(category, category), sensitivity
    return None


def detect_pii_type_from_column_name(name: str) -> PiiType | None:
    """仅依据字段名语义识别 PII 类型；无法判定时返回 ``None``。"""
    hint = _detect_semantic_hint(name)
    return hint[0] if hint else None


# ---------------------------------------------------------------------------
# 值正则识别
# ---------------------------------------------------------------------------
def _luhn_valid(digits: str) -> bool:
    """银行卡号 Luhn 校验，显著降低把普通长数字误判为卡号的概率。"""
    if not digits.isdigit():
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def detect_pii_type_from_value(value: Any) -> PiiType | None:
    """依据单个样本值识别 PII 类型（确定性正则 + Luhn）。"""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (datetime, date, time)):
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return None
    text = str(value).strip()
    if not text:
        return None

    phone_candidate = _PHONE_SEPARATOR_PATTERN.sub("", text)
    if _PHONE_VALUE_PATTERN.match(phone_candidate):
        return "PHONE"
    if _EMAIL_PATTERN.match(text):
        return "EMAIL"
    if _ID_CARD_18_PATTERN.match(text) or _ID_CARD_15_PATTERN.match(text):
        return "ID_CARD"
    if _BANK_CARD_DIGITS_PATTERN.match(text) and _luhn_valid(text):
        return "BANK_CARD"
    return None


def _detect_sample_pii_type(
    values: Sequence[Any],
    *,
    threshold: float = VALUE_DETECTION_RATIO,
) -> PiiType | None:
    """对一列样本做多数投票，命中率低于阈值时不判定。"""
    counts: dict[PiiType, int] = {}
    total = 0
    for value in values:
        if value is None:
            continue
        total += 1
        pii_type = detect_pii_type_from_value(value)
        if pii_type is not None:
            counts[pii_type] = counts.get(pii_type, 0) + 1
    if not total or not counts:
        return None
    best_type, hits = max(counts.items(), key=lambda item: item[1])
    if hits / total < threshold:
        return None
    return best_type


def _looks_like_cjk_name(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return bool(_CJK_NAME_PATTERN.match(value.strip()))


# ---------------------------------------------------------------------------
# 脱敏
# ---------------------------------------------------------------------------
def _to_text(value: Any) -> str:
    """把任意标量安全转换为文本（用于打码），绝不抛异常。"""
    if isinstance(value, str):
        return value
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "<binary>"
    return str(value)


def _mask_generic(text: str, *, keep_prefix: int = 1, keep_suffix: int = 1) -> str:
    if not text:
        return MASKED_SECRET
    if len(text) <= keep_prefix + keep_suffix:
        return "*" * max(len(text), 1)
    middle = len(text) - keep_prefix - keep_suffix
    return f"{text[:keep_prefix]}{'*' * middle}{text[-keep_suffix:]}"


def _mask_phone(text: str) -> str:
    digits = _DIGITS_PATTERN.sub("", text)
    if len(digits) == 13 and digits.startswith("86"):
        digits = digits[2:]
    if len(digits) >= 7:
        return f"{digits[:3]}****{digits[-4:]}"
    return _mask_generic(text)


def _mask_id_card(text: str) -> str:
    compact = re.sub(r"\s", "", text)
    if len(compact) in (15, 18):
        return f"{compact[:6]}{'*' * (len(compact) - 10)}{compact[-4:]}"
    return _mask_generic(compact, keep_prefix=4, keep_suffix=2)


def _mask_email(text: str) -> str:
    local, separator, domain = text.partition("@")
    if not separator or not local or not domain:
        return _mask_generic(text)
    if len(local) >= 2:
        masked_local = f"{local[0]}***{local[-1]}"
    else:
        masked_local = f"{local[0]}***"
    return f"{masked_local}@{domain}"


def _mask_person_name(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return MASKED_SECRET
    if len(stripped) == 1:
        return "*"
    if len(stripped) == 2:
        return f"{stripped[0]}*"
    return f"{stripped[0]}{'*' * (len(stripped) - 2)}{stripped[-1]}"


def _mask_bank_card(text: str) -> str:
    digits = _DIGITS_PATTERN.sub("", text)
    if len(digits) >= 4:
        return f"{'*' * (len(digits) - 4)}{digits[-4:]}"
    return MASKED_SECRET


def _mask_address(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return MASKED_SECRET
    if len(stripped) <= 6:
        return "*" * len(stripped)
    return f"{stripped[:6]}****"


def mask_value_for_pii_type(pii_type: PiiType, value: Any) -> str | None:
    """按 PII 类型对单个值打码；``None`` 保持 ``None``（不伪造数据）。"""
    if value is None:
        return None
    if pii_type == "CREDENTIAL":
        # 凭据永不保留任何原文片段。
        return MASKED_SECRET

    text = _to_text(value)
    if pii_type == "PHONE":
        return _mask_phone(text)
    if pii_type == "ID_CARD":
        return _mask_id_card(text)
    if pii_type == "EMAIL":
        return _mask_email(text)
    if pii_type == "PERSON_NAME":
        return _mask_person_name(text)
    if pii_type == "BANK_CARD":
        return _mask_bank_card(text)
    if pii_type == "ADDRESS":
        return _mask_address(text)
    return MASKED_SECRET


# ---------------------------------------------------------------------------
# JSON 安全归一
# ---------------------------------------------------------------------------
def _json_safe_value(
    value: Any,
    *,
    depth: int = 0,
    max_length: int = MAX_SAMPLE_VALUE_LENGTH,
) -> Any:
    """把样本值归一为可安全写入 JSONB 的标量/结构，并做长度截断。"""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value if len(value) <= max_length else f"{value[: max_length - 3]}..."
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<binary:{len(bytes(value))} bytes>"
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, UUID):
        return str(value)
    if depth >= MAX_NESTED_DEPTH:
        return "<nested>"
    if isinstance(value, Mapping):
        return {
            str(key): _json_safe_value(item, depth=depth + 1, max_length=max_length)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe_value(item, depth=depth + 1, max_length=max_length) for item in value]
    text = str(value)
    return text if len(text) <= max_length else f"{text[: max_length - 3]}..."


def infer_sensitivity_from_pii_types(
    pii_columns: Sequence[PiiColumnInfo],
) -> SensitivityLevelEnum:
    """按 PII 类型推导整表敏感分级（取最高等级）。"""
    sensitivity = SensitivityLevelEnum.L2_INTERNAL
    for column in pii_columns:
        candidate = (
            column.sensitivity_level
            or PII_TYPE_SENSITIVITY.get(column.pii_type)
            or SensitivityLevelEnum.L2_INTERNAL
        )
        if _SENSITIVITY_RANK[candidate] > _SENSITIVITY_RANK[sensitivity]:
            sensitivity = candidate
    return sensitivity


# ---------------------------------------------------------------------------
# 对外引擎
# ---------------------------------------------------------------------------
class DataMasker:
    """PII 识别 + 脱敏 + 整表分级引擎（无状态、可在并发协程间共享）。"""

    def __init__(
        self,
        *,
        max_value_length: int = MAX_SAMPLE_VALUE_LENGTH,
        value_detection_ratio: float = VALUE_DETECTION_RATIO,
    ) -> None:
        if not isinstance(max_value_length, int) or max_value_length < 16:
            raise ValueError("max_value_length 必须为 >=16 的整数")
        if not 0 < value_detection_ratio <= 1:
            raise ValueError("value_detection_ratio 必须位于 (0, 1]")
        self._max_value_length = max_value_length
        # 允许实例级阈值；默认与模块常量一致。
        self._value_detection_ratio = value_detection_ratio

    @property
    def max_value_length(self) -> int:
        return self._max_value_length

    # -------------------------------------------------------------- detection
    def detect_pii_columns(
        self,
        columns: Sequence[ColumnMeta],
        samples: Sequence[Mapping[str, Any]] = (),
    ) -> list[PiiColumnInfo]:
        """对给定表的列做字段名 + 样本值双重 PII 识别。"""
        detected: list[PiiColumnInfo] = []
        for column in columns:
            values = [row.get(column.name) for row in samples]
            semantic = _detect_semantic_hint(column.name)
            value_type = _detect_sample_pii_type(
                values,
                threshold=self._value_detection_ratio,
            )

            if semantic is not None:
                pii_type, sensitivity = semantic
                if pii_type == "PERSON_NAME":
                    method: PiiDetectionMethod = self._person_name_method(
                        values,
                        value_type,
                    )
                elif value_type == pii_type:
                    method = "BOTH"
                else:
                    method = "COLUMN_NAME_SEMANTIC"
                detected.append(
                    PiiColumnInfo(
                        column_name=column.name,
                        pii_type=pii_type,
                        detection_method=method,
                        sensitivity_level=sensitivity,
                    )
                )
                continue

            if value_type is None:
                continue

            detected.append(
                PiiColumnInfo(
                    column_name=column.name,
                    pii_type=value_type,
                    detection_method="VALUE_REGEX",
                    sensitivity_level=PII_TYPE_SENSITIVITY[value_type],
                )
            )
        return detected

    def _person_name_method(
        self,
        values: Sequence[Any],
        value_type: PiiType | None,
    ) -> PiiDetectionMethod:
        if value_type == "PERSON_NAME":
            return "BOTH"
        non_null = [value for value in values if value is not None]
        if not non_null:
            return "COLUMN_NAME_SEMANTIC"
        name_hits = sum(1 for value in non_null if _looks_like_cjk_name(value))
        if name_hits / len(non_null) >= self._value_detection_ratio:
            return "BOTH"
        return "COLUMN_NAME_SEMANTIC"

    def detect_table_sensitivity(
        self,
        columns: Sequence[ColumnMeta],
        samples: Sequence[Mapping[str, Any]] = (),
    ) -> SensitivityLevelEnum:
        """直接对表做识别并返回整表分级（便捷方法）。"""
        return self.infer_table_sensitivity(self.detect_pii_columns(columns, samples))

    def infer_table_sensitivity(
        self,
        pii_columns: Sequence[PiiColumnInfo],
    ) -> SensitivityLevelEnum:
        """按已识别的 PII 列推导整表分级。"""
        return infer_sensitivity_from_pii_types(pii_columns)

    # ---------------------------------------------------------------- masking
    def mask_value(self, pii_type: PiiType, value: Any) -> str | None:
        """按 PII 类型脱敏单个值。"""
        return mask_value_for_pii_type(pii_type, value)

    def mask_rows(
        self,
        rows: Sequence[Mapping[str, Any]],
        *,
        columns: Sequence[ColumnMeta] | None = None,
        pii_columns: Sequence[PiiColumnInfo] | None = None,
        drop_credential_columns: bool = True,
    ) -> list[dict[str, Any]]:
        """返回脱敏后的样本行（不修改入参，只输出可 JSONB 安全存储的副本）。

        ``drop_credential_columns=True``（默认）时，识别为 ``CREDENTIAL`` 的列
        **整列从样本中移除**：即便未来打码逻辑出现回归，密码 / Token 也不会以
        任何形式进入 ``metadata_profiles``。字段本身仍会记录在
        ``detected_pii_columns`` 中供前端告警。
        """
        normalized_rows = [dict(row) for row in rows]

        if pii_columns is None:
            if columns is None:
                ordered_names: list[str] = []
                for row in normalized_rows:
                    for key in row:
                        if key not in ordered_names:
                            ordered_names.append(key)
                columns = [ColumnMeta(name=name, data_type="TEXT") for name in ordered_names]
            pii_columns = self.detect_pii_columns(columns, normalized_rows)

        pii_type_by_column = {column.column_name: column.pii_type for column in pii_columns}
        credential_columns = {
            name for name, pii_type in pii_type_by_column.items() if pii_type == "CREDENTIAL"
        }

        masked_rows: list[dict[str, Any]] = []
        for row in normalized_rows:
            masked_row: dict[str, Any] = {}
            for key, value in row.items():
                if drop_credential_columns and key in credential_columns:
                    continue
                pii_type = pii_type_by_column.get(key)
                if pii_type is not None:
                    masked_row[key] = self.mask_value(pii_type, value)
                else:
                    masked_row[key] = _json_safe_value(
                        value,
                        max_length=self._max_value_length,
                    )
            masked_rows.append(masked_row)
        return masked_rows

    def sanitize_payload(self, payload: Any) -> Any:
        """对任意结构化 payload 做 JSONB 安全归一（不识别 PII）。"""
        return _json_safe_value(payload, max_length=self._max_value_length)

    def mask_profile_samples(
        self,
        columns: Sequence[ColumnMeta],
        samples: Sequence[Mapping[str, Any]],
    ) -> tuple[list[ColumnMeta], list[PiiColumnInfo], list[dict[str, Any]]]:
        """统一执行列名脱敏、PII 列识别、样本打码与零星内联 PII 兜底清洗。"""
        clean_columns, clean_samples = sanitize_columns_and_samples(columns, samples)
        pii_columns = self.detect_pii_columns(clean_columns, clean_samples)
        masked = scrub_masked_samples(
            self.mask_rows(clean_samples, columns=clean_columns, pii_columns=pii_columns)
        )
        return clean_columns, pii_columns, masked


def sanitize_text_for_pii(text: str) -> str:
    """对单段文本中的直出 PII 与凭据赋值进行确定性脱敏。"""
    if not text:
        return text
    direct_type = detect_pii_type_from_value(text)
    if direct_type is not None:
        return mask_value_for_pii_type(direct_type, text) or MASKED_SECRET

    sanitized = _INLINE_CREDENTIAL_PATTERN.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{MASKED_SECRET}",
        text,
    )
    sanitized = _INLINE_EMAIL_PATTERN.sub(
        lambda match: mask_value_for_pii_type("EMAIL", match.group(0)) or MASKED_SECRET,
        sanitized,
    )
    sanitized = _INLINE_ID_CARD_PATTERN.sub(
        lambda match: mask_value_for_pii_type("ID_CARD", match.group(0)) or MASKED_SECRET,
        sanitized,
    )
    sanitized = _INLINE_PHONE_PATTERN.sub(
        lambda match: mask_value_for_pii_type("PHONE", match.group(0)) or MASKED_SECRET,
        sanitized,
    )
    sanitized = _INLINE_BANK_CARD_PATTERN.sub(
        lambda match: (
            mask_value_for_pii_type("BANK_CARD", match.group(0)) or MASKED_SECRET
            if detect_pii_type_from_value(match.group(0)) == "BANK_CARD"
            else match.group(0)
        ),
        sanitized,
    )
    return sanitized


def sanitize_header_names(raw_names: Sequence[str]) -> list[str]:
    """脱敏并规范化文件列名，杜绝首行 PII 借 ColumnMeta.name 泄露。"""
    used: set[str] = set()
    result: list[str] = []
    for index, raw in enumerate(raw_names):
        cleaned = sanitize_text_for_pii(str(raw)).strip() or f"column_{index + 1}"
        cleaned = cleaned[:255]
        candidate = cleaned
        if candidate in used:
            suffix = f"_{index + 1}"
            candidate = f"{cleaned[: 255 - len(suffix)]}{suffix}"
        used.add(candidate)
        result.append(candidate)
    return result


def sanitize_columns_and_samples(
    columns: Sequence[ColumnMeta],
    samples: Sequence[Mapping[str, Any]],
) -> tuple[list[ColumnMeta], list[dict[str, Any]]]:
    """同步脱敏列名集合与样本字典键名，保持列契约一致。"""
    col_list = list(columns)
    sample_list = [dict(row) for row in samples]
    if not col_list:
        return col_list, sample_list
    sanitized_names = sanitize_header_names([column.name for column in col_list])
    rename_map = {
        column.name: sanitized_names[index] for index, column in enumerate(col_list)
    }
    updated_columns = [
        column.model_copy(update={"name": rename_map[column.name]}) for column in col_list
    ]
    updated_samples = [
        {
            rename_map.get(str(key), sanitize_text_for_pii(str(key))[:255] or "column"): value
            for key, value in row.items()
        }
        for row in sample_list
    ]
    return updated_columns, updated_samples


def _scrub_sample_value(value: Any) -> Any:
    """对样本值做最终兜底脱敏，防止低于列级阈值的零星 PII 原文漏出。"""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Mapping):
        return {
            (sanitize_text_for_pii(str(k)) if isinstance(k, str) else str(k)): _scrub_sample_value(
                v
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_scrub_sample_value(item) for item in value]
    direct_type = detect_pii_type_from_value(value)
    if direct_type is not None:
        return mask_value_for_pii_type(direct_type, value)
    if isinstance(value, str):
        return sanitize_text_for_pii(value)
    return value


def scrub_masked_samples(masked_samples: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """对已脱敏样本行做内联 PII 兜底清洗。"""
    return [
        {str(key): _scrub_sample_value(value) for key, value in row.items()}
        for row in masked_samples
    ]


def sanitize_error_message(error: BaseException, password: str = "") -> str:
    """把异常信息压成单行、去凭据、限长的可展示文本。"""
    message = str(error).strip() or error.__class__.__name__
    if password:
        message = message.replace(password, MASKED_SECRET)
    message = _SECRET_ASSIGNMENT_PATTERN.sub(
        lambda match: f"{match.group(1)}={MASKED_SECRET}",
        message,
    )
    return " ".join(message.split())[:300]
