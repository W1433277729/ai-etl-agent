"""异步只读根因诊断专家（RCA Specialist Sub-Agent）。

遵循 ``docs/etl优化.md`` 的 Workflow-First 与凭据/PII 红线：

1. **只读且脱敏输入**：仅消费已落库的脱敏 ``RootCauseDiagnosis`` 与
   ``PipelineVersion.etl_plan_json`` 最小结构投影，严禁直连业务库或读取未脱敏原始表；
2. **输入/输出双层脱敏**：进入 Prompt 前二次擦除凭据、``secret_uri``、连接串与常见 PII
   （手机号/邮箱/身份证）；LLM 返回后先做 Pydantic 强校验与 SQL/HOCON 安全检查，再做
   凭据正则二次脱敏；
3. **静默降级**：任何 LLM 超时、网络异常或输出格式非法均不破坏原有确定性诊断，仅将
   ``ai_analysis_status`` 置为 ``"FAILED"`` 并保留原 ``summary_zh`` 与
   ``remediation_suggestions``。
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final, Literal

import sqlglot
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.langgraph_agent.llm_provider import StructuredLlmClient
from app.services.metadata_explorer.masker import (
    DataMasker,
    detect_pii_type_from_column_name,
    detect_pii_type_from_value,
    mask_value_for_pii_type,
)
from app.supervision.root_cause_diagnoser import (
    DEFAULT_SAMPLE_LIMIT,
    RootCauseDiagnosis,
)

__all__ = [
    "DEFAULT_RCA_TIMEOUT_SECONDS",
    "FieldMappingPatchItem",
    "QualityRulePatchItem",
    "RcaDiagnosisSpecialist",
    "RcaLlmOutput",
    "SuggestedEtlPlanPatch",
    "mark_rca_failed",
    "redact_sensitive_text",
    "sanitize_rca_payload",
]

#: 异步 RCA 专家单次调用超时上限（秒），避免长阻塞 AI 队列。
DEFAULT_RCA_TIMEOUT_SECONDS: Final[float] = 15.0

_MASKER: Final[DataMasker] = DataMasker()

_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RELATION_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,2}$"
)
_CAST_TYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z][A-Za-z0-9_ ]*(\(\s*\d{1,4}(\s*,\s*\d{1,4})?\s*\))?$"
)
_RULE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}$")
_ERROR_CODE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")

_SENSITIVE_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(password|passwd|pwd|raw_secret|secret_uri|secret|token|api[_-]?key|"
    r"private[_-]?key|access[_-]?key|credential|connection_string|jdbc_url|dsn)"
)
_SECRET_URI_RE: Final[re.Pattern[str]] = re.compile(r"secret://[^\s\"'`,;)}\]]+", re.IGNORECASE)
_PLAINTEXT_SECRET_ASSIGN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\b"
    r"\s*[=:]\s*(?![\"']?\$\{SECRET_)(\"[^\"\n]*\"|'[^'\n]*'|[^\s,;}\"'{\n]+)"
)
_DSN_CREDENTIAL_RE: Final[re.Pattern[str]] = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^:@/\s]+):([^@/\s]+)@"
)
_BEARER_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")
_LONG_HEX_RE: Final[re.Pattern[str]] = re.compile(r"\b[0-9a-fA-F]{64,}\b")

_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-z_])(?:\+?86[- ]?)?1[3-9]\d{9}(?![0-9A-Za-z_])"
)
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
_ID_CARD_18_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-f\-])\d{17}[\dXx](?![0-9A-Za-f\-])"
)
_ID_CARD_15_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-f\-])\d{15}(?![0-9A-Za-f\-])"
)

_HOCON_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?is)\b(?:env|source|transform|sink)\s*\{"
)
_FORBIDDEN_SQL_KEYWORD_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:drop|truncate|alter|grant|revoke|create|insert|update|delete|merge|exec|call)\b"
)

_RCA_SYSTEM_PROMPT: Final[str] = (
    "你是数据集成平台的质量与故障根因诊断专家（只读模式）。\n"
    "输入仅为已脱敏的错误统计、脱敏样本以及精简后的 EtlPlan 结构摘要。\n"
    "请基于真实错误码分布与字段映射关系给出：\n"
    "1. summary_zh：简明中文根因深度分析（不超过 600 字，禁止编造未提供的数字）；\n"
    "2. remediation_suggestions：可执行的中文整改建议列表（最多 5 条）；\n"
    "3. suggested_etl_plan_patch：仅包含 field_mappings_patch、quality_rules_patch、"
    "rationale_zh 三个字段的结构化修复草案。\n"
    "安全禁止项：严禁输出任何连接串、密码、secret_uri、HOCON 配置块或 DDL/DML 语句。"
)


def redact_sensitive_text(text: str) -> str:
    """对文本执行凭据、secret_uri、连接串及常见明文 PII 脱敏。"""
    sanitized = _SECRET_URI_RE.sub("<redacted-secret-uri>", text)
    sanitized = _DSN_CREDENTIAL_RE.sub(r"\1***:***@", sanitized)
    sanitized = _PLAINTEXT_SECRET_ASSIGN_RE.sub(r"\1=***", sanitized)
    sanitized = _BEARER_RE.sub("Bearer <redacted>", sanitized)
    sanitized = _LONG_HEX_RE.sub("<redacted-hex>", sanitized)
    sanitized = _EMAIL_RE.sub("<masked-email>", sanitized)
    sanitized = _PHONE_RE.sub("<masked-phone>", sanitized)
    sanitized = _ID_CARD_18_RE.sub("<masked-id-card>", sanitized)
    sanitized = _ID_CARD_15_RE.sub("<masked-id-card>", sanitized)
    return sanitized


def _mask_sample_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """对样本行做字段语义 + 值正则双重兜底脱敏，防止未脱敏 PII 流入 Prompt。"""
    masked: dict[str, Any] = {}
    for raw_key, raw_value in record.items():
        key = str(raw_key)
        if _SENSITIVE_KEY_RE.search(key):
            masked[key] = "<redacted>"
            continue
        pii_type = detect_pii_type_from_column_name(key)
        if pii_type is not None:
            masked[key] = mask_value_for_pii_type(pii_type, raw_value)
            continue
        if isinstance(raw_value, str):
            detected = detect_pii_type_from_value(raw_value)
            if detected is not None:
                masked[key] = mask_value_for_pii_type(detected, raw_value)
                continue
            masked[key] = redact_sensitive_text(raw_value)
        elif isinstance(raw_value, Mapping):
            masked[key] = _mask_sample_record(raw_value)
        else:
            masked[key] = raw_value
    return _MASKER.sanitize_payload(masked)


def sanitize_rca_payload(value: Any, *, _depth: int = 0) -> Any:
    """递归脱敏任意 JSON 载荷（删除敏感键并擦除凭据/PII 文本）。"""
    if _depth > 8:
        return "<truncated>"
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if _SENSITIVE_KEY_RE.search(key):
                continue
            cleaned[key] = sanitize_rca_payload(item, _depth=_depth + 1)
        return cleaned
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [sanitize_rca_payload(item, _depth=_depth + 1) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_sensitive_text(str(value))


def _assert_safe_sql_fragment(fragment: str, *, kind: Literal["expression", "predicate"]) -> str:
    """校验建议补丁中的 SQL 片段不包含 HOCON、多语句或 DDL/DML。"""
    stripped = fragment.strip()
    if not stripped:
        raise ValueError("SQL 片段不得为空白")
    if ";" in stripped:
        raise ValueError("SQL 片段不得包含分号")
    if _HOCON_BLOCK_RE.search(stripped):
        raise ValueError("建议补丁中禁止包含 HOCON 配置块")
    if _FORBIDDEN_SQL_KEYWORD_RE.search(stripped):
        raise ValueError("建议补丁中禁止包含 DDL/DML 关键字")
    probe_sql = (
        f"SELECT {stripped} FROM __rca_probe"  # noqa: S608 - 仅静态 AST 解析，绝不执行
        if kind == "expression"
        else f"SELECT 1 FROM __rca_probe WHERE {stripped}"  # noqa: S608
    )
    try:
        parsed = sqlglot.parse(probe_sql)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"SQL 片段语法不合法：{type(exc).__name__}") from exc
    if len(parsed) != 1 or parsed[0] is None:
        raise ValueError("SQL 片段必须是单一合法表达式或谓词")
    return redact_sensitive_text(stripped)


class FieldMappingPatchItem(BaseModel):
    """``suggested_etl_plan_patch.field_mappings_patch`` 的受控补丁项。"""

    model_config = ConfigDict(extra="forbid")

    target_column: str = Field(min_length=1, max_length=128)
    source_table: str | None = Field(default=None, max_length=255)
    source_column: str | None = Field(default=None, max_length=128)
    cast_to: str | None = Field(default=None, max_length=64)
    expression: str | None = Field(default=None, max_length=2000)
    pii_transform: (
        Literal["NONE", "MASK_PHONE", "MASK_ID_CARD", "MASK_EMAIL", "MASK_NAME"] | None
    ) = None
    json_value_kind: Literal["STRING", "NUMBER", "BOOLEAN"] | None = None

    @field_validator("target_column", "source_column")
    @classmethod
    def _validate_identifier(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _IDENTIFIER_RE.fullmatch(stripped):
            raise ValueError(f"非法列名标识符：{value!r}")
        return stripped

    @field_validator("source_table")
    @classmethod
    def _validate_relation(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _RELATION_RE.fullmatch(stripped):
            raise ValueError(f"非法表名：{value!r}")
        return stripped

    @field_validator("cast_to")
    @classmethod
    def _validate_cast_to(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _CAST_TYPE_RE.fullmatch(stripped):
            raise ValueError(f"非法 cast_to 类型：{value!r}")
        return stripped

    @field_validator("expression")
    @classmethod
    def _validate_expression(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _assert_safe_sql_fragment(value, kind="expression")


class QualityRulePatchItem(BaseModel):
    """``suggested_etl_plan_patch.quality_rules_patch`` 的受控补丁项。"""

    model_config = ConfigDict(extra="forbid")

    rule_id: str | None = Field(default=None, max_length=64)
    column: str = Field(min_length=1, max_length=128)
    sql_predicate: str = Field(min_length=1, max_length=2000)
    error_code: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=1024)

    @field_validator("column")
    @classmethod
    def _validate_column(cls, value: str) -> str:
        stripped = value.strip()
        if not _IDENTIFIER_RE.fullmatch(stripped):
            raise ValueError(f"非法列名：{value!r}")
        return stripped

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not _RULE_ID_RE.fullmatch(stripped):
            raise ValueError(f"非法 rule_id：{value!r}")
        return stripped

    @field_validator("error_code")
    @classmethod
    def _validate_error_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip().upper()
        if not _ERROR_CODE_RE.fullmatch(stripped):
            raise ValueError(f"非法 error_code：{value!r}")
        return stripped

    @field_validator("sql_predicate")
    @classmethod
    def _validate_predicate(cls, value: str) -> str:
        return _assert_safe_sql_fragment(value, kind="predicate")

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = redact_sensitive_text(value.strip())
        return stripped or None


class SuggestedEtlPlanPatch(BaseModel):
    """对外透传的受控修复草案（仅允许 3 个字段，不含凭据与 HOCON）。"""

    model_config = ConfigDict(extra="forbid")

    field_mappings_patch: list[FieldMappingPatchItem] = Field(default_factory=list, max_length=32)
    quality_rules_patch: list[QualityRulePatchItem] = Field(default_factory=list, max_length=16)
    rationale_zh: str = Field(min_length=1, max_length=2000)

    @field_validator("rationale_zh")
    @classmethod
    def _sanitize_rationale(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("rationale_zh 不得为空")
        if _HOCON_BLOCK_RE.search(stripped):
            raise ValueError("rationale_zh 禁止包含 HOCON 配置块")
        return redact_sensitive_text(stripped)


class RcaLlmOutput(BaseModel):
    """RCA Specialist LLM 返回的严格结构化契约。"""

    model_config = ConfigDict(extra="forbid")

    summary_zh: str = Field(min_length=1, max_length=2000)
    remediation_suggestions: list[str] = Field(default_factory=list, max_length=8)
    suggested_etl_plan_patch: SuggestedEtlPlanPatch

    @field_validator("summary_zh")
    @classmethod
    def _sanitize_summary(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("summary_zh 不得为空")
        if _HOCON_BLOCK_RE.search(stripped):
            raise ValueError("summary_zh 禁止包含 HOCON 配置块")
        return redact_sensitive_text(stripped)

    @field_validator("remediation_suggestions")
    @classmethod
    def _sanitize_suggestions(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = redact_sensitive_text(str(item).strip())
            if not text or text in cleaned:
                continue
            cleaned.append(text[:512])
        return cleaned


def mark_rca_failed(diagnosis: RootCauseDiagnosis) -> RootCauseDiagnosis:
    """静默降级：保留原确定性 ``summary_zh`` 与 ``remediation_suggestions``。"""
    return diagnosis.model_copy(
        update={
            "ai_enhanced": False,
            "ai_analysis_status": "FAILED",
            "suggested_etl_plan_patch": None,
        }
    )


class RcaDiagnosisSpecialist:
    """只读异步根因诊断专家。"""

    def __init__(
        self,
        llm_client: StructuredLlmClient | None,
        *,
        timeout_seconds: float = DEFAULT_RCA_TIMEOUT_SECONDS,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds 必须大于 0")
        self._llm_client = llm_client
        self._timeout_seconds = float(timeout_seconds)

    @staticmethod
    def build_input_payload(
        diagnosis: RootCauseDiagnosis,
        *,
        etl_plan_json: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """构造传给 LLM 的只读最小脱敏载荷（严禁含凭据与未脱敏 PII）。"""
        masked_samples: list[dict[str, Any]] = []
        for raw_sample in diagnosis.sample_corrupted_values_masked[:DEFAULT_SAMPLE_LIMIT]:
            if not isinstance(raw_sample, Mapping):
                continue
            sample_item: dict[str, Any] = {}
            for key in ("error_code", "rule_expr", "captured_at"):
                if key in raw_sample and raw_sample[key] is not None:
                    sample_item[key] = sanitize_rca_payload(raw_sample[key])
            record = raw_sample.get("record")
            if isinstance(record, Mapping):
                sample_item["record"] = _mask_sample_record(record)
            masked_samples.append(sample_item)

        payload: dict[str, Any] = {
            "diagnosis": {
                "breach_type": diagnosis.breach_type,
                "summary_zh": redact_sensitive_text(diagnosis.summary_zh),
                "dominant_error_code": diagnosis.dominant_error_code,
                "rejection_rate_actual": diagnosis.rejection_rate_actual,
                "threshold_limit": diagnosis.threshold_limit,
                "violated_column": diagnosis.violated_column,
                "error_code_distribution": dict(diagnosis.error_code_distribution),
                "total_error_rows": diagnosis.total_error_rows,
                "total_read_rows": diagnosis.total_read_rows,
                "error_table": diagnosis.error_table,
                "engine_error": (
                    redact_sensitive_text(diagnosis.engine_error)
                    if diagnosis.engine_error
                    else None
                ),
                "sample_corrupted_values_masked": masked_samples,
            },
            "etl_plan_summary": _project_etl_plan_summary(etl_plan_json),
        }
        return sanitize_rca_payload(payload)

    async def enrich(
        self,
        diagnosis: RootCauseDiagnosis,
        *,
        etl_plan_json: Mapping[str, Any] | None = None,
    ) -> RootCauseDiagnosis:
        """调用 LLM 深度归因并生成修复草案；调用前/后均执行脱敏与强校验。"""
        if self._llm_client is None:
            return diagnosis

        input_payload = self.build_input_payload(diagnosis, etl_plan_json=etl_plan_json)
        user_prompt = json.dumps(input_payload, ensure_ascii=False, sort_keys=True)
        raw_output = await asyncio.wait_for(
            self._llm_client.complete_json(
                system_prompt=_RCA_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                schema=RcaLlmOutput.model_json_schema(),
            ),
            timeout=self._timeout_seconds,
        )
        validated = RcaLlmOutput.model_validate(raw_output)
        sanitized_patch = sanitize_rca_payload(
            {
                "field_mappings_patch": [
                    item.model_dump(mode="json", exclude_none=True)
                    for item in validated.suggested_etl_plan_patch.field_mappings_patch
                ],
                "quality_rules_patch": [
                    item.model_dump(mode="json", exclude_none=True)
                    for item in validated.suggested_etl_plan_patch.quality_rules_patch
                ],
                "rationale_zh": validated.suggested_etl_plan_patch.rationale_zh,
            }
        )
        # 确保二级脱敏后仍满足三键结构约定。
        patch_model = SuggestedEtlPlanPatch.model_validate(sanitized_patch)
        final_patch = {
            "field_mappings_patch": [
                item.model_dump(mode="json", exclude_none=True)
                for item in patch_model.field_mappings_patch
            ],
            "quality_rules_patch": [
                item.model_dump(mode="json", exclude_none=True)
                for item in patch_model.quality_rules_patch
            ],
            "rationale_zh": patch_model.rationale_zh,
        }

        ai_summary = redact_sensitive_text(validated.summary_zh)
        if ai_summary and ai_summary not in diagnosis.summary_zh:
            combined = f"{diagnosis.summary_zh}\n[AI 深度归因] {ai_summary}"
            merged_summary = combined[:4096]
        else:
            merged_summary = diagnosis.summary_zh

        merged_suggestions: list[str] = list(diagnosis.remediation_suggestions)
        for item in validated.remediation_suggestions:
            cleaned_item = redact_sensitive_text(item)
            if cleaned_item and cleaned_item not in merged_suggestions:
                merged_suggestions.append(cleaned_item)
            if len(merged_suggestions) >= 16:
                break

        return diagnosis.model_copy(
            update={
                "summary_zh": merged_summary,
                "remediation_suggestions": merged_suggestions[:16],
                "ai_enhanced": True,
                "ai_analysis_status": "COMPLETED",
                "suggested_etl_plan_patch": final_patch,
            }
        )


def _project_etl_plan_summary(etl_plan_json: Mapping[str, Any] | None) -> dict[str, Any]:
    """从 ``etl_plan_json`` 仅提取安全结构摘要（绝不读取 HOCON 或连接凭据）。"""
    if not isinstance(etl_plan_json, Mapping):
        return {}

    field_mappings: list[dict[str, Any]] = []
    raw_mappings = etl_plan_json.get("field_mappings")
    if isinstance(raw_mappings, Sequence) and not isinstance(raw_mappings, (str, bytes)):
        for item in raw_mappings[:64]:
            if not isinstance(item, Mapping):
                continue
            field_mappings.append(
                {
                    key: item.get(key)
                    for key in (
                        "source_table",
                        "source_column",
                        "target_column",
                        "cast_to",
                        "expression",
                        "pii_transform",
                        "json_value_kind",
                    )
                    if item.get(key) is not None
                }
            )

    join_conditions: list[dict[str, Any]] = []
    raw_joins = etl_plan_json.get("join_conditions")
    if isinstance(raw_joins, Sequence) and not isinstance(raw_joins, (str, bytes)):
        for item in raw_joins[:16]:
            if not isinstance(item, Mapping):
                continue
            join_conditions.append(
                {
                    key: item.get(key)
                    for key in (
                        "left_table",
                        "left_column",
                        "right_table",
                        "right_column",
                        "join_type",
                    )
                    if item.get(key) is not None
                }
            )

    dedup_raw = etl_plan_json.get("dedup_strategy")
    dedup_summary = (
        {
            key: dedup_raw.get(key)
            for key in ("partition_keys", "order_by_column", "order_direction")
            if dedup_raw.get(key) is not None
        }
        if isinstance(dedup_raw, Mapping)
        else None
    )

    return sanitize_rca_payload(
        {
            "source_tables": list(etl_plan_json.get("source_tables") or []),
            "target_table": etl_plan_json.get("target_table"),
            "error_table": etl_plan_json.get("error_table"),
            "primary_keys": list(etl_plan_json.get("primary_keys") or []),
            "write_mode": etl_plan_json.get("write_mode"),
            "join_conditions": join_conditions,
            "dedup_strategy": dedup_summary,
            "field_mappings": field_mappings,
        }
    )
