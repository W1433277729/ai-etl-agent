"""可解释根因诊断服务（Root Cause Diagnosis）。

当运行被 :class:`~app.supervision.monitor.RuntimeSupervisor` 硬中断、或数据面引擎异常
中止时，本服务查询错误分流表 ``{target_table}_err`` 的真实错误码分布与违规样本，
生成结构化 :class:`RootCauseDiagnosis`（直接写入
``execution_runs.root_cause_diagnosis_json`` 并在前端渲染）。

安全约束（``Agent.md`` 红线第 2 条）：

- 违规样本必须经 PII 识别 + 不可逆脱敏后才能进入报告（手机号、邮箱、身份证、
  姓名、银行卡、凭据等）；
- 引擎异常栈会做凭据模式脱敏与长度截断，绝不把明文口令写进诊断 JSON；
- 错误码分布来自数据库 ``GROUP BY`` 真实聚合，不做任何硬编码或估算。

诊断器只读错误分流表，不写业务表，也不执行原子 Swap。
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.etl_plan import QualityContract, QualityRule, RuntimeSupervisionContract
from app.services.metadata_explorer.masker import (
    DataMasker,
    detect_pii_type_from_column_name,
    detect_pii_type_from_value,
    mask_value_for_pii_type,
)
from app.supervision.monitor import BreachType, BudgetBreach, HardAbortSignal
from app.worker.seatunnel_client import (
    CAPTURED_AT_COLUMN,
    ERROR_CODE_COLUMN,
    RAW_RECORD_COLUMN,
    RULE_EXPR_COLUMN,
    BatchMetricsSnapshot,
    StreamingSqlConnection,
    quote_relation,
)

__all__ = [
    "DEFAULT_SAMPLE_LIMIT",
    "ENGINE_ERROR_BREACH_TYPE",
    "MAX_ENGINE_ERROR_LENGTH",
    "RootCauseDiagnoser",
    "RootCauseDiagnosis",
]

logger = logging.getLogger(__name__)

#: 报告中最多的脱敏违规样本数。
DEFAULT_SAMPLE_LIMIT: Final[int] = 5
#: 引擎异常信息最长保留字符数。
MAX_ENGINE_ERROR_LENGTH: Final[int] = 2000
#: 非监督违约（数据面引擎异常）的违约类型标识。
ENGINE_ERROR_BREACH_TYPE: Final[str] = "ENGINE_ERROR"

_MASKER: Final[DataMasker] = DataMasker()
_SECRET_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\b\s*[=:]\s*[^\s,;]+"
)
_LONG_HEX_PATTERN: Final[re.Pattern[str]] = re.compile(r"\b[0-9a-fA-F]{64,}\b")


class RootCauseDiagnosis(BaseModel):
    """结构化、可直接 JSONB 落库的根因诊断报告。"""

    model_config = ConfigDict(extra="forbid")

    breach_type: str = Field(min_length=1, max_length=128)
    summary_zh: str = Field(min_length=1, max_length=4096)
    dominant_error_code: str | None = Field(default=None, max_length=128)
    rejection_rate_actual: float | None = Field(default=None, ge=0.0, le=1.0)
    threshold_limit: float = Field(ge=0.0)
    violated_column: str | None = Field(default=None, max_length=128)
    sample_corrupted_values_masked: list[dict[str, Any]] = Field(default_factory=list)
    remediation_suggestions: list[str] = Field(default_factory=list, max_length=16)
    error_code_distribution: dict[str, int] = Field(default_factory=dict)
    total_error_rows: int = Field(default=0, ge=0)
    total_read_rows: int | None = Field(default=None, ge=0)
    engine_error: str | None = Field(default=None, max_length=MAX_ENGINE_ERROR_LENGTH)
    error_table: str = Field(min_length=1, max_length=255)
    pii_masked: bool = True
    generated_at: datetime
    ai_enhanced: bool = False
    ai_analysis_status: Literal["SKIPPED", "PENDING", "COMPLETED", "FAILED"] = "SKIPPED"
    suggested_etl_plan_patch: dict[str, Any] | None = None

    def to_json_dict(self) -> dict[str, Any]:
        """返回 JSON 安全字典（供 ``execution_runs.root_cause_diagnosis_json``）。"""
        return self.model_dump(mode="json")


class RootCauseDiagnoser:
    """基于错误分流表真实聚合的可解释诊断器。"""

    def __init__(
        self,
        *,
        error_connection: StreamingSqlConnection,
        quality_contract: QualityContract,
        supervision_contract: RuntimeSupervisionContract,
        masker: DataMasker | None = None,
    ) -> None:
        if not isinstance(quality_contract, QualityContract):
            raise TypeError("quality_contract 必须是 QualityContract 实例")
        if not isinstance(supervision_contract, RuntimeSupervisionContract):
            raise TypeError("supervision_contract 必须是 RuntimeSupervisionContract 实例")
        self._connection = error_connection
        self._quality = quality_contract
        self._supervision = supervision_contract
        self._masker = masker or _MASKER

    async def diagnose(
        self,
        *,
        target_table: str,
        breach: BudgetBreach | HardAbortSignal | None = None,
        metrics: BatchMetricsSnapshot | None = None,
        engine_error: str | None = None,
        error_table: str | None = None,
        sample_limit: int = DEFAULT_SAMPLE_LIMIT,
    ) -> RootCauseDiagnosis:
        """查询错误分流表并生成根因诊断。

        ``target_table`` 用于按约定推导错误表 ``{target_table}_err``；也可显式传入
        ``error_table`` 覆盖。必须至少提供 ``breach`` 或 ``engine_error`` 之一——
        诊断器绝不凭空编造一次故障。
        """
        resolved_breach = _as_breach(breach)
        if resolved_breach is None and not engine_error:
            raise ValueError("必须提供 breach 或 engine_error，禁止生成空诊断")
        if sample_limit < 0:
            raise ValueError("sample_limit 不得为负数")
        table = error_table or f"{target_table}_err"

        distribution: dict[str, int] = {}
        total_error_rows = 0
        samples: list[dict[str, Any]] = []
        table_exists = await self._connection.table_exists(table)
        if table_exists:
            distribution = await self._error_code_distribution(table)
            total_error_rows = await self._count_error_rows(table)
            dominant = _dominant_error_code(distribution)
            if sample_limit:
                samples = await self._masked_samples(
                    table,
                    error_code=dominant,
                    limit=sample_limit,
                )

        dominant_error_code = _dominant_error_code(distribution)
        violated_column = self._resolve_violated_column(
            dominant_error_code,
            samples=samples,
        )
        breach_type, threshold_limit = self._resolve_breach_context(resolved_breach)
        rejection_rate = _resolve_rejection_rate(
            resolved_breach,
            metrics,
        )
        total_read_rows = metrics.read_rows if metrics is not None else None
        sanitized_engine_error = _redact_engine_error(engine_error)

        summary = self._build_summary(
            breach_type=breach_type,
            breach=resolved_breach,
            distribution=distribution,
            dominant_error_code=dominant_error_code,
            total_error_rows=total_error_rows,
            rejection_rate=rejection_rate,
            threshold_limit=threshold_limit,
            violated_column=violated_column,
            engine_error=sanitized_engine_error,
        )
        suggestions = self._build_suggestions(
            breach_type=breach_type,
            breach=resolved_breach,
            dominant_error_code=dominant_error_code,
            violated_column=violated_column,
            rejection_rate=rejection_rate,
            threshold_limit=threshold_limit,
        )
        return RootCauseDiagnosis(
            breach_type=breach_type,
            summary_zh=summary,
            dominant_error_code=dominant_error_code,
            rejection_rate_actual=rejection_rate,
            threshold_limit=threshold_limit,
            violated_column=violated_column,
            sample_corrupted_values_masked=samples,
            remediation_suggestions=suggestions,
            error_code_distribution=distribution,
            total_error_rows=total_error_rows,
            total_read_rows=total_read_rows,
            engine_error=sanitized_engine_error,
            error_table=table,
            pii_masked=True,
            generated_at=datetime.now(UTC),
        )

    # ------------------------------------------------------------ queries
    async def collect_error_statistics(
        self,
        *,
        target_table: str,
        error_table: str | None = None,
        sample_limit: int = DEFAULT_SAMPLE_LIMIT,
    ) -> tuple[dict[str, int], list[dict[str, Any]]]:
        """聚合错误表真实分布并返回脱敏样本（供 ``QualityReport`` 直接落库）。

        与 :meth:`diagnose` 的区别：本方法在**没有故障**（质量达标、正常发布）时也可
        调用，用于记录本次运行真实产生了哪些违规分流（例如 5 条负金额订单），
        绝不做任何硬编码或估算。
        """
        if sample_limit < 0:
            raise ValueError("sample_limit 不得为负数")
        table = error_table or f"{target_table}_err"
        if not await self._connection.table_exists(table):
            return {}, []
        distribution = await self._error_code_distribution(table)
        dominant = _dominant_error_code(distribution)
        samples = (
            await self._masked_samples(table, error_code=dominant, limit=sample_limit)
            if sample_limit and dominant is not None
            else []
        )
        return distribution, samples

    async def _error_code_distribution(self, error_table: str) -> dict[str, int]:
        sql = (
            f"SELECT {ERROR_CODE_COLUMN} AS error_code, COUNT(*) AS row_count "  # noqa: S608
            f"FROM {quote_relation(error_table)} "
            f"WHERE {ERROR_CODE_COLUMN} IS NOT NULL "
            f"GROUP BY {ERROR_CODE_COLUMN} "
            "ORDER BY row_count DESC, error_code ASC"
        )
        try:
            rows = await self._connection.fetch_all(sql)
        except Exception as exc:  # noqa: BLE001 - 诊断降级：保留其余字段
            logger.warning("错误码聚合查询失败：error=%s", type(exc).__name__)
            return {}
        distribution: dict[str, int] = {}
        for row in rows:
            code = _row_value(row, ERROR_CODE_COLUMN)
            count = _row_value(row, "row_count")
            if code is None or count is None:
                continue
            distribution[str(code)] = int(count)
        return distribution

    async def _count_error_rows(self, error_table: str) -> int:
        sql = f"SELECT COUNT(*) AS row_count FROM {quote_relation(error_table)}"  # noqa: S608
        try:
            rows = await self._connection.fetch_all(sql)
        except Exception as exc:  # noqa: BLE001 - 诊断降级
            logger.warning("错误表计数失败：error=%s", type(exc).__name__)
            return 0
        if not rows:
            return 0
        count = _row_value(rows[0], "row_count")
        return int(count) if count is not None else 0

    async def _masked_samples(
        self,
        error_table: str,
        *,
        error_code: str | None,
        limit: int,
    ) -> list[dict[str, Any]]:
        relation = quote_relation(error_table)
        if error_code is not None:
            sql = (
                f"SELECT * FROM {relation} WHERE {ERROR_CODE_COLUMN} = ? "  # noqa: S608
                f"LIMIT {int(limit)}"
            )
            params: Sequence[Any] = (error_code,)
        else:
            sql = f"SELECT * FROM {relation} LIMIT {int(limit)}"  # noqa: S608
            params = ()
        try:
            rows = await self._connection.fetch_all(sql, params)
        except Exception as exc:  # noqa: BLE001 - 诊断降级
            logger.warning("违规样本查询失败：error=%s", type(exc).__name__)
            return []

        samples: list[dict[str, Any]] = []
        for row in rows:
            sample: dict[str, Any] = {
                ERROR_CODE_COLUMN: _json_safe_value(_row_value(row, ERROR_CODE_COLUMN)),
                RULE_EXPR_COLUMN: _truncate_text(_row_value(row, RULE_EXPR_COLUMN)),
            }
            captured_at = _row_value(row, CAPTURED_AT_COLUMN)
            if captured_at is not None:
                sample[CAPTURED_AT_COLUMN] = _json_safe_value(captured_at)

            raw_record = _row_value(row, RAW_RECORD_COLUMN)
            parsed = _parse_raw_record(raw_record)
            if parsed is not None:
                sample["record"] = self._mask_record(parsed)
            elif raw_record is not None:
                # 原始 JSON 无法解析时，宁可不展示，也不泄露未脱敏原文。
                sample["record"] = {"<unparsable>": "<redacted>"}
            samples.append(sample)
        return samples

    # ------------------------------------------------------------ masking
    def _mask_record(self, record: Mapping[str, Any]) -> dict[str, Any]:
        masked: dict[str, Any] = {}
        for key, value in record.items():
            column_name = str(key)
            pii_type = detect_pii_type_from_column_name(column_name)
            if pii_type is not None:
                masked[column_name] = mask_value_for_pii_type(pii_type, value)
                continue
            if isinstance(value, str):
                detected = detect_pii_type_from_value(value)
                if detected is not None:
                    masked[column_name] = mask_value_for_pii_type(detected, value)
                    continue
            masked[column_name] = value
        # 统一做 JSONB 安全归一与长度截断（不识别 PII，仅类型/长度）。
        return self._masker.sanitize_payload(masked)

    # ------------------------------------------------------------ analysis
    def _resolve_violated_column(
        self,
        dominant_error_code: str | None,
        *,
        samples: Sequence[Mapping[str, Any]],
    ) -> str | None:
        if dominant_error_code is not None:
            for rule in self._quality.rules:
                if rule.error_code == dominant_error_code:
                    return rule.column
        predicates = {
            str(sample.get(RULE_EXPR_COLUMN)) for sample in samples if sample.get(RULE_EXPR_COLUMN)
        }
        for rule in self._quality.rules:
            if rule.sql_predicate in predicates:
                return rule.column
        return None

    def _resolve_breach_context(
        self,
        breach: BudgetBreach | None,
    ) -> tuple[str, float]:
        if breach is None:
            return ENGINE_ERROR_BREACH_TYPE, float(self._supervision.max_rejection_rate)
        return breach.breach_type.value, float(breach.threshold_limit)

    def _build_summary(
        self,
        *,
        breach_type: str,
        breach: BudgetBreach | None,
        distribution: Mapping[str, int],
        dominant_error_code: str | None,
        total_error_rows: int,
        rejection_rate: float | None,
        threshold_limit: float,
        violated_column: str | None,
        engine_error: str | None,
    ) -> str:
        parts: list[str] = []
        if breach is not None and breach.breach_type is BreachType.REJECTION_RATE:
            rate_text = "unknown" if rejection_rate is None else f"{rejection_rate:.2%}"
            parts.append(f"质量契约拒绝率 {rate_text} 超过阈值 {threshold_limit:.2%}")
        elif breach is not None:
            parts.append(breach.message_zh)
        else:
            parts.append("数据面引擎异常中止运行")

        if dominant_error_code is not None:
            dominant_count = distribution.get(dominant_error_code, 0)
            parts.append(
                f"错误分流表共 {total_error_rows} 行，主导错误码 {dominant_error_code}"
                f"（{dominant_count} 行）"
            )
        elif total_error_rows:
            parts.append(f"错误分流表共 {total_error_rows} 行，但缺少 error_code")
        if violated_column is not None:
            parts.append(f"违规列 {violated_column}")
        if engine_error:
            parts.append(f"引擎异常：{engine_error}")
        parts.append(
            "监督器已硬中断，未执行原子 Swap"
            if breach is not None
            else "本次运行未发布任何数据（未执行原子 Swap）"
        )
        return "；".join(parts) + "。"

    def _build_suggestions(
        self,
        *,
        breach_type: str,
        breach: BudgetBreach | None,
        dominant_error_code: str | None,
        violated_column: str | None,
        rejection_rate: float | None,
        threshold_limit: float,
    ) -> list[str]:
        suggestions: list[str] = []
        rule = self._rule_for(dominant_error_code)
        if violated_column is not None:
            suggestions.append(
                f"核对源端字段 {violated_column} 的取值分布与上游写入逻辑，"
                "修复后重新走审批流程提交。"
            )
        if rule is not None:
            suggestions.append(
                f"为错误码 {rule.error_code} 增加源端预校验（规则：{rule.sql_predicate}），"
                f"避免违反「{rule.description}」的数据进入影子表。"
            )
        if breach is not None and breach.breach_type is BreachType.REJECTION_RATE:
            rate_text = "unknown" if rejection_rate is None else f"{rejection_rate:.2%}"
            suggestions.append(
                f"当前拒绝率 {rate_text} 超过阈值 {threshold_limit:.2%}，先执行受管回滚清理"
                "影子表脏数据，再重新发起运行。"
            )
            suggestions.append(
                "如需调整质量阈值，必须重新走 Prepare/四眼审批并冻结新的 PipelineVersion，"
                "禁止在运行时直接放宽监督契约。"
            )
        elif breach is not None and breach.breach_type is BreachType.AMPLIFICATION_RATIO:
            suggestions.append(
                "检查 Join 条件是否缺少关联键或存在多对多笛卡尔积，修正后重新生成 EtlPlan。"
            )
        elif breach is not None and breach.breach_type is BreachType.MAX_DURATION:
            suggestions.append(
                "检查源库索引、扫描分区与批大小配置，或申请新的运行时预算后重新审批。"
            )
        elif breach is not None and breach.breach_type is BreachType.MAX_READ_ROWS:
            suggestions.append("为源表增加增量过滤条件（时间水位 / 分区键），避免全表无界读取。")
        elif breach is not None and breach.breach_type is BreachType.MAX_WRITE_BYTES:
            suggestions.append(
                "检查字段膨胀（错误的 CONCAT / 类型放大）并缩小目标列类型后重新提交。"
            )
        else:
            suggestions.append(
                "根据引擎异常栈定位连接器 / SQL 问题，修复后重新运行；本次运行未发布任何数据。"
            )
        suggestions.append("确认正式表数据未被污染后，方可再次提交运行。")
        # 去重并保持确定性顺序。
        deduplicated: list[str] = []
        for item in suggestions:
            if item not in deduplicated:
                deduplicated.append(item)
        return deduplicated

    def _rule_for(self, error_code: str | None) -> QualityRule | None:
        if error_code is None:
            return None
        for rule in self._quality.rules:
            if rule.error_code == error_code:
                return rule
        return None


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def _as_breach(
    breach: BudgetBreach | HardAbortSignal | None,
) -> BudgetBreach | None:
    if breach is None:
        return None
    if isinstance(breach, HardAbortSignal):
        return breach.breach
    if isinstance(breach, BudgetBreach):
        return breach
    raise TypeError("breach 必须是 BudgetBreach / HardAbortSignal / None")


def _resolve_rejection_rate(
    breach: BudgetBreach | None,
    metrics: BatchMetricsSnapshot | None,
) -> float | None:
    if metrics is not None:
        return float(metrics.rejection_rate)
    if breach is not None and breach.breach_type is BreachType.REJECTION_RATE:
        return float(breach.observed_value)
    return None


def _dominant_error_code(distribution: Mapping[str, int]) -> str | None:
    if not distribution:
        return None
    # 聚合 SQL 已按 count DESC 排序；这里再做一次确定性兜底（count DESC, code ASC）。
    return sorted(distribution.items(), key=lambda item: (-item[1], item[0]))[0][0]


def _row_value(row: Mapping[str, Any], column: str) -> Any:
    if column in row:
        return row[column]
    lowered = column.lower()
    for key, value in row.items():
        if str(key).lower() == lowered:
            return value
    return None


def _parse_raw_record(raw: Any) -> Mapping[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, Mapping):
        return raw
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(raw, str):
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, Mapping) else None


def _json_safe_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def _truncate_text(value: Any, *, limit: int = 1024) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= limit else f"{text[: limit - 3]}..."


def _redact_engine_error(engine_error: str | None) -> str | None:
    """脱敏并截断引擎异常栈（统一复用 ``rca_specialist.redact_sensitive_text`` 规则）。"""
    if not engine_error:
        return None
    from app.supervision.rca_specialist import redact_sensitive_text

    sanitized = redact_sensitive_text(engine_error)
    sanitized = _SECRET_PATTERN.sub(lambda match: f"{match.group(1)}=***", sanitized)
    sanitized = _LONG_HEX_PATTERN.sub("<redacted-hex>", sanitized)
    return _truncate_text(sanitized, limit=MAX_ENGINE_ERROR_LENGTH)
