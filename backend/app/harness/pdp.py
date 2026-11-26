"""Policy Decision Point（PDP）：P0~P3 确定性风险评级与审批人数推导。

评级规则：
- **P0 ``P0_BLOCKED``**：门禁未 ``PASSED``、破坏性 DDL/SQL 注入、或跨租户访问（直接阻断）；
- **P3 ``P3_HIGH``**：目标环境 ``PROD`` 且（L3/L4 敏感或预估行数 > 100,000），需双人审批；
- **P2 ``P2_MEDIUM``**：目标环境 ``PROD``（普通敏感度）、``STAGING`` 含 PII、或未知行数；
- **P1 ``P1_LOW``**：仅限 ``DEV``、无 PII、低敏感度且已知预估行数 < 10,000（T3-09 修复）。
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, status

from app.core.utils import _attr, _enum_value
from app.models.enums import (
    EnvironmentEnum,
    GateStatusEnum,
    RiskLevelEnum,
    SensitivityLevelEnum,
)
from app.schemas.approval import PdpDecisionView

__all__ = [
    "POLICY_DECISION_POINT",
    "PdpBlockedError",
    "PdpDecision",
    "PolicyDecisionPoint",
    "SENSITIVITY_RANK",
]

SENSITIVITY_RANK: Mapping[SensitivityLevelEnum, int] = {
    SensitivityLevelEnum.L1_PUBLIC: 1,
    SensitivityLevelEnum.L2_INTERNAL: 2,
    SensitivityLevelEnum.L3_CONFIDENTIAL: 3,
    SensitivityLevelEnum.L4_RESTRICTED: 4,
}

_BLOCKED_SQL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DROP TABLE/SCHEMA/DATABASE", re.compile(r"(?i)\bdrop\s+(?:table|schema|database|view)\b")),
    ("TRUNCATE TABLE", re.compile(r"(?i)\btruncate\s+(?:table\s+)?[a-z_\"`\[]")),
    ("ALTER TABLE/DATABASE", re.compile(r"(?i)\balter\s+(?:table|database|schema|user|role)\b")),
    ("DELETE FROM", re.compile(r"(?i)\bdelete\s+from\b")),
    ("UPDATE ... SET", re.compile(r"(?i)\bupdate\s+[a-z_][\w.$]*\s+set\b")),
    ("CREATE TABLE/USER/ROLE", re.compile(r"(?i)\bcreate\s+(?:table|database|schema|user|role)\b")),
    ("GRANT/REVOKE", re.compile(r"(?i)\b(?:grant|revoke)\s+\w+")),
    ("UNION SELECT 注入", re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b")),
    ("危险系统函数", re.compile(r"(?i)\b(?:pg_sleep|xp_cmdshell|load_file)\s*\(")),
    ("文件导出注入", re.compile(r"(?i)\binto\s+(?:outfile|dumpfile)\b")),
    (
        "多语句注入",
        re.compile(r";\s*(?:drop|delete|update|insert|alter|truncate|create|grant|revoke)\b", re.I),
    ),
)

_HIGH_RISK_ROW_THRESHOLD = 100_000
_LOW_RISK_ROW_THRESHOLD = 10_000
_HIGH_SENSITIVITY = frozenset(
    {SensitivityLevelEnum.L3_CONFIDENTIAL, SensitivityLevelEnum.L4_RESTRICTED}
)


@dataclass(frozen=True, slots=True)
class PdpDecision:
    """PDP 不可变决策结果。"""

    risk_level: RiskLevelEnum
    required_approvals: int
    blocked: bool
    rationale: tuple[str, ...]
    environment: EnvironmentEnum
    data_sensitivity_level: SensitivityLevelEnum
    estimated_impact_rows: int | None
    pii_detected: bool

    def to_view(self) -> PdpDecisionView:
        return PdpDecisionView(
            risk_level=self.risk_level,
            required_approvals=self.required_approvals,
            blocked=self.blocked,
            rationale=list(self.rationale),
        )


class PdpBlockedError(HTTPException):
    """P0 阻断异常。"""

    def __init__(self, rationale: Sequence[str]) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="PDP_BLOCKED_P0",
        )
        self.pdp_rationale: list[str] = list(rationale)


def _as_environment(value: Any, fallback: EnvironmentEnum) -> EnvironmentEnum:
    try:
        return EnvironmentEnum(_enum_value(value))
    except ValueError:
        return fallback


def _as_sensitivity(value: Any) -> SensitivityLevelEnum | None:
    try:
        return SensitivityLevelEnum(_enum_value(value))
    except ValueError:
        return None


class PolicyDecisionPoint:
    """确定性风险评级器（零 LLM、无副作用）。"""

    def evaluate(
        self,
        pipeline_version: Any,
        source_ds: Any,
        target_ds: Any,
        profiles: Sequence[Any] | None = None,
        *,
        expected_tenant_id: Any = None,
    ) -> PdpDecision:
        profiles = list(profiles or [])
        plan_payload = _attr(pipeline_version, "etl_plan_json", {}) or {}
        if not isinstance(plan_payload, Mapping):
            plan_payload = {}

        environment = self._resolve_environment(source_ds, target_ds)
        sensitivity = self._resolve_sensitivity(source_ds, target_ds)
        estimated_rows = self._estimate_impact_rows(pipeline_version, profiles)
        pii_markers = self._detect_pii(profiles, plan_payload)
        pii_detected = bool(pii_markers)

        blocked_reasons: list[str] = []
        gate_status = _enum_value(_attr(pipeline_version, "gate_status", "")).upper()
        if gate_status != GateStatusEnum.PASSED.value:
            blocked_reasons.append(
                f"确定性静态门禁未通过（gate_status={gate_status or 'UNKNOWN'}），禁止进入审批流"
            )
        blocked_reasons.extend(self._scan_destructive_sql(pipeline_version, plan_payload))
        blocked_reasons.extend(
            self._scan_cross_tenant(
                source_ds,
                target_ds,
                expected_tenant_id=expected_tenant_id,
            )
        )

        if blocked_reasons:
            return PdpDecision(
                risk_level=RiskLevelEnum.P0_BLOCKED,
                required_approvals=0,
                blocked=True,
                rationale=tuple(blocked_reasons),
                environment=environment,
                data_sensitivity_level=sensitivity,
                estimated_impact_rows=estimated_rows,
                pii_detected=pii_detected,
            )

        is_prod = environment is EnvironmentEnum.PROD
        is_staging = environment is EnvironmentEnum.STAGING
        is_dev = environment is EnvironmentEnum.DEV
        high_sensitivity = sensitivity in _HIGH_SENSITIVITY
        rows_exceed_high = estimated_rows is not None and estimated_rows > _HIGH_RISK_ROW_THRESHOLD

        rationale: list[str] = []
        if is_prod and (high_sensitivity or rows_exceed_high):
            risk_level = RiskLevelEnum.P3_HIGH
            required_approvals = 2
            rationale.append("目标环境为 PROD，判定为生产变更高风险（需双人独立审批）。")
            if high_sensitivity:
                rationale.append(f"数据敏感分级为 {sensitivity.value}（L3/L4 机密级）。")
            if rows_exceed_high:
                rationale.append(
                    f"预估影响行数 {estimated_rows} 超过 {_HIGH_RISK_ROW_THRESHOLD} 行阈值。"
                )
        elif is_prod or (is_staging and pii_detected):
            risk_level = RiskLevelEnum.P2_MEDIUM
            required_approvals = 1
            if is_prod:
                rationale.append("目标环境为 PROD（普通敏感度），判定为 P2 中高风险。")
            else:
                rationale.append("目标环境为 STAGING 且存在 PII 敏感列，判定为 P2 中高风险。")
        elif (
            is_dev
            and not pii_detected
            and sensitivity in {SensitivityLevelEnum.L1_PUBLIC, SensitivityLevelEnum.L2_INTERNAL}
            and estimated_rows is not None
            and estimated_rows < _LOW_RISK_ROW_THRESHOLD
        ):
            risk_level = RiskLevelEnum.P1_LOW
            required_approvals = 1
            rationale.append(
                f"DEV 环境、无 PII、预估影响 {estimated_rows} 行（< {_LOW_RISK_ROW_THRESHOLD}），"
                "判定为 P1 低风险。"
            )
        else:
            risk_level = RiskLevelEnum.P2_MEDIUM
            required_approvals = 1
            rationale.append(
                "场景未满足 P1 低风险条件（存在 PII、预估行数未知或较大），保守判定为 P2 中高风险。"
            )

        if pii_markers:
            rationale.append("检测到 PII 敏感列：" + "、".join(pii_markers[:5]) + "。")

        return PdpDecision(
            risk_level=risk_level,
            required_approvals=required_approvals,
            blocked=False,
            rationale=tuple(rationale),
            environment=environment,
            data_sensitivity_level=sensitivity,
            estimated_impact_rows=estimated_rows,
            pii_detected=pii_detected,
        )

    @staticmethod
    def _resolve_environment(source_ds: Any, target_ds: Any) -> EnvironmentEnum:
        return _as_environment(
            _attr(target_ds, "environment", None) or _attr(source_ds, "environment", None),
            EnvironmentEnum.PROD,
        )

    @staticmethod
    def _resolve_sensitivity(source_ds: Any, target_ds: Any) -> SensitivityLevelEnum:
        candidates = [
            value
            for value in (
                _as_sensitivity(_attr(source_ds, "sensitivity_level", None)),
                _as_sensitivity(_attr(target_ds, "sensitivity_level", None)),
            )
            if value is not None
        ]
        if not candidates:
            return SensitivityLevelEnum.L3_CONFIDENTIAL
        return max(candidates, key=lambda item: SENSITIVITY_RANK[item])

    @staticmethod
    def _estimate_impact_rows(
        pipeline_version: Any,
        profiles: Sequence[Any],
    ) -> int | None:
        total = 0
        has_known_rows = False
        for profile in profiles:
            rows = _attr(profile, "approx_row_count", None)
            if isinstance(rows, int) and rows >= 0:
                total += rows
                has_known_rows = True
        if has_known_rows:
            return total
        supervision = _attr(pipeline_version, "supervision_contract_json", {}) or {}
        if isinstance(supervision, Mapping):
            max_read_rows = supervision.get("max_read_rows")
            if isinstance(max_read_rows, int) and max_read_rows > 0:
                return max_read_rows
        return None

    @staticmethod
    def _detect_pii(profiles: Sequence[Any], plan_payload: Mapping[str, Any]) -> list[str]:
        markers: list[str] = []
        for profile in profiles:
            table_name = str(_attr(profile, "table_name", "") or "unknown_table")
            pii_columns = _attr(profile, "pii_columns", None) or []
            if not isinstance(pii_columns, Sequence) or isinstance(pii_columns, (str, bytes)):
                continue
            for column in pii_columns:
                if isinstance(column, Mapping):
                    name = column.get("column") or column.get("name") or "?"
                    pii_type = column.get("pii_type") or column.get("type") or ""
                    markers.append(f"{table_name}.{name}" + (f"({pii_type})" if pii_type else ""))
                else:
                    markers.append(f"{table_name}.{column}")

        mappings = plan_payload.get("field_mappings") or []
        if isinstance(mappings, Sequence):
            for mapping in mappings:
                if not isinstance(mapping, Mapping):
                    continue
                transform = str(mapping.get("pii_transform") or "NONE").upper()
                if transform in {"NONE", ""}:
                    continue
                markers.append(
                    f"{mapping.get('source_table', '?')}.{mapping.get('source_column', '?')}"
                    f"({transform})"
                )
        deduped: list[str] = []
        for marker in markers:
            if marker not in deduped:
                deduped.append(marker)
        return deduped

    @staticmethod
    def _scan_destructive_sql(
        pipeline_version: Any,
        plan_payload: Mapping[str, Any],
    ) -> list[str]:
        hocon = str(_attr(pipeline_version, "hocon_content", "") or "")
        plan_text = json.dumps(plan_payload, ensure_ascii=False, sort_keys=True, default=str)
        found: list[str] = []
        for label, pattern in _BLOCKED_SQL_PATTERNS:
            for source_name, content in (("HOCON", hocon), ("EtlPlan", plan_text)):
                match = pattern.search(content)
                if match is not None:
                    found.append(
                        f"检测到破坏性 DDL/SQL 注入特征（{label}，来源 {source_name}）："
                        f"{match.group(0)!r}"
                    )
                    break
        return found

    @staticmethod
    def _scan_cross_tenant(
        source_ds: Any,
        target_ds: Any,
        *,
        expected_tenant_id: Any = None,
    ) -> list[str]:
        expected = str(expected_tenant_id) if expected_tenant_id is not None else None
        tenant_ids: dict[str, str] = {}
        missing_roles: list[str] = []
        mismatched: list[str] = []
        for role, datasource in (("source", source_ds), ("target", target_ds)):
            tenant_id = _attr(datasource, "tenant_id", None)
            if tenant_id is None or not str(tenant_id).strip():
                if expected is not None:
                    missing_roles.append(role)
                continue
            tid_str = str(tenant_id)
            tenant_ids.setdefault(tid_str, role)
            if expected is not None and tid_str != expected:
                mismatched.append(f"{role}={tid_str}")

        reasons: list[str] = []
        if missing_roles:
            reasons.append(
                f"检测到未绑定租户的数据源（{', '.join(missing_roles)}），拒绝在无租户边界下执行"
            )
        if mismatched:
            reasons.append(
                f"检测到跨租户数据源访问（操作租户={expected}）：" + "、".join(mismatched)
            )
        elif len(tenant_ids) > 1:
            reasons.append(
                "检测到跨租户访问："
                + "、".join(f"{role}={tenant}" for tenant, role in tenant_ids.items())
            )
        return reasons


POLICY_DECISION_POINT = PolicyDecisionPoint()
