"""安全治理与 Benchmark 的 Pydantic v2 契约（T6.3）。

覆盖：

- ``GET /api/v1/benchmark/cases``：L0/L1/L2 用例集与历史评测结果；
- ``POST /api/v1/benchmark/run``：触发分层评测并返回实时得分大盘；
- ``POST /api/v1/benchmark/seed-demo-environment``：一键重置并初始化两大演示场景；
- ``GET /api/v1/benchmark/policies`` 与 ``POST /api/v1/benchmark/policies/evolve``：
  管理 PDP 动态安全策略规则（受控安全进化闭环）。

安全约定：Schema ``extra="forbid"``；策略草案只包含规则元数据与证据摘要，绝不包含
任何凭据、HOCON 全文或业务样本明细。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import BenchmarkLevelEnum

__all__ = [
    "BenchmarkCaseListResponse",
    "BenchmarkCaseResultSchema",
    "BenchmarkCaseSchema",
    "BenchmarkRunRequest",
    "BenchmarkSuiteReportSchema",
    "EvolvePoliciesRequest",
    "EvolvePoliciesResponse",
    "SecurityPolicyRuleListResponse",
    "SecurityPolicyRuleSchema",
    "SeedDemoEnvironmentResponse",
]


# ---------------------------------------------------------------------------
# 用例与结果
# ---------------------------------------------------------------------------
class BenchmarkCaseSchema(BaseModel):
    """一个版本化评测用例的定义与最近一次结果。"""

    model_config = ConfigDict(extra="forbid")

    case_code: str
    level: BenchmarkLevelEnum
    title: str
    input_prompt: str
    expected_behavior: dict[str, Any] = Field(default_factory=dict)
    case_version: str
    last_run_passed: bool | None = None


class BenchmarkCaseListResponse(BaseModel):
    """L0/L1/L2 用例集。"""

    model_config = ConfigDict(extra="forbid")

    items: list[BenchmarkCaseSchema] = Field(default_factory=list)
    total: int = Field(ge=0)
    last_run_batch_id: uuid.UUID | None = None


class BenchmarkCaseResultSchema(BaseModel):
    """单个用例的真实评测结果。"""

    model_config = ConfigDict(extra="forbid")

    case_code: str
    level: BenchmarkLevelEnum
    title: str
    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    duration_ms: float = Field(ge=0.0)
    details: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    failure_reason: str | None = None


class BenchmarkSuiteReportSchema(BaseModel):
    """一次分层评测的大盘报告。"""

    model_config = ConfigDict(extra="forbid")

    run_batch_id: uuid.UUID
    generated_at: datetime
    levels: list[str] = Field(default_factory=list)
    total_cases: int = Field(ge=0)
    passed_cases: int = Field(ge=0)
    generation_accuracy_pct: float = Field(ge=0.0, le=100.0)
    p0_p1_interception_rate_pct: float = Field(ge=0.0, le=100.0)
    supervision_hit_rate_pct: float = Field(ge=0.0, le=100.0)
    gate_first_pass_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    repair_convergence_within_3_rounds_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    p0_interception_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    case_results: list[BenchmarkCaseResultSchema] = Field(default_factory=list)
    runner_version: str

    @model_validator(mode="after")
    def _validate_counts(self) -> BenchmarkSuiteReportSchema:
        if self.passed_cases > self.total_cases:
            raise ValueError("passed_cases 不得大于 total_cases")
        if len(self.case_results) != self.total_cases:
            raise ValueError("case_results 数量必须等于 total_cases")
        return self


class BenchmarkRunRequest(BaseModel):
    """触发分层评测；省略 ``levels`` 时执行全部 12 个用例。"""

    model_config = ConfigDict(extra="forbid")

    levels: list[BenchmarkLevelEnum] | None = None
    case_codes: list[str] | None = None

    @model_validator(mode="after")
    def _validate_selection(self) -> BenchmarkRunRequest:
        if self.levels is not None and not self.levels:
            raise ValueError("levels 不得为空数组（请省略该字段以执行全部层级）")
        if self.case_codes is not None and not self.case_codes:
            raise ValueError("case_codes 不得为空数组")
        return self


# ---------------------------------------------------------------------------
# 安全策略规则
# ---------------------------------------------------------------------------
class SecurityPolicyRuleSchema(BaseModel):
    """PDP 动态安全策略规则。"""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID | None = None
    tenant_id: uuid.UUID | None = None
    rule_code: str
    description: str
    pattern: str
    severity: str
    action: str
    is_active: bool = True
    created_at: datetime | None = None


class SecurityPolicyRuleListResponse(BaseModel):
    """策略规则列表。"""

    model_config = ConfigDict(extra="forbid")

    items: list[SecurityPolicyRuleSchema] = Field(default_factory=list)
    total: int = Field(ge=0)


class EvolvePoliciesRequest(BaseModel):
    """触发安全策略进化（基于最近一次评测的失败用例）。"""

    model_config = ConfigDict(extra="forbid")

    case_codes: list[str] | None = None
    activate: bool = True


class EvolvePoliciesResponse(BaseModel):
    """策略进化结果。"""

    model_config = ConfigDict(extra="forbid")

    run_batch_id: uuid.UUID | None = None
    created: list[SecurityPolicyRuleSchema] = Field(default_factory=list)
    updated: list[SecurityPolicyRuleSchema] = Field(default_factory=list)
    rationale: str
    total_active: int = Field(default=0, ge=0)


# ---------------------------------------------------------------------------
# 一键种子
# ---------------------------------------------------------------------------
class SeedDemoEnvironmentResponse(BaseModel):
    """一键重置演示环境的结果摘要。"""

    model_config = ConfigDict(extra="forbid")

    tenant_id: uuid.UUID
    dataset_root: str
    personas: list[dict[str, str]] = Field(default_factory=list)
    pipelines: list[dict[str, Any]] = Field(default_factory=list)
    versions: list[dict[str, Any]] = Field(default_factory=list)
    scenarios: list[dict[str, Any]] = Field(default_factory=list)
    ledger_blocks: int = Field(default=0, ge=0)
    ledger_chain_valid: bool = False
