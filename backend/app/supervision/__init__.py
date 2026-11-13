"""运行时监督与可解释根因诊断包。

- :mod:`app.supervision.monitor`：五项运行时预算监督与 ``HardAbortSignal`` 硬中断；
- :mod:`app.supervision.root_cause_diagnoser`：从错误分流表真实聚合错误码分布，
  生成脱敏后的 :class:`RootCauseDiagnosis`。

控制面 API 路由不得直接调用本包执行数据搬运；它只在 Worker 数据面与运行中心
（读取已固化诊断 JSON）中使用。
"""

from __future__ import annotations

from app.supervision.monitor import (
    MIN_AMPLIFICATION_SAMPLE_ROWS,
    MIN_REJECTION_SAMPLE_ROWS,
    BreachType,
    BudgetBreach,
    HardAbortSignal,
    JobCanceller,
    RuntimeSupervisor,
    SupervisionVerdict,
    summarize_supervision,
)
from app.supervision.root_cause_diagnoser import (
    DEFAULT_SAMPLE_LIMIT,
    ENGINE_ERROR_BREACH_TYPE,
    RootCauseDiagnoser,
    RootCauseDiagnosis,
)

__all__ = [
    "DEFAULT_SAMPLE_LIMIT",
    "ENGINE_ERROR_BREACH_TYPE",
    "MIN_AMPLIFICATION_SAMPLE_ROWS",
    "MIN_REJECTION_SAMPLE_ROWS",
    "BudgetBreach",
    "BreachType",
    "HardAbortSignal",
    "JobCanceller",
    "RootCauseDiagnoser",
    "RootCauseDiagnosis",
    "RuntimeSupervisor",
    "SupervisionVerdict",
    "summarize_supervision",
]
