"""运行时监督引擎（Runtime Supervision）与硬中断信号。

本模块是 ``Agent.md`` 红线第 8 条的监督侧实现。每个 micro-batch 结束时，
Worker 把真实累计指标（``BatchMetricsSnapshot``）交给 :meth:`RuntimeSupervisor.check`，
监督器依据 Prepare 阶段冻结的 :class:`RuntimeSupervisionContract` 逐项校验五项预算：

- 读取行数：``read_rows > max_read_rows`` → ``BUDGET_EXCEEDED_MAX_READ_ROWS``；
- 写入字节数：``write_bytes > max_write_bytes`` → ``BUDGET_EXCEEDED_MAX_WRITE_BYTES``；
- 执行时长：``elapsed_seconds > max_execution_seconds`` →
  ``BUDGET_EXCEEDED_MAX_DURATION``；
- 输出放大比：``read_rows >= 50`` 且 ``amplification_ratio`` 超过阈值 →
  ``SUPERVISION_AMPLIFICATION_RATIO_EXCEEDED``；
- 错误拒绝率：``read_rows >= 20`` 且 ``rejection_rate`` 超过阈值 →
  ``SUPERVISION_REJECTION_RATE_EXCEEDED``。

任一项违约都会立即：

1. 标记本次运行已硬中断（禁止后续任何写入 / 原子 Swap）；
2. 调用注入的 :class:`~app.worker.seatunnel_client.SeaTunnelZetaClient.cancel_job`
   终止真实引擎作业；
3. 抛出 :class:`HardAbortSignal`（携带违约项与当时的指标快照），由 Worker 任务层
   把运行状态迁移为 ``ABORTED_BY_SUPERVISOR`` 并生成根因诊断。

监督器不直接读写数据库，也不接触明文凭据；它只消费真实指标并触发终止动作。
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from app.schemas.etl_plan import RuntimeSupervisionContract
from app.worker.seatunnel_client import BatchMetricsSnapshot

__all__ = [
    "MIN_AMPLIFICATION_SAMPLE_ROWS",
    "MIN_REJECTION_SAMPLE_ROWS",
    "BudgetBreach",
    "BreachType",
    "HardAbortSignal",
    "JobCanceller",
    "RuntimeSupervisor",
    "SupervisionVerdict",
]

logger = logging.getLogger(__name__)

#: 拒绝率检查的最小样本量（避免小样本抖动误杀）。
MIN_REJECTION_SAMPLE_ROWS: int = 20
#: 放大比检查的最小样本量。
MIN_AMPLIFICATION_SAMPLE_ROWS: int = 50


class BreachType(StrEnum):
    """五项预算违约码（与任务卡 / 前端枚举严格一致）。"""

    MAX_READ_ROWS = "BUDGET_EXCEEDED_MAX_READ_ROWS"
    MAX_WRITE_BYTES = "BUDGET_EXCEEDED_MAX_WRITE_BYTES"
    MAX_DURATION = "BUDGET_EXCEEDED_MAX_DURATION"
    AMPLIFICATION_RATIO = "SUPERVISION_AMPLIFICATION_RATIO_EXCEEDED"
    REJECTION_RATE = "SUPERVISION_REJECTION_RATE_EXCEEDED"


@dataclass(frozen=True, slots=True)
class BudgetBreach:
    """一次预算违约的结构化描述。"""

    breach_type: BreachType
    metric_name: str
    observed_value: float
    threshold_limit: float
    message_zh: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "breach_type": self.breach_type.value,
            "metric_name": self.metric_name,
            "observed_value": self.observed_value,
            "threshold_limit": self.threshold_limit,
            "message_zh": self.message_zh,
        }


@dataclass(frozen=True, slots=True)
class SupervisionVerdict:
    """一次监督校验的结论（未违约时 ``breach is None``）。"""

    passed: bool
    breach: BudgetBreach | None
    snapshot: BatchMetricsSnapshot


@dataclass(frozen=True, slots=True)
class HardAbortSignal(RuntimeError):
    """监督硬中断信号。

    继承 :class:`RuntimeError`，并额外暴露 ``breach_type`` 属性，使数据面客户端
    无需 import 本模块即可识别「这是硬中断而不是引擎故障」（避免循环依赖）。
    """

    breach: BudgetBreach
    snapshot: BatchMetricsSnapshot
    job_id: str | None = None
    cancel_issued: bool = False
    raised_at_monotonic: float = field(default_factory=time.monotonic)

    def __str__(self) -> str:  # pragma: no cover - 仅用于日志 / 异常展示
        return f"HardAbortSignal[{self.breach.breach_type.value}]: {self.breach.message_zh}"

    @property
    def breach_type(self) -> str:
        return self.breach.breach_type.value

    @property
    def observed_value(self) -> float:
        return self.breach.observed_value

    @property
    def threshold_limit(self) -> float:
        return self.breach.threshold_limit

    def to_dict(self) -> dict[str, Any]:
        payload = self.breach.to_dict()
        payload.update(
            {
                "job_id": self.job_id,
                "cancel_issued": self.cancel_issued,
                "snapshot": self.snapshot.to_dict(),
            }
        )
        return payload


@runtime_checkable
class JobCanceller(Protocol):
    """硬中断所需的作业终止能力（``SeaTunnelZetaClient`` 已实现）。"""

    async def cancel_job(self, job_id: str) -> bool: ...


BreachHook = Callable[[BudgetBreach, BatchMetricsSnapshot], Awaitable[None]]


class RuntimeSupervisor:
    """运行时预算监督器（有状态：一次运行一个实例）。"""

    def __init__(
        self,
        contract: RuntimeSupervisionContract,
        *,
        job_canceller: JobCanceller | None = None,
        job_id: str | None = None,
        on_breach: BreachHook | None = None,
    ) -> None:
        if not isinstance(contract, RuntimeSupervisionContract):
            raise TypeError("contract 必须是 RuntimeSupervisionContract 实例")
        self._contract = contract
        self._job_canceller = job_canceller
        self._job_id = job_id
        self._on_breach = on_breach
        self._latest_snapshot: BatchMetricsSnapshot | None = None
        self._breaches: list[BudgetBreach] = []
        self._aborted = False
        self._abort_signal: HardAbortSignal | None = None

    # ------------------------------------------------------------ properties
    @property
    def contract(self) -> RuntimeSupervisionContract:
        return self._contract

    @property
    def job_id(self) -> str | None:
        return self._job_id

    @property
    def latest_snapshot(self) -> BatchMetricsSnapshot | None:
        return self._latest_snapshot

    @property
    def breaches(self) -> tuple[BudgetBreach, ...]:
        return tuple(self._breaches)

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def abort_signal(self) -> HardAbortSignal | None:
        return self._abort_signal

    # ------------------------------------------------------------- binding
    def bind_job(
        self,
        job_id: str,
        job_canceller: JobCanceller | None = None,
    ) -> None:
        """绑定本次运行的引擎作业 ID 与终止器（由数据面客户端在提交后调用）。"""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id 不得为空")
        self._job_id = job_id
        if job_canceller is not None:
            self._job_canceller = job_canceller

    # ------------------------------------------------------------ evaluate
    def evaluate(self, snapshot: BatchMetricsSnapshot) -> BudgetBreach | None:
        """纯函数式预算判定：返回第一个违约项，未违约返回 ``None``。"""
        if not isinstance(snapshot, BatchMetricsSnapshot):
            raise TypeError("snapshot 必须是 BatchMetricsSnapshot 实例")
        contract = self._contract

        if snapshot.read_rows > contract.max_read_rows:
            return self._breach(
                BreachType.MAX_READ_ROWS,
                metric_name="read_rows",
                observed=float(snapshot.read_rows),
                limit=float(contract.max_read_rows),
                message_zh=(f"读取行数 {snapshot.read_rows} 超过预算上限 {contract.max_read_rows}"),
            )

        if snapshot.write_bytes > contract.max_write_bytes:
            return self._breach(
                BreachType.MAX_WRITE_BYTES,
                metric_name="write_bytes",
                observed=float(snapshot.write_bytes),
                limit=float(contract.max_write_bytes),
                message_zh=(
                    f"写入字节数 {snapshot.write_bytes} 超过预算上限 {contract.max_write_bytes}"
                ),
            )

        if snapshot.elapsed_seconds > contract.max_execution_seconds:
            return self._breach(
                BreachType.MAX_DURATION,
                metric_name="elapsed_seconds",
                observed=float(snapshot.elapsed_seconds),
                limit=float(contract.max_execution_seconds),
                message_zh=(
                    f"执行时长 {snapshot.elapsed_seconds:.3f}s 超过预算上限 "
                    f"{contract.max_execution_seconds}s"
                ),
            )

        if (
            snapshot.read_rows >= MIN_AMPLIFICATION_SAMPLE_ROWS
            and snapshot.amplification_ratio > contract.max_amplification_ratio
        ):
            return self._breach(
                BreachType.AMPLIFICATION_RATIO,
                metric_name="amplification_ratio",
                observed=float(snapshot.amplification_ratio),
                limit=float(contract.max_amplification_ratio),
                message_zh=(
                    f"输出放大比 {snapshot.amplification_ratio:.4f} 超过阈值 "
                    f"{contract.max_amplification_ratio}（疑似笛卡尔积爆炸）"
                ),
            )

        if (
            snapshot.read_rows >= MIN_REJECTION_SAMPLE_ROWS
            and snapshot.rejection_rate > contract.max_rejection_rate
        ):
            return self._breach(
                BreachType.REJECTION_RATE,
                metric_name="rejection_rate",
                observed=float(snapshot.rejection_rate),
                limit=float(contract.max_rejection_rate),
                message_zh=(
                    f"质量拒绝率 {snapshot.rejection_rate:.2%} 超过阈值 "
                    f"{contract.max_rejection_rate:.2%}"
                ),
            )

        return None

    # --------------------------------------------------------------- check
    async def check(self, snapshot: BatchMetricsSnapshot) -> SupervisionVerdict:
        """校验一个 micro-batch 的累计指标；违约时终止作业并抛出硬中断信号。"""
        if not isinstance(snapshot, BatchMetricsSnapshot):
            raise TypeError("snapshot 必须是 BatchMetricsSnapshot 实例")
        if self._aborted and self._abort_signal is not None:
            # 硬中断后不再接受任何新批次，重复调用保持幂等地再次抛出。
            raise self._abort_signal

        self._latest_snapshot = snapshot
        breach = self.evaluate(snapshot)
        if breach is None:
            return SupervisionVerdict(passed=True, breach=None, snapshot=snapshot)

        self._aborted = True
        self._breaches.append(breach)
        cancel_issued = await self._request_cancel()
        signal = HardAbortSignal(
            breach=breach,
            snapshot=snapshot,
            job_id=self._job_id,
            cancel_issued=cancel_issued,
        )
        self._abort_signal = signal
        logger.warning(
            "运行时监督硬中断：job_id=%s breach=%s cancel_issued=%s",
            self._job_id,
            breach.breach_type.value,
            cancel_issued,
        )
        if self._on_breach is not None:
            await self._on_breach(breach, snapshot)
        raise signal

    async def _request_cancel(self) -> bool:
        if self._job_canceller is None or self._job_id is None:
            return False
        try:
            return bool(await self._job_canceller.cancel_job(self._job_id))
        except Exception as exc:  # noqa: BLE001 - 终止失败不应吞掉硬中断信号
            logger.warning(
                "监督硬中断取消失败：job_id=%s error=%s",
                self._job_id,
                type(exc).__name__,
            )
            return False

    # -------------------------------------------------------------- helpers
    @staticmethod
    def _breach(
        breach_type: BreachType,
        *,
        metric_name: str,
        observed: float,
        limit: float,
        message_zh: str,
    ) -> BudgetBreach:
        return BudgetBreach(
            breach_type=breach_type,
            metric_name=metric_name,
            observed_value=observed,
            threshold_limit=limit,
            message_zh=message_zh,
        )


def summarize_supervision(
    supervisor: RuntimeSupervisor,
) -> Mapping[str, Any]:
    """导出监督状态快照，供 Worker 写入 ``execution_runs`` / Redis 实时指标。"""
    snapshot = supervisor.latest_snapshot
    return {
        "job_id": supervisor.job_id,
        "aborted": supervisor.aborted,
        "breaches": [breach.to_dict() for breach in supervisor.breaches],
        "latest_metrics": snapshot.to_dict() if snapshot is not None else None,
    }
