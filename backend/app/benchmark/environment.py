"""L2 Benchmark 双环境抽象。

- ``LocalBenchmarkEnvironment``：默认离线环境（SQLite 仿真数据集 + 内存 I/O），
  ``pytest`` 不需要 Docker；
- ``RealBenchmarkEnvironment``：``BENCHMARK_ENV=real`` 时走真实
  MySQL -> SeaTunnel Zeta -> PostgreSQL 链路（见 ``real_environment``）。

L0/L1 用例始终使用本地环境（安全内核无需外部依赖）；只有 L2-01/02/03 通过本模块
的统一端口运行，从而在两种环境下共享同一套断言。
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from app.benchmark.demo_scenarios import (
    DemoEnvironment,
    DemoScenarioResult,
    run_scenario1,
    run_scenario2,
)

__all__ = [
    "BenchmarkEnvironment",
    "LocalBenchmarkEnvironment",
    "LedgerVerification",
]

#: 本地环境 L2-03 至少应包含的账本事件数（两个场景的冻结 + 执行 + 回滚）。
MIN_LEDGER_BLOCKS: Final[int] = 4


class BenchmarkEnvironment(Protocol):
    """L2 场景运行的统一端口（本地 / 真实双实现）。"""

    kind: str

    async def run_scenario1(self) -> DemoScenarioResult: ...

    async def run_scenario2(self) -> DemoScenarioResult: ...

    async def verify_ledger(self) -> dict[str, Any]: ...

    async def close(self) -> None: ...


@dataclass(frozen=True, slots=True)
class LedgerVerification:
    """账本验真摘要（本地逐块复算 / 真实链路服务端验真的统一视图）。"""

    is_valid: bool
    total_blocks: int
    head_hash: str
    event_types: list[str]
    recomputed_blocks: int = 0
    verified_signatures: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "total_blocks": self.total_blocks,
            "head_hash": self.head_hash,
            "event_types": list(self.event_types),
            "recomputed_blocks": self.recomputed_blocks,
            "verified_signatures": self.verified_signatures,
        }


def _iso_utc(timestamp: datetime) -> str:
    aware = timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp
    return aware.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(slots=True)
class LocalBenchmarkEnvironment:
    """默认离线环境：包装 ``DemoEnvironment`` 并逐块复算账本。"""

    demo: DemoEnvironment
    kind: str = "local"

    async def run_scenario1(self) -> DemoScenarioResult:
        return await run_scenario1(self.demo)

    async def run_scenario2(self) -> DemoScenarioResult:
        return await run_scenario2(self.demo)

    async def verify_ledger(self) -> dict[str, Any]:
        chain = await self.demo.ledger.verify_tenant_chain(self.demo.store, self.demo.tenant_id)
        entries = list(await self.demo.store.list_ledger_entries(self.demo.tenant_id))
        recomputed = 0
        verified = 0
        for entry in entries:
            preimage = (
                f"{entry.prev_hash}|{entry.seq_no}|{entry.tenant_id}|"
                f"{_iso_utc(entry.timestamp_iso)}|{entry.actor_id}|{entry.event_type}|"
                f"{entry.artifact_hash}|{entry.payload_canonical_json}"
            ).encode()
            expected_hash = hashlib.sha256(preimage).hexdigest()
            if expected_hash != entry.current_hash:
                return LedgerVerification(
                    is_valid=False,
                    total_blocks=len(entries),
                    head_hash=chain.head_hash,
                    event_types=[item.event_type for item in entries],
                    recomputed_blocks=recomputed,
                    verified_signatures=verified,
                ).to_dict()
            recomputed += 1
            if not self.demo.key_manager.verify_detached(
                entry.current_hash.encode("utf-8"),
                entry.ed25519_signature,
            ):
                return LedgerVerification(
                    is_valid=False,
                    total_blocks=len(entries),
                    head_hash=chain.head_hash,
                    event_types=[item.event_type for item in entries],
                    recomputed_blocks=recomputed,
                    verified_signatures=verified,
                ).to_dict()
            verified += 1
        return LedgerVerification(
            is_valid=bool(chain.is_valid) and recomputed == len(entries),
            total_blocks=len(entries),
            head_hash=chain.head_hash,
            event_types=[item.event_type for item in entries],
            recomputed_blocks=recomputed,
            verified_signatures=verified,
        ).to_dict()

    async def close(self) -> None:
        return None


def ledger_event_types(result: DemoScenarioResult) -> Sequence[str]:
    """便捷读取场景结果的账本事件序列。"""
    return tuple(result.ledger_event_types)
