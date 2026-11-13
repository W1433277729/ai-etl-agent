"""Benchmark 与端到端演示包。

对外暴露三类能力：

- ``demo_scenarios``：两大核心业务场景的一键种子初始化与端到端编排（T6.1）；
- ``cases_seed``：L0/L1/L2 分层仿真评测用例集（T6.2）；
- ``runner``：真实调用各内核模块的评测执行器与安全策略进化闭环（T6.2/T6.3）。
"""

from __future__ import annotations

__all__ = ["cases_seed", "demo_scenarios", "runner"]
