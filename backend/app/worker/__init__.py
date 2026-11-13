"""Worker 数据面执行包。

本包只在异步 Worker 进程内运行，负责把控制面冻结的不可变制品
（``PipelineVersion`` 中的 SeaTunnel HOCON 与 ``EtlPlan``）投递给真实数据面引擎：

- :mod:`app.worker.seatunnel_client`：SeaTunnel Zeta REST / CLI 适配器，以及无 JVM
  环境下的本地嵌入式流式等价执行器（真实读写源表、影子表与错误分流表）；
- :mod:`app.worker.atomic_swap`：影子表与正式表的原子发布与受管回滚清理。

控制面（FastAPI 路由协程）严禁 import 本包，避免在 API 进程内搬运业务全量表数据
（``Agent.md`` 红线第 1 条）。
"""

from __future__ import annotations

__all__: list[str] = []
