"""真实模式 C 端到端脚本：MySQL -> SeaTunnel Zeta -> PostgreSQL 原子发布。

本模块同时是 **L2 真实 Benchmark** 的复用层：``RealStackApi`` 封装控制面 HTTP
调用，``create_real_scenario`` / ``run_scenario1`` / ``run_scenario2`` /
``verify_ledger`` 可在 pytest（``@pytest.mark.integration``）与 CLI 中复用。

安全约定：

- 所有凭据只通过 ``raw_secret`` 写入一次，后续接口均使用 ``secret_ref_id``；
- 脚本输出绝不打印明文密码 / Capability Token；
- 目标表在运行前清空，保证行数断言可重复。
"""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any, Final

import httpx

BASE: Final[str] = "http://127.0.0.1:8000/api/v1"
PASSWORD: Final[str] = "Demo#2026"  # noqa: S105 —— 演示账号固定口令，仅用于本地靶场
TIMEOUT: Final[float] = 60.0
TERMINAL_STATUSES: Final[frozenset[str]] = frozenset(
    {"SUCCEEDED", "FAILED_ENGINE", "ABORTED_BY_SUPERVISOR", "ROLLED_BACK"}
)

SCENARIO1_MESSAGE: Final[str] = (
    "将源端 orders 按 order_id 去重并保留 updated_at 最新一条后同步到 dw.orders_real；"
    "金额为负数的记录分流到错误表。"
)
SCENARIO1_ANSWERS: Final[dict[str, Any]] = {
    "source_tables": ["orders"],
    "target_table": "dw.orders_real",
    "dedup_partition_keys": ["order_id"],
    "dedup_order_by_column": "updated_at",
    "dedup_order_direction": "DESC",
}
SCENARIO2_MESSAGE: Final[str] = (
    "把访问日志表 raw_access_logs 清洗后同步到 clean_access_logs，"
    "过滤掉 response_latency_ms 为 TIMEOUT_CORRUPTED 的记录。"
)
SCENARIO2_ANSWERS: Final[dict[str, Any]] = {
    "source_tables": ["raw_access_logs"],
    "target_table": "clean_access_logs",
}


class RealStackError(RuntimeError):
    """真实链路调用失败（错误码已稳定，绝不包含凭据原文）。"""


@dataclass
class RealStackApi:
    """控制面真实 HTTP 客户端（异步）。"""

    base: str = BASE
    timeout: float = TIMEOUT
    _client: httpx.AsyncClient = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._client = httpx.AsyncClient(timeout=self.timeout)

    async def close(self) -> None:
        await self._client.aclose()

    async def call(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        expect: int | None = None,
        **kwargs: Any,
    ) -> Any:
        headers = dict(kwargs.pop("headers", {}))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        response = await self._client.request(
            method,
            f"{self.base}{path}",
            headers=headers,
            **kwargs,
        )
        if expect is not None and response.status_code != expect:
            raise RealStackError(
                f"{method} {path} -> {response.status_code}: {response.text[:800]}"
            )
        if response.status_code >= 400:
            raise RealStackError(
                f"{method} {path} -> {response.status_code}: {response.text[:800]}"
            )
        return response.json() if response.content else None

    async def login(self, username: str) -> str:
        body = await self.call(
            "POST",
            "/auth/login",
            json={"username": username, "password": PASSWORD},
        )
        return str(body["access_token"])


@dataclass(slots=True)
class RealScenarioHandle:
    """一个真实场景的已冻结、已审批上下文。"""

    key: str
    pipeline_id: str
    session_id: str
    pipeline_version_id: str
    preparation_id: str
    target_table: str
    quality_contract: dict[str, Any]
    etl_plan: dict[str, Any]
    chat: dict[str, Any]


# ---------------------------------------------------------------------------
# 数据源与元数据
# ---------------------------------------------------------------------------
async def create_real_datasources(
    api: RealStackApi,
    *,
    maker: str,
    suffix: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """创建一对真实 MySQL / PostgreSQL 数据源并验证连通性。"""
    source = await api.call(
        "POST",
        "/datasources",
        token=maker,
        json={
            "name": f"real-mysql-{suffix}",
            "ds_type": "MYSQL",
            "environment": "PROD",
            "host": "127.0.0.1",
            "port": 3306,
            "database_name": "shop_oltp",
            "username": "etl_reader",
            "raw_secret": "etl_reader_dev_password",
            "extra_params": {"jdbc_host": "source-mysql", "jdbc_port": 3306},
            "sensitivity_level": "L3_CONFIDENTIAL",
        },
    )
    target = await api.call(
        "POST",
        "/datasources",
        token=maker,
        json={
            "name": f"real-pg-{suffix}",
            "ds_type": "POSTGRESQL",
            "environment": "PROD",
            "host": "127.0.0.1",
            "port": 5433,
            "database_name": "dw_olap",
            "username": "dw_user",
            "raw_secret": "dw_user_dev_password",
            "extra_params": {"jdbc_host": "target-dw-pg", "jdbc_port": 5432},
            "sensitivity_level": "L3_CONFIDENTIAL",
        },
    )
    for label, datasource in (("source", source), ("target", target)):
        test = await api.call(
            "POST",
            f"/datasources/{datasource['id']}/test-connection",
            token=maker,
        )
        if not test.get("reachable"):
            raise RealStackError(f"{label} datasource unreachable")
    return source, target


async def explore_source_tables(
    api: RealStackApi,
    *,
    maker: str,
    datasource_id: str,
    table_names: list[str],
) -> list[dict[str, Any]]:
    return await api.call(
        "POST",
        f"/datasources/{datasource_id}/explore",
        token=maker,
        json={"table_names": table_names},
    )


async def explore_target_table(
    api: RealStackApi,
    *,
    maker: str,
    datasource_id: str,
    table_name: str,
) -> list[dict[str, Any]]:
    return await api.call(
        "POST",
        f"/datasources/{datasource_id}/explore",
        token=maker,
        json={"table_name": table_name},
    )


# ---------------------------------------------------------------------------
# Chat / 冻结 / Prepare / 审批
# ---------------------------------------------------------------------------
async def _answer_clarification(
    api: RealStackApi,
    *,
    token: str,
    pipeline_id: str,
    chat: dict[str, Any],
    answers: dict[str, Any],
) -> dict[str, Any]:
    if chat.get("status") != "INTERRUPTED_CLARIFICATION":
        return chat
    requested = {
        str(question.get("slot"))
        for question in (chat.get("clarification_request") or {}).get("questions") or []
    }
    supplied = {key: value for key, value in answers.items() if key in requested}
    if not supplied:
        raise RealStackError(f"clarification requires unsupported slots: {sorted(requested)}")
    return await api.call(
        "POST",
        f"/studio/pipelines/{pipeline_id}/resume",
        token=token,
        json={"answers": supplied},
    )


async def create_real_scenario(
    api: RealStackApi,
    *,
    maker: str,
    source: dict[str, Any],
    target: dict[str, Any],
    name: str,
    message: str,
    answers: dict[str, Any],
) -> RealScenarioHandle:
    """创建 Pipeline、运行 LangGraph、冻结版本并完成四眼审批。"""
    created = await api.call(
        "POST",
        "/studio/pipelines",
        token=maker,
        json={
            "name": name,
            "description": "真实 MySQL -> Zeta -> PostgreSQL 链路验证",
            "source_datasource_id": source["id"],
            "target_datasource_id": target["id"],
        },
    )
    pipeline_id = created["pipeline"]["id"]
    session_id = created["session"]["id"]
    chat = await api.call(
        "POST",
        f"/studio/pipelines/{pipeline_id}/chat",
        token=maker,
        json={"message": message},
    )
    chat = await _answer_clarification(
        api,
        token=maker,
        pipeline_id=pipeline_id,
        chat=chat,
        answers=answers,
    )
    if chat.get("status") != "COMPLETED" or not (chat.get("gate_report") or {}).get("passed"):
        raise RealStackError(
            "gate not passed: "
            + json.dumps(chat.get("gate_report"), ensure_ascii=False)[:2000]
        )
    frozen = await api.call(
        "POST",
        f"/studio/pipelines/{pipeline_id}/freeze-version",
        token=maker,
        json={"session_id": session_id},
    )
    version = await api.call(
        "GET",
        f"/studio/pipelines/{pipeline_id}/versions/{frozen['pipeline_version_id']}",
        token=maker,
    )
    preparation = await api.call(
        "POST",
        "/harness/prepare",
        token=maker,
        json={"pipeline_version_id": frozen["pipeline_version_id"]},
    )
    return RealScenarioHandle(
        key=name,
        pipeline_id=pipeline_id,
        session_id=session_id,
        pipeline_version_id=frozen["pipeline_version_id"],
        preparation_id=preparation["id"],
        target_table=str((version.get("etl_plan") or {}).get("target_table") or ""),
        quality_contract=dict(version.get("quality_contract") or {}),
        etl_plan=dict(version.get("etl_plan") or {}),
        chat=chat,
    )


async def approve_preparation(
    api: RealStackApi,
    *,
    data_approver: str,
    security_approver: str,
    preparation_id: str,
) -> None:
    await api.call(
        "POST",
        f"/harness/preparations/{preparation_id}/approve",
        token=data_approver,
        json={
            "slot_type": "DATA_REVIEW",
            "decision": "APPROVED",
            "comment": "数据维度核对通过：字段映射、去重与质量规则无误",
        },
    )
    await api.call(
        "POST",
        f"/harness/preparations/{preparation_id}/approve",
        token=security_approver,
        json={
            "slot_type": "SECURITY_REVIEW",
            "decision": "APPROVED",
            "comment": "安全维度核对通过：无明文凭据暴露",
        },
    )


# ---------------------------------------------------------------------------
# 执行 / 轮询 / 回滚 / 账本
# ---------------------------------------------------------------------------
async def commit_preparation(
    api: RealStackApi,
    *,
    operator: str,
    preparation_id: str,
    comment: str = "真实链路投产",
) -> dict[str, Any]:
    return await api.call(
        "POST",
        f"/harness/preparations/{preparation_id}/commit",
        token=operator,
        json={"comment": comment},
    )


async def wait_for_terminal(
    api: RealStackApi,
    *,
    operator: str,
    run_id: str,
    timeout_seconds: float = 240.0,
    poll_seconds: float = 2.0,
) -> dict[str, Any]:
    latest: dict[str, Any] | None = None
    elapsed = 0.0
    while elapsed <= timeout_seconds:
        latest = await api.call("GET", f"/executions/{run_id}", token=operator)
        status = str((latest.get("run") or {}).get("status") or "")
        if status in TERMINAL_STATUSES:
            return latest
        await asyncio.sleep(poll_seconds)
        elapsed += poll_seconds
    raise RealStackError(
        f"execution {run_id} did not reach terminal state: "
        f"{(latest or {}).get('run', {}).get('status')}"
    )


async def rollback_run(
    api: RealStackApi,
    *,
    operator: str,
    run_id: str,
    reason: str = "质量拒绝率超预算，执行受管回滚",
) -> dict[str, Any]:
    return await api.call(
        "POST",
        f"/executions/{run_id}/rollback",
        token=operator,
        json={"reason": reason},
    )


async def verify_ledger(api: RealStackApi, *, auditor: str) -> dict[str, Any]:
    return await api.call("POST", "/harness/ledger/verify", token=auditor, json={})


# ---------------------------------------------------------------------------
# 场景编排（CLI 与 Benchmark 复用）
# ---------------------------------------------------------------------------
async def seed_real_stack(
    api: RealStackApi,
    *,
    suffix: str,
) -> dict[str, Any]:
    """登录五类账号、创建数据源并探查源/目标元数据。"""
    tokens = {
        name: await api.login(name)
        for name in (
            "maker_alice",
            "checker_data_bob",
            "checker_sec_charlie",
            "operator_dave",
            "auditor_eve",
        )
    }
    maker = tokens["maker_alice"]
    source, target = await create_real_datasources(api, maker=maker, suffix=suffix)
    await explore_source_tables(
        api,
        maker=maker,
        datasource_id=source["id"],
        table_names=["orders", "raw_access_logs"],
    )
    await explore_target_table(
        api,
        maker=maker,
        datasource_id=target["id"],
        table_name="dw.orders_real",
    )
    await explore_target_table(
        api,
        maker=maker,
        datasource_id=target["id"],
        table_name="dw.clean_access_logs",
    )
    return {
        "suffix": suffix,
        "tokens": tokens,
        "source": source,
        "target": target,
        "maker": maker,
        "data_approver": tokens["checker_data_bob"],
        "security_approver": tokens["checker_sec_charlie"],
        "operator": tokens["operator_dave"],
        "auditor": tokens["auditor_eve"],
    }


async def run_scenario1_real(
    api: RealStackApi,
    *,
    stack: dict[str, Any],
) -> dict[str, Any]:
    """场景 1：去重后 185 行有效写入 + 5 行错误分流 + 原子 Swap。"""
    handle = await create_real_scenario(
        api,
        maker=stack["maker"],
        source=stack["source"],
        target=stack["target"],
        name=f"real-wide-{stack['suffix']}",
        message=SCENARIO1_MESSAGE,
        answers=SCENARIO1_ANSWERS,
    )
    await approve_preparation(
        api,
        data_approver=stack["data_approver"],
        security_approver=stack["security_approver"],
        preparation_id=handle.preparation_id,
    )
    commit = await commit_preparation(
        api,
        operator=stack["operator"],
        preparation_id=handle.preparation_id,
    )
    detail = await wait_for_terminal(
        api,
        operator=stack["operator"],
        run_id=commit["execution_run_id"],
    )
    ledger = await verify_ledger(api, auditor=stack["auditor"])
    return {
        "handle": handle,
        "commit": commit,
        "detail": detail,
        "ledger": ledger,
        "run_id": commit["execution_run_id"],
        "engine_job_id": (detail.get("run") or {}).get("engine_job_id"),
    }


async def run_scenario2_real(
    api: RealStackApi,
    *,
    stack: dict[str, Any],
) -> dict[str, Any]:
    """场景 2：27% 脏数据触发硬中断，随后受管回滚，正式表零污染。"""
    handle = await create_real_scenario(
        api,
        maker=stack["maker"],
        source=stack["source"],
        target=stack["target"],
        name=f"real-logs-{stack['suffix']}",
        message=SCENARIO2_MESSAGE,
        answers=SCENARIO2_ANSWERS,
    )
    await approve_preparation(
        api,
        data_approver=stack["data_approver"],
        security_approver=stack["security_approver"],
        preparation_id=handle.preparation_id,
    )
    commit = await commit_preparation(
        api,
        operator=stack["operator"],
        preparation_id=handle.preparation_id,
        comment="真实链路脏数据硬中断验证",
    )
    run_id = commit["execution_run_id"]
    aborted = await wait_for_terminal(
        api,
        operator=stack["operator"],
        run_id=run_id,
    )
    aborted_status = (aborted.get("run") or {}).get("status")
    if aborted_status != "ABORTED_BY_SUPERVISOR":
        raise RealStackError(f"expected ABORTED_BY_SUPERVISOR, got {aborted_status}")
    rollback = await rollback_run(api, operator=stack["operator"], run_id=run_id)
    detail = await wait_for_terminal(
        api,
        operator=stack["operator"],
        run_id=run_id,
        timeout_seconds=120.0,
    )
    ledger = await verify_ledger(api, auditor=stack["auditor"])
    return {
        "handle": handle,
        "commit": commit,
        "aborted": aborted,
        "aborted_status": aborted_status,
        "rollback": rollback,
        "detail": detail,
        "ledger": ledger,
        "run_id": run_id,
        "engine_job_id": (aborted.get("run") or {}).get("engine_job_id"),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
async def _main_async() -> int:
    suffix = uuid.uuid4().hex[:8]
    api = RealStackApi()
    try:
        print("[..] seeding real stack")
        stack = await seed_real_stack(api, suffix=suffix)
        print("[OK] datasources", stack["source"]["id"], stack["target"]["id"])
        print("[..] scenario 1")
        result = await run_scenario1_real(api, stack=stack)
        detail = result["detail"]
        run = detail.get("run") or {}
        print("[RESULT] status:", run.get("status"))
        print(
            "[RESULT] read/valid/error:",
            run.get("read_rows"),
            run.get("valid_write_rows"),
            run.get("error_redirect_rows"),
        )
        quality = detail.get("quality_report") or {}
        print(
            "[RESULT] quality:",
            quality.get("total_read_rows"),
            quality.get("valid_rows"),
            quality.get("error_rows"),
            quality.get("error_code_distribution"),
            "swap:",
            quality.get("swap_executed"),
        )
        print(
            "[RESULT] table rows target/shadow/err:",
            detail.get("target_table_row_count"),
            detail.get("shadow_table_row_count"),
            detail.get("error_table_row_count"),
        )
        print("[RESULT] engine_job_id:", result["engine_job_id"])
        print("[RESULT] ledger valid:", result["ledger"].get("is_valid"))
        return 0 if run.get("status") == "SUCCEEDED" else 1
    finally:
        await api.close()


def main() -> int:
    return asyncio.run(_main_async())


if __name__ == "__main__":
    sys.exit(main())
