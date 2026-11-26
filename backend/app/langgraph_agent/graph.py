"""LangGraph 编排状态机：意图召回、意图解析、计划生成、确定性门禁与有限自动修复。

图结构::

    START -> intent_recall -> intent_parser -> plan_generator -> deterministic_gate
      deterministic_gate: 通过 -> END；可修复 -> auto_repair -> 门禁；否则 -> human_review
      human_review: 重新生成 -> plan_generator；放弃 -> END

生产环境通过 :func:`build_postgres_graph` 挂载 ``AsyncPostgresSaver``，把每个节点的状态
持久化到 PostgreSQL Checkpoint；测试与本地开发默认使用 ``InMemorySaver``（显式传入或
不传 checkpointer 时），便于离线 CI 验证 ``interrupt`` / ``Command(resume=...)`` 语义。

门禁结果通过错误字典中的 ``repairable`` 与 ``severity`` 字段驱动路由，因此无需在状态里
额外引入不可序列化的门禁对象。
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import partial
from typing import Any, Final

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from app.core.observability import record_gate_metrics
from app.langgraph_agent.llm_provider import LlmRouter, SpecialistRole, StructuredLlmClient
from app.langgraph_agent.nodes.auto_repair import auto_repair_node
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateSeverity,
    GateValidationResult,
)
from app.langgraph_agent.nodes.intent_parser import intent_parser_node
from app.langgraph_agent.nodes.intent_recall import intent_recall_node
from app.langgraph_agent.nodes.plan_generator import plan_generator_node
from app.langgraph_agent.state import MAX_REPAIR_ITERATIONS, EtlGraphState, GraphNodeName
from app.models.enums import ConversationWorkflowStatusEnum
from app.schemas.etl_plan import EtlPlan, QualityContract

__all__ = [
    "GraphConfigurationError",
    "GraphRuntime",
    "HUMAN_REVIEW_NODE",
    "build_etl_graph",
    "build_postgres_graph",
    "deterministic_gate_node",
    "human_review_node",
    "open_postgres_checkpointer",
    "postgres_checkpointer",
    "route_after_gate",
    "route_after_human_review",
]

logger = logging.getLogger(__name__)

DatasourceResolver = Callable[[str], Any]

HUMAN_REVIEW_NODE: Final[str] = "human_review"
_AUTO_REPAIR_NO_PROGRESS: Final[str] = "AUTO_REPAIR_NO_PROGRESS"
_GATE_REPAIR_EXHAUSTED: Final[str] = "GATE_REPAIR_EXHAUSTED"


class GraphConfigurationError(RuntimeError):
    """编排图配置错误（checkpointer 不可用等）。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True, slots=True)
class GraphRuntime:
    """图运行时依赖：数据源解析器、可选 LLM 客户端/路由与自动修复上限。"""

    datasource_resolver: DatasourceResolver
    llm_client: StructuredLlmClient | None = None
    llm_router: LlmRouter | None = None
    max_repair_iterations: int = MAX_REPAIR_ITERATIONS

    def __post_init__(self) -> None:
        if not callable(self.datasource_resolver):
            raise GraphConfigurationError(
                "DATASOURCE_RESOLVER_INVALID",
                "datasource_resolver 必须是可调用对象",
            )
        if self.max_repair_iterations < 0:
            raise GraphConfigurationError(
                "MAX_REPAIR_ITERATIONS_INVALID",
                "max_repair_iterations 不得为负数",
            )
        if self.llm_router is None:
            object.__setattr__(
                self,
                "llm_router",
                LlmRouter.from_single_client(self.llm_client),
            )
        elif self.llm_client is None:
            object.__setattr__(
                self,
                "llm_client",
                self.llm_router.client_for(SpecialistRole.PLAN_SYNTHESIS),
            )


async def deterministic_gate_node(state: EtlGraphState) -> dict[str, Any]:
    """LangGraph 节点：调用确定性静态门禁，并把结果写入状态快照。"""
    plan_payload = state.get("candidate_etl_plan")
    quality_payload = state.get("candidate_quality_contract")
    hocon_text = state.get("candidate_hocon") or ""
    if not isinstance(plan_payload, Mapping) or not isinstance(quality_payload, Mapping):
        raise ValueError("候选 EtlPlan / QualityContract 缺失，无法执行确定性门禁")
    if not isinstance(hocon_text, str) or not hocon_text.strip():
        raise ValueError("候选 HOCON 缺失，无法执行确定性门禁")

    plan = EtlPlan.model_validate(plan_payload)
    quality = QualityContract.model_validate(quality_payload)
    source_profiles = list(state.get("source_profile_snapshot") or [])
    target_profile = state.get("target_profile_snapshot") or None

    result: GateValidationResult = DeterministicStaticGate.validate(
        plan,
        hocon_text,
        source_profiles,
        target_profile,
        quality,
        intent_text=state.get("user_request"),
    )
    status = (
        ConversationWorkflowStatusEnum.COMPLETED.value
        if result.passed
        else ConversationWorkflowStatusEnum.RUNNING.value
    )
    record_gate_metrics(result.passed)
    return {
        **result.to_state_snapshot(),
        "workflow_status": status,
        "messages": [
            {
                "role": "GATE_REPORT",
                "content": (
                    f"门禁{'通过' if result.passed else '未通过'}："
                    f"errors={len(result.errors)}，warnings={len(result.warnings)}，"
                    f"ast_digest={result.ast_digest[:12]}…"
                ),
            }
        ],
    }


def route_after_gate(
    state: EtlGraphState,
    *,
    max_repair_iterations: int = MAX_REPAIR_ITERATIONS,
) -> str:
    """门禁后的确定性路由：END / auto_repair / human_review。"""
    if state.get("gate_passed"):
        return END
    if state.get("last_error") == _AUTO_REPAIR_NO_PROGRESS:
        return HUMAN_REVIEW_NODE
    errors = [
        error for error in (state.get("gate_validation_errors") or []) if isinstance(error, Mapping)
    ]
    if not errors:
        return HUMAN_REVIEW_NODE
    if any(error.get("severity") == GateSeverity.P0_BLOCKED.value for error in errors):
        return HUMAN_REVIEW_NODE
    if not all(bool(error.get("repairable")) for error in errors):
        return HUMAN_REVIEW_NODE
    if int(state.get("repair_iteration_count") or 0) >= max_repair_iterations:
        return HUMAN_REVIEW_NODE
    return GraphNodeName.AUTO_REPAIR.value


def route_after_human_review(state: EtlGraphState) -> str:
    """人工确认后的路由：放弃则结束，否则带着人工补充槽位重新生成计划。"""
    if state.get("last_error") == _GATE_REPAIR_EXHAUSTED:
        return END
    if state.get("workflow_status") == ConversationWorkflowStatusEnum.GATE_FAILED.value:
        return END
    return GraphNodeName.PLAN_GENERATOR.value


async def human_review_node(state: EtlGraphState) -> dict[str, Any]:
    """LangGraph 节点：自动修复耗尽或不可修复时，挂起等待人工决策。"""
    gate_errors = [
        error for error in (state.get("gate_validation_errors") or []) if isinstance(error, Mapping)
    ]
    payload = {
        "request_id": "gate-review",
        "reason": _GATE_REPAIR_EXHAUSTED,
        "questions": [
            {
                "question_id": "gate_resolution",
                "slot": "gate_resolution",
                "prompt": "门禁在自动修复后仍未通过，请选择处理方式",
                "kind": "SINGLE_SELECT",
                "options": ["RETRY_PLAN_GENERATION", "ABORT"],
                "required": True,
            }
        ],
        "gate_errors": gate_errors,
    }

    while True:
        answer = interrupt(payload)
        data = answer if isinstance(answer, Mapping) else {}
        action = str(data.get("action") or "").upper()
        if action == "ABORT":
            return {
                "workflow_status": ConversationWorkflowStatusEnum.GATE_FAILED.value,
                "last_error": _GATE_REPAIR_EXHAUSTED,
                "messages": [
                    {
                        "role": "SYSTEM",
                        "content": "人工确认放弃本次计划，工作流进入 GATE_FAILED",
                    }
                ],
            }
        if action in {"RETRY", "RETRY_PLAN_GENERATION"}:
            fixes = data.get("fixes")
            merged = dict(state.get("clarification_answers") or {})
            if isinstance(fixes, Mapping):
                merged.update(fixes)
            return {
                "clarification_answers": merged,
                "repair_iteration_count": 0,
                "gate_passed": False,
                "gate_validation_errors": [],
                "gate_validation_warnings": [],
                "gate_ast_digest": "",
                "last_error": None,
                "workflow_status": ConversationWorkflowStatusEnum.RUNNING.value,
                "messages": [
                    {
                        "role": "SYSTEM",
                        "content": "人工选择重新生成计划，已重置自动修复计数",
                    }
                ],
            }
        # 非法回答：再次挂起并重复同一表单（interrupt 已暂停，不会忙等）
        continue


def build_etl_graph(
    runtime: GraphRuntime,
    *,
    checkpointer: Any | None = None,
) -> Any:
    """编译 LangGraph 状态机；未显式传入 checkpointer 时使用 InMemorySaver。"""
    if not isinstance(runtime, GraphRuntime):
        raise TypeError("runtime 必须是 GraphRuntime 实例")

    llm_router = (
        runtime.llm_router
        if runtime.llm_router is not None
        else LlmRouter.from_single_client(runtime.llm_client)
    )
    builder = StateGraph(EtlGraphState)
    builder.add_node(
        GraphNodeName.INTENT_RECALL.value,
        partial(
            intent_recall_node,
            llm_router=llm_router,
        ),
    )
    builder.add_node(GraphNodeName.INTENT_PARSER.value, intent_parser_node)
    builder.add_node(
        GraphNodeName.PLAN_GENERATOR.value,
        partial(
            plan_generator_node,
            datasource_resolver=runtime.datasource_resolver,
            llm_client=llm_router.client_for(SpecialistRole.PLAN_SYNTHESIS),
        ),
    )
    builder.add_node(GraphNodeName.DETERMINISTIC_GATE.value, deterministic_gate_node)
    builder.add_node(
        GraphNodeName.AUTO_REPAIR.value,
        partial(
            auto_repair_node,
            datasource_resolver=runtime.datasource_resolver,
            llm_router=llm_router,
        ),
    )
    builder.add_node(HUMAN_REVIEW_NODE, human_review_node)

    builder.add_edge(START, GraphNodeName.INTENT_RECALL.value)
    builder.add_edge(GraphNodeName.INTENT_RECALL.value, GraphNodeName.INTENT_PARSER.value)
    builder.add_edge(GraphNodeName.INTENT_PARSER.value, GraphNodeName.PLAN_GENERATOR.value)
    builder.add_edge(GraphNodeName.PLAN_GENERATOR.value, GraphNodeName.DETERMINISTIC_GATE.value)
    builder.add_conditional_edges(
        GraphNodeName.DETERMINISTIC_GATE.value,
        partial(
            route_after_gate,
            max_repair_iterations=runtime.max_repair_iterations,
        ),
        {
            GraphNodeName.AUTO_REPAIR.value: GraphNodeName.AUTO_REPAIR.value,
            HUMAN_REVIEW_NODE: HUMAN_REVIEW_NODE,
            END: END,
        },
    )
    builder.add_edge(
        GraphNodeName.AUTO_REPAIR.value,
        GraphNodeName.DETERMINISTIC_GATE.value,
    )
    builder.add_conditional_edges(
        HUMAN_REVIEW_NODE,
        route_after_human_review,
        {
            GraphNodeName.PLAN_GENERATOR.value: GraphNodeName.PLAN_GENERATOR.value,
            END: END,
        },
    )

    saver = checkpointer if checkpointer is not None else InMemorySaver()
    return builder.compile(checkpointer=saver)


async def open_postgres_checkpointer(
    dsn: str,
    *,
    min_size: int = 2,
    max_size: int = 10,
    pool_timeout: float = 10.0,
) -> tuple[Any, Any]:
    """打开应用级 ``AsyncConnectionPool`` 并初始化一次 ``AsyncPostgresSaver``。"""
    if not isinstance(dsn, str) or not dsn.strip():
        raise GraphConfigurationError(
            "POSTGRES_DSN_MISSING",
            "必须提供非空的 PostgreSQL DSN",
        )
    if min_size < 1 or min_size > max_size:
        raise GraphConfigurationError(
            "CHECKPOINTER_POOL_CONFIG_INVALID",
            f"连接池大小配置非法: min_size={min_size}, max_size={max_size}",
        )
    try:
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
        from psycopg_pool import AsyncConnectionPool
    except ImportError as exc:
        raise GraphConfigurationError(
            "POSTGRES_CHECKPOINTER_UNAVAILABLE",
            "AsyncPostgresSaver 或 psycopg_pool 不可用："
            "请安装 langgraph-checkpoint-postgres 与 psycopg-pool",
        ) from exc

    pool = AsyncConnectionPool(
        conninfo=dsn.strip(),
        min_size=min_size,
        max_size=max_size,
        timeout=pool_timeout,
        open=False,
        kwargs={
            "autocommit": True,
            "prepare_threshold": 0,
            "connect_timeout": max(1, int(pool_timeout)),
        },
    )
    try:
        await pool.open(wait=True, timeout=pool_timeout)
        saver = AsyncPostgresSaver(pool)
        await saver.setup()
    except Exception:
        try:
            await pool.close()
        except Exception as close_exc:  # noqa: BLE001
            logger.warning(
                "postgres_checkpointer_pool_cleanup_failed error=%s",
                type(close_exc).__name__,
            )
        raise

    logger.info(
        "postgres_checkpointer_initialized min_size=%d max_size=%d",
        min_size,
        max_size,
    )
    return pool, saver


@asynccontextmanager
async def postgres_checkpointer(dsn: str) -> AsyncIterator[Any]:
    """创建并初始化 ``AsyncPostgresSaver``（生产 Checkpoint 持久化）。"""
    if not isinstance(dsn, str) or not dsn.strip():
        raise GraphConfigurationError(
            "POSTGRES_DSN_MISSING",
            "必须提供非空的 PostgreSQL DSN",
        )
    try:
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    except ImportError as exc:
        raise GraphConfigurationError(
            "POSTGRES_CHECKPOINTER_UNAVAILABLE",
            "AsyncPostgresSaver 不可用：请安装 langgraph-checkpoint-postgres 及 libpq",
        ) from exc
    async with AsyncPostgresSaver.from_conn_string(dsn.strip()) as saver:
        await saver.setup()
        yield saver


@asynccontextmanager
async def build_postgres_graph(
    runtime: GraphRuntime,
    *,
    dsn: str,
) -> AsyncIterator[Any]:
    """生产入口：编译挂载 ``AsyncPostgresSaver`` 的状态机。"""
    async with postgres_checkpointer(dsn) as saver:
        yield build_etl_graph(runtime, checkpointer=saver)
