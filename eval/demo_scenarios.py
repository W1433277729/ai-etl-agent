"""两大核心演示业务场景的一键种子初始化与端到端闭环编排（T6.1）。

场景 1 —— MySQL → 数仓业务宽表增量同步与投产：

1. 探查源端 ``users``（100 行，含手机号/身份证/邮箱/姓名 PII）与 ``orders``
   （200 行，含 10 条重复主键与 5 条负数金额）；
2. Maker 用自然语言描述诉求，LangGraph 状态机因「多表汇总缺少去重排序键」触发
   ``interrupt`` 澄清；
3. Maker 确认「按 ``order_id`` 分组、``updated_at DESC`` 保留最新一条」后从
   Checkpoint 恢复，确定性静态门禁通过并冻结 SHA256 ``PipelineVersion``；
4. ``Prepare`` 生成 P3 准备单 → Checker1(Bob)/Checker2(Charlie) 四眼独立审批 →
   Operator(Dave) ``Commit`` 签发 Ed25519 单次 Capability；
5. Worker 执行：190 条去重后记录中 185 条有效写入影子表、5 条负数金额分流到错误表
   （拒绝率 ``5/190 = 2.63% <= 20%``），质量达标后原子 Swap 上线
   （正式表 185 行 / 影子表 0 行 / 错误表 5 行），全程写入不可篡改证据账本。

场景 2 —— 海量日志同步脏数据超 20% 预算硬中断与受管回滚：

1. 源端 ``raw_access_logs`` 中 27% 的 ``response_latency_ms`` 为非法字符串
   ``TIMEOUT_CORRUPTED``；
2. 冻结版本、四眼审批、Commit 启动后，``RuntimeSupervisor`` 检测到
   ``135/500 = 27% > 20%``，立即 ``ABORTED_BY_SUPERVISOR`` 硬中断并阻止原子 Swap；
3. ``RootCauseDiagnoser`` 生成可解释根因诊断（主导错误码
   ``ERR_INVALID_LATENCY_FORMAT``）；
4. Operator 触发受管回滚：清空影子表未发布脏数据，正式表零污染，状态 ``ROLLED_BACK``。

**架构红线**：本模块只做编排，不搬运业务全量表数据；所有数据面读写都经
``SeaTunnelZetaClient``（嵌入式流式 Runner 或 Zeta REST）完成，所有副作用都经
``ToolBroker`` 与受管工作流执行；演示数据集为确定性 SQLite 文件库，可在无 Docker
的 CI 中 100% 复现（生产等价靶场见 ``deploy/docker-compose.yml``）。
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol

from langgraph.types import Command
from sqlalchemy import inspect as sa_inspect

from app import models as _models  # noqa: F401  # 注册全部模型，保证外键可解析
from app.core.crypto_canonical import Ed25519KeyManager
from app.core.security import UserContext
from app.harness.approval_service import ApprovalService
from app.harness.capability_issuer import CapabilityIssuer, CapabilityVerifier
from app.harness.evidence_ledger import EvidenceLedgerService
from app.harness.outbox_service import OutboxService
from app.harness.pdp import PolicyDecisionPoint
from app.harness.tool_broker import ReplayGuard, ToolBroker
from app.langgraph_agent.graph import GraphRuntime, build_etl_graph
from app.langgraph_agent.state import build_initial_state
from app.models.enums import (
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    ExecutionStatusEnum,
    GateStatusEnum,
    PipelineStatusEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.schemas.etl_plan import (
    EtlPlan,
    QualityContract,
    QualityRule,
    RuntimeSupervisionContract,
)
from app.schemas.studio import build_schema_mapping_snapshot, compute_pipeline_version_sha256
from app.worker.seatunnel_client import (
    ExecutionMode,
    SeaTunnelZetaClient,
    SqliteStreamingConnection,
    resolve_connection,
)
from app.worker.tasks import (
    ExecutionOutcome,
    ExecutionStore,
    SqlAlchemyExecutionStore,
    WorkerContext,
    execute_pipeline_workflow,
    outbox_relay_workflow,
    rollback_execution_workflow,
)

__all__ = [
    "ARTIFACT_VERSION_FROZEN",
    "DEMO_PERSONAS",
    "SCENARIO1_MAKER_REQUEST",
    "SCENARIO1_TARGET_TABLE",
    "SCENARIO2_MAKER_REQUEST",
    "SCENARIO2_TARGET_TABLE",
    "DemoDataset",
    "DemoEnvironment",
    "DemoScenarioResult",
    "PlanGenerationOutcome",
    "ScenarioArtifacts",
    "SqlAlchemyDemoStore",
    "approve_and_commit",
    "build_graph_profiles",
    "count_table_rows",
    "demo_tenant_id",
    "freeze_pipeline_version",
    "generate_plan_via_graph",
    "run_scenario1",
    "run_scenario2",
    "seed_demo_dataset",
    "seed_demo_environment",
]

#: 版本冻结账本事件（与 Studio 的冻结动作保持同一事件名）。
ARTIFACT_VERSION_FROZEN: Final[str] = "ARTIFACT_VERSION_FROZEN"

SCENARIO1_TARGET_TABLE: Final[str] = "user_orders_wide"
SCENARIO2_TARGET_TABLE: Final[str] = "clean_access_logs"

SCENARIO1_MAKER_REQUEST: Final[str] = (
    "将业务库订单表 orders 与用户表 users 按 user_id 关联汇总为目标宽表 "
    "user_orders_wide，过滤掉负数订单金额"
)
SCENARIO2_MAKER_REQUEST: Final[str] = (
    "把访问日志表 raw_access_logs 清洗后同步到 clean_access_logs，"
    "只保留 response_latency_ms 合法的记录"
)

#: Maker 在澄清卡片中确认的槽位（按 ``order_id`` 分组 + ``updated_at`` 取最新）。
SCENARIO1_CLARIFICATION_ANSWERS: Final[dict[str, Any]] = {
    "dedup_partition_keys": ["order_id"],
    "dedup_order_by_column": "updated_at",
    "dedup_order_direction": "DESC",
}

DEMO_PERSONAS: Final[dict[str, tuple[str, RoleEnum]]] = {
    "maker": ("maker_alice", RoleEnum.MAKER),
    "data_approver": ("checker_data_bob", RoleEnum.DATA_APPROVER),
    "security_approver": ("checker_sec_charlie", RoleEnum.SECURITY_APPROVER),
    "operator": ("operator_dave", RoleEnum.OPERATOR),
    "auditor": ("auditor_eve", RoleEnum.AUDITOR),
}

#: 演示环境专用的占位口令：仅用于本地 SQLite 仿真库，写入 ``SecretProvider`` 后
#: 数据库只保留 AES-256-GCM 密文。它们不是任何真实系统的凭据。
DEMO_SCENARIO1_SOURCE_SECRET: Final[str] = "Demo-Source-Secret-1"  # noqa: S105
DEMO_SCENARIO1_TARGET_SECRET: Final[str] = "Demo-Target-Secret-1"  # noqa: S105
DEMO_SCENARIO2_SOURCE_SECRET: Final[str] = "Demo-Source-Secret-2"  # noqa: S105
DEMO_SCENARIO2_TARGET_SECRET: Final[str] = "Demo-Target-Secret-2"  # noqa: S105

#: 场景 1 源端元数据快照（与 ``deploy/init_sql/02_source_mysql_seed.sql`` 对齐）。
SCENARIO1_SOURCE_PROFILES: Final[tuple[dict[str, Any], ...]] = (
    {
        "table_name": "orders",
        "columns": [
            {"name": "order_id", "data_type": "BIGINT", "nullable": False},
            {"name": "user_id", "data_type": "BIGINT", "nullable": False},
            {"name": "order_amount", "data_type": "DECIMAL(18,2)", "nullable": False},
            {"name": "order_status", "data_type": "VARCHAR(32)", "nullable": False},
            {"name": "order_source", "data_type": "VARCHAR(32)"},
            {"name": "updated_at", "data_type": "DATETIME(6)", "nullable": False},
        ],
        "primary_keys": ["id"],
        "approx_row_count": 200,
    },
    {
        "table_name": "users",
        "columns": [
            {"name": "id", "data_type": "BIGINT", "nullable": False},
            {"name": "username", "data_type": "VARCHAR(64)", "nullable": False},
            {"name": "full_name", "data_type": "VARCHAR(64)", "nullable": False},
            {"name": "phone", "data_type": "VARCHAR(20)", "nullable": False},
            {"name": "id_card", "data_type": "VARCHAR(18)", "nullable": False},
            {"name": "email", "data_type": "VARCHAR(128)", "nullable": False},
            {"name": "city", "data_type": "VARCHAR(64)"},
            {"name": "status", "data_type": "TINYINT"},
            {"name": "updated_at", "data_type": "DATETIME(6)"},
        ],
        "primary_keys": ["id"],
        "approx_row_count": 100,
    },
)

SCENARIO1_SOURCE_PII_COLUMNS: Final[dict[str, list[dict[str, Any]]]] = {
    "users": [
        {"column": "full_name", "pii_type": "PERSON_NAME"},
        {"column": "phone", "pii_type": "PHONE"},
        {"column": "id_card", "pii_type": "ID_CARD"},
        {"column": "email", "pii_type": "EMAIL"},
    ]
}

#: 场景 1 目标端宽表快照（与 ``deploy/init_sql/03_target_dw_init.sql`` 对齐）。
SCENARIO1_TARGET_PROFILE: Final[dict[str, Any]] = {
    "table_name": "user_orders_wide",
    "columns": [
        {"name": "order_id", "data_type": "BIGINT", "nullable": False},
        {"name": "user_id", "data_type": "BIGINT", "nullable": False},
        {"name": "user_name", "data_type": "VARCHAR(64)", "nullable": False},
        {"name": "phone", "data_type": "VARCHAR(20)"},
        {"name": "email", "data_type": "VARCHAR(128)"},
        {"name": "order_amount", "data_type": "NUMERIC(18,2)", "nullable": False},
        {"name": "order_status", "data_type": "VARCHAR(32)", "nullable": False},
        {"name": "order_source", "data_type": "VARCHAR(32)"},
        {"name": "updated_at", "data_type": "TIMESTAMPTZ", "nullable": False},
    ],
    "primary_keys": ["order_id"],
}

SCENARIO2_SOURCE_PROFILES: Final[tuple[dict[str, Any], ...]] = (
    {
        "table_name": "raw_access_logs",
        "columns": [
            {"name": "id", "data_type": "BIGINT", "nullable": False},
            {"name": "log_ts", "data_type": "DATETIME(6)", "nullable": False},
            {"name": "user_id", "data_type": "BIGINT"},
            {"name": "client_ip", "data_type": "VARCHAR(45)"},
            {"name": "request_path", "data_type": "VARCHAR(255)"},
            {"name": "http_status", "data_type": "INT"},
            {"name": "response_latency_ms", "data_type": "VARCHAR(32)", "nullable": False},
            {"name": "bytes_sent", "data_type": "BIGINT"},
        ],
        "primary_keys": ["id"],
        "approx_row_count": 500,
    },
)

SCENARIO2_TARGET_PROFILE: Final[dict[str, Any]] = {
    "table_name": "clean_access_logs",
    "columns": [
        {"name": "log_id", "data_type": "BIGINT", "nullable": False},
        {"name": "log_ts", "data_type": "TIMESTAMPTZ", "nullable": False},
        {"name": "user_id", "data_type": "BIGINT"},
        {"name": "client_ip", "data_type": "VARCHAR(45)"},
        {"name": "request_path", "data_type": "VARCHAR(255)"},
        {"name": "http_status", "data_type": "INT"},
        {"name": "response_latency_ms", "data_type": "VARCHAR(32)", "nullable": False},
        {"name": "bytes_sent", "data_type": "BIGINT"},
    ],
    "primary_keys": ["log_id"],
}

#: 场景 2 的质量规则：延迟字段必须是合法数字（``TIMEOUT_CORRUPTED`` 属于格式损坏）。
#: 该规则由 Maker 在「只保留 response_latency_ms 合法的记录」这一诉求中显式要求，
#: 会随 ``QualityContract`` 一起被冻结进不可变 ``PipelineVersion``。
SCENARIO2_LATENCY_RULE: Final[QualityRule] = QualityRule(
    rule_id="INVALID_LATENCY_FORMAT",
    column="response_latency_ms",
    sql_predicate="response_latency_ms <> 'TIMEOUT_CORRUPTED'",
    error_code="ERR_INVALID_LATENCY_FORMAT",
    description="响应延迟必须是合法数字，禁止 TIMEOUT_CORRUPTED 占位值",
)

#: 场景 1 期望的演示结果（与任务卡验收数字严格一致）。
SCENARIO1_EXPECTED_READ_ROWS: Final[int] = 190
SCENARIO1_EXPECTED_VALID_ROWS: Final[int] = 185
SCENARIO1_EXPECTED_ERROR_ROWS: Final[int] = 5
SCENARIO2_EXPECTED_READ_ROWS: Final[int] = 500
SCENARIO2_EXPECTED_ERROR_ROWS: Final[int] = 135


# ---------------------------------------------------------------------------
# 数据集
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class DemoDataset:
    """一次演示所需的四个真实 SQLite 文件库（源端 + 目标端 × 两个场景）。"""

    source_path: Path
    target_path: Path
    log_source_path: Path
    log_target_path: Path
    users_rows: int = 100
    orders_rows: int = 200
    orders_duplicate_rows: int = 10
    logs_rows: int = 500
    corrupted_log_rows: int = 135


def _sqlite_connect(path: Path) -> Any:
    import sqlite3

    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    return connection


def seed_demo_dataset(root: Path) -> DemoDataset:
    """确定性生成两个场景的源端与目标端数据集（可重复复现，无随机数）。

    场景 1：``users`` 100 行 + ``orders`` 200 行（``order_id=1`` 共 11 个版本，
    去掉 10 条重复后剩 190 个主键；其中 ``order_id=2..6`` 共 5 条负数金额）。
    场景 2：``raw_access_logs`` 500 行，其中 135 行（27%）延迟字段损坏。
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    dataset = DemoDataset(
        source_path=root / "demo_shop_source.db",
        target_path=root / "demo_dw_target.db",
        log_source_path=root / "demo_log_source.db",
        log_target_path=root / "demo_log_target.db",
    )
    for path in (
        dataset.source_path,
        dataset.target_path,
        dataset.log_source_path,
        dataset.log_target_path,
    ):
        if path.exists():
            path.unlink()

    _seed_shop_source(dataset.source_path)
    _seed_shop_target(dataset.target_path)
    _seed_log_source(dataset.log_source_path)
    _seed_log_target(dataset.log_target_path)
    return dataset


def _seed_shop_source(path: Path) -> None:
    connection = _sqlite_connect(path)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                full_name TEXT NOT NULL,
                phone TEXT NOT NULL,
                id_card TEXT NOT NULL,
                email TEXT NOT NULL,
                city TEXT,
                status INTEGER,
                updated_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                order_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                order_amount REAL NOT NULL,
                order_status TEXT NOT NULL,
                order_source TEXT,
                updated_at TEXT NOT NULL
            )
            """
        )
        user_rows: list[tuple[Any, ...]] = []
        for identifier in range(1, 101):
            phone = "13812345678" if identifier == 1 else f"139{10_000_000 + identifier * 137:08d}"
            user_rows.append(
                (
                    identifier,
                    f"user_{identifier:03d}",
                    f"客户{identifier:03d}",
                    phone,
                    f"11010119900101{identifier % 1000:03d}X",
                    f"user{identifier}@example.com",
                    "Shanghai",
                    1,
                    "2026-01-01T00:00:00",
                )
            )
        connection.executemany(
            "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            user_rows,
        )

        order_rows: list[tuple[Any, ...]] = []
        sequence = 0
        # order_id=1 共 11 个版本（其中 10 条为重复主键），最新版本金额 209.00 / PAID
        for version in range(1, 12):
            sequence += 1
            order_rows.append(
                (
                    sequence,
                    1,
                    1,
                    99.0 + version * 10,
                    "PAID" if version == 11 else "PENDING",
                    "WEB",
                    f"2026-01-01T00:{version:02d}:00",
                )
            )
        # 其余 189 条：order_id=2..190；order_id=2..6 为负数金额（错误表分流）
        for order_id in range(2, 191):
            sequence += 1
            amount = -10.0 * (order_id - 1) if 2 <= order_id <= 6 else 20.0 + order_id * 3.75
            order_rows.append(
                (
                    sequence,
                    order_id,
                    ((order_id - 1) % 100) + 1,
                    amount,
                    "REFUND_PENDING" if 2 <= order_id <= 6 else "PAID",
                    "WEB",
                    f"2026-01-02T00:{order_id % 60:02d}:00",
                )
            )
        connection.executemany(
            "INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)",
            order_rows,
        )
        connection.commit()
    finally:
        connection.close()


def _seed_shop_target(path: Path) -> None:
    connection = _sqlite_connect(path)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            """
            CREATE TABLE user_orders_wide (
                order_id INTEGER,
                user_id INTEGER,
                user_name TEXT,
                phone TEXT,
                email TEXT,
                order_amount NUMERIC,
                order_status TEXT,
                order_source TEXT,
                updated_at TEXT
            )
            """
        )
        connection.execute(
            "INSERT INTO user_orders_wide VALUES "
            "(9999, 1, '旧用户', '130****0000', 'o***@example.com', 1.0, 'PAID', 'WEB', "
            "'2025-12-01T00:00:00')"
        )
        connection.commit()
    finally:
        connection.close()


def _seed_log_source(path: Path) -> None:
    connection = _sqlite_connect(path)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            """
            CREATE TABLE raw_access_logs (
                id INTEGER PRIMARY KEY,
                log_ts TEXT NOT NULL,
                user_id INTEGER,
                client_ip TEXT,
                request_path TEXT,
                http_status INTEGER,
                response_latency_ms TEXT NOT NULL,
                bytes_sent INTEGER
            )
            """
        )
        rows: list[tuple[Any, ...]] = []
        for identifier in range(1, 501):
            corrupted = identifier % 100 < 27
            rows.append(
                (
                    identifier,
                    f"2026-02-01T{identifier % 24:02d}:{identifier % 60:02d}:00",
                    ((identifier - 1) % 100) + 1,
                    f"10.20.{identifier % 200}.{identifier % 250}",
                    "/api/v1/orders" if identifier % 2 else "/api/v1/users",
                    0 if corrupted else 200,
                    "TIMEOUT_CORRUPTED" if corrupted else str(20 + identifier % 380),
                    512 + identifier * 8,
                )
            )
        connection.executemany(
            "INSERT INTO raw_access_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        connection.commit()
    finally:
        connection.close()


def _seed_log_target(path: Path) -> None:
    connection = _sqlite_connect(path)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            """
            CREATE TABLE clean_access_logs (
                log_id INTEGER,
                log_ts TEXT,
                user_id INTEGER,
                client_ip TEXT,
                request_path TEXT,
                http_status INTEGER,
                response_latency_ms TEXT,
                bytes_sent INTEGER
            )
            """
        )
        connection.execute(
            "INSERT INTO clean_access_logs VALUES "
            "(999, '2026-01-01T00:00:00', 1, '10.0.0.1', '/api/v1/health', 200, '100', 42)"
        )
        connection.commit()
    finally:
        connection.close()


async def count_table_rows(database_path: Path, table: str) -> int:
    """复用生产连接抽象统计真实行数（表不存在返回 0）。"""
    connection = resolve_connection(database_path)
    try:
        if not await connection.table_exists(table):
            return 0
        return await connection.count_rows(table)
    finally:
        await connection.close()


# ---------------------------------------------------------------------------
# 种子存储端口（生产实现直接写 SQLAlchemy 会话）
# ---------------------------------------------------------------------------
class DemoSeedStore(ExecutionStore, Protocol):
    """演示种子写入端口（仅 I/O，全部字段由存储层自行实例化）。"""

    async def add_secret_reference(self, reference: Any) -> Any: ...

    async def add_datasource(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        ds_type: DataSourceTypeEnum,
        environment: EnvironmentEnum,
        host: str,
        port: int,
        database_name: str,
        username: str,
        secret_ref_id: uuid.UUID,
        sensitivity_level: SensitivityLevelEnum,
        extra_params: dict[str, Any],
        status: DataSourceStatusEnum,
    ) -> Any: ...

    async def add_metadata_profile(
        self,
        *,
        datasource_id: uuid.UUID,
        table_name: str,
        approx_row_count: int | None,
        pii_columns: list[dict[str, Any]],
        schema_snapshot: dict[str, Any],
    ) -> Any: ...

    async def add_pipeline(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        source_ds_id: uuid.UUID,
        target_ds_id: uuid.UUID,
        created_by: uuid.UUID,
    ) -> Any: ...

    async def add_pipeline_version(
        self,
        *,
        pipeline_id: uuid.UUID,
        version_no: int,
        version_sha256: str,
        etl_plan_json: dict[str, Any],
        hocon_content: str,
        quality_contract_json: dict[str, Any],
        supervision_contract_json: dict[str, Any],
        schema_mapping_json: dict[str, Any],
        gate_status: GateStatusEnum,
        gate_report_json: dict[str, Any],
        created_by: uuid.UUID,
        created_at: datetime,
    ) -> Any: ...


class SqlAlchemyDemoStore(SqlAlchemyExecutionStore):
    """演示种子的生产实现：直接向请求级 ``AsyncSession`` 写入 15 张核心表。"""

    async def add_secret_reference(self, reference: Any) -> Any:
        if not sa_inspect(reference).persistent:
            self.session.add(reference)
            await self.session.flush()
        return reference

    async def add_datasource(self, **fields: Any) -> Any:
        from app.models.datasource import DataSource

        record = DataSource(id=uuid.uuid4(), **fields)
        self.session.add(record)
        await self.session.flush()
        return record

    async def add_metadata_profile(self, **fields: Any) -> Any:
        from app.models.datasource import MetadataProfile

        record = MetadataProfile(
            id=uuid.uuid4(),
            explored_at=datetime.now(UTC),
            **fields,
        )
        self.session.add(record)
        await self.session.flush()
        return record

    async def add_pipeline(self, **fields: Any) -> Any:
        from app.models.pipeline import Pipeline

        record = Pipeline(
            id=uuid.uuid4(),
            status=PipelineStatusEnum.VERSION_FROZEN,
            current_version_id=None,
            description=None,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
            **fields,
        )
        self.session.add(record)
        await self.session.flush()
        return record

    async def add_pipeline_version(self, **fields: Any) -> Any:
        from app.models.pipeline import PipelineVersion

        record = PipelineVersion(id=uuid.uuid4(), **fields)
        self.session.add(record)
        await self.session.flush()
        return record


# ---------------------------------------------------------------------------
# 场景制品与运行结果
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class PlanGenerationOutcome:
    """一次 LangGraph 生成 + 门禁校验的完整结果。"""

    interrupted: bool
    clarification_request: dict[str, Any] | None
    clarification_answers: dict[str, Any]
    plan: EtlPlan
    quality: QualityContract
    supervision: RuntimeSupervisionContract
    hocon: str
    gate_passed: bool
    gate_report: dict[str, Any]
    repair_iterations: int


@dataclass(slots=True)
class ScenarioArtifacts:
    """一个场景的冻结制品与冻结版本。"""

    name: str
    source_ds: Any
    target_ds: Any
    pipeline: Any
    version: Any
    plan: EtlPlan
    quality: QualityContract
    supervision: RuntimeSupervisionContract
    hocon: str
    gate_report: dict[str, Any]
    attempt: PlanGenerationOutcome


@dataclass(slots=True)
class DemoEnvironment:
    """一次演示的完整运行环境（两个场景的制品 + Worker 上下文）。"""

    tenant_id: uuid.UUID
    store: DemoSeedStore
    dataset: DemoDataset
    users: dict[str, UserContext]
    key_manager: Ed25519KeyManager
    ledger: EvidenceLedgerService
    issuer: CapabilityIssuer
    verifier: CapabilityVerifier
    replay_guard: ReplayGuard
    outbox_service: OutboxService
    tool_broker: ToolBroker
    preparation_service: Any
    approval_service: ApprovalService
    redis: Any
    worker_context: WorkerContext
    scenario1: ScenarioArtifacts = field(default=None)  # type: ignore[assignment]
    scenario2: ScenarioArtifacts = field(default=None)  # type: ignore[assignment]


@dataclass(slots=True)
class DemoScenarioResult:
    """一次场景编排的最终结果（供 API 大盘与 pytest 断言使用）。"""

    scenario: str
    execution_run_id: uuid.UUID
    status: ExecutionStatusEnum
    read_rows: int
    valid_write_rows: int
    error_redirect_rows: int
    rejection_rate: float
    swap_executed: bool
    target_table_rows: int
    shadow_table_rows: int
    error_table_rows: int
    ledger_event_types: list[str]
    ledger_valid: bool
    ledger_head_hash: str
    diagnosis: dict[str, Any] | None = None
    clarification_request: dict[str, Any] | None = None
    artifact_sha256: str | None = None
    preparation_fingerprint: str | None = None
    rollback: ExecutionOutcome | None = None
    aborted_status: ExecutionStatusEnum | None = None
    error_code_distribution: dict[str, int] = field(default_factory=dict)
    engine_job_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "execution_run_id": str(self.execution_run_id),
            "status": self.status.value,
            "read_rows": self.read_rows,
            "valid_write_rows": self.valid_write_rows,
            "error_redirect_rows": self.error_redirect_rows,
            "rejection_rate": self.rejection_rate,
            "swap_executed": self.swap_executed,
            "target_table_rows": self.target_table_rows,
            "shadow_table_rows": self.shadow_table_rows,
            "error_table_rows": self.error_table_rows,
            "ledger_event_types": list(self.ledger_event_types),
            "ledger_valid": self.ledger_valid,
            "ledger_head_hash": self.ledger_head_hash,
            "diagnosis": dict(self.diagnosis or {}) or None,
            "clarification_request": self.clarification_request,
            "artifact_sha256": self.artifact_sha256,
            "preparation_fingerprint": self.preparation_fingerprint,
            "rollback": self.rollback.to_dict() if self.rollback is not None else None,
            "error_code_distribution": dict(self.error_code_distribution),
            "engine_job_id": self.engine_job_id,
        }


# ---------------------------------------------------------------------------
# LangGraph：自然语言 -> 澄清中断 -> 恢复 -> 门禁
# ---------------------------------------------------------------------------
def _interrupt_payloads(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    for item in result.get("__interrupt__") or []:
        value = getattr(item, "value", item)
        payloads.append(value if isinstance(value, dict) else {"value": value})
    return payloads


async def generate_plan_via_graph(
    *,
    pipeline_id: uuid.UUID,
    tenant_id: uuid.UUID,
    maker_id: uuid.UUID,
    user_request: str,
    source_ds: Any,
    target_ds: Any,
    source_profiles: Sequence[Mapping[str, Any]],
    target_profile: Mapping[str, Any],
    resume_answers: Mapping[str, Any] | None = None,
) -> PlanGenerationOutcome:
    """跑一遍完整的编排状态机（含缺参 interrupt 与 ``Command(resume)`` 恢复）。"""
    datasources = {str(source_ds.id): source_ds, str(target_ds.id): target_ds}
    graph = build_etl_graph(
        GraphRuntime(datasource_resolver=lambda datasource_id: datasources.get(datasource_id))
    )
    config = {"configurable": {"thread_id": f"demo-{pipeline_id}"}}
    state = build_initial_state(
        thread_id=f"demo-{pipeline_id}",
        pipeline_id=str(pipeline_id),
        tenant_id=str(tenant_id),
        maker_id=str(maker_id),
        user_request=user_request,
        source_datasource_id=str(source_ds.id),
        target_datasource_id=str(target_ds.id),
        source_profile_snapshot=[dict(item) for item in source_profiles],
        target_profile_snapshot=dict(target_profile),
        source_tables=[str(item["table_name"]) for item in source_profiles],
    )

    first = await graph.ainvoke(state, config)
    payloads = _interrupt_payloads(first)
    clarification = payloads[0] if payloads else None
    answers: dict[str, Any] = {}
    final: Mapping[str, Any] = first
    if clarification is not None:
        answers = dict(resume_answers or {})
        if not answers:
            raise ValueError("编排状态机要求澄清，但未提供 resume_answers")
        final = await graph.ainvoke(Command(resume=answers), config)
        if _interrupt_payloads(final):
            raise ValueError("澄清恢复后仍然中断：演示槽位未覆盖全部必填项")

    plan = EtlPlan.model_validate(dict(final["candidate_etl_plan"]))
    quality = QualityContract.model_validate(dict(final["candidate_quality_contract"]))
    supervision = RuntimeSupervisionContract.model_validate(
        dict(final["candidate_supervision_contract"])
    )
    gate_report = {
        "passed": bool(final.get("gate_passed")),
        "errors": list(final.get("gate_validation_errors") or []),
        "warnings": list(final.get("gate_validation_warnings") or []),
        "ast_digest": str(final.get("gate_ast_digest") or ""),
    }
    merged_answers: dict[str, Any] = {}
    if clarification is not None:
        merged_answers.update(SCENARIO1_CLARIFICATION_ANSWERS)
    merged_answers.update(answers)
    return PlanGenerationOutcome(
        interrupted=clarification is not None,
        clarification_request=clarification,
        clarification_answers=merged_answers,
        plan=plan,
        quality=quality,
        supervision=supervision,
        hocon=str(final["candidate_hocon"]),
        gate_passed=bool(final.get("gate_passed")),
        gate_report=gate_report,
        repair_iterations=int(final.get("repair_iteration_count") or 0),
    )


# ---------------------------------------------------------------------------
# 版本冻结
# ---------------------------------------------------------------------------
def with_latency_quality_rule(quality: QualityContract) -> QualityContract:
    """为场景 2 追加「延迟格式合法」规则（幂等，已存在则不重复添加）。"""
    if any(rule.error_code == "ERR_INVALID_LATENCY_FORMAT" for rule in quality.rules):
        return quality
    return QualityContract(
        rules=[*quality.rules, SCENARIO2_LATENCY_RULE],
        max_rejection_rate=quality.max_rejection_rate,
    )


def recompile_and_regate(
    outcome: PlanGenerationOutcome,
    *,
    quality: QualityContract,
    source_ds: Any,
    target_ds: Any,
    source_profiles: Sequence[Mapping[str, Any]],
    target_profile: Mapping[str, Any],
) -> PlanGenerationOutcome:
    """质量契约变更后重新编译 HOCON 并**重新**执行确定性门禁（禁止跳过门禁）。"""
    from dataclasses import replace

    from app.langgraph_agent.nodes.deterministic_gate import DeterministicStaticGate
    from app.schemas.etl_plan import compile_etl_plan_to_seatunnel_hocon

    hocon = compile_etl_plan_to_seatunnel_hocon(outcome.plan, quality, source_ds, target_ds)
    result = DeterministicStaticGate.validate(
        outcome.plan,
        hocon,
        list(source_profiles),
        dict(target_profile),
        quality,
    )
    gate_report = {
        "passed": result.passed,
        "errors": [issue.to_snapshot() for issue in result.errors],
        "warnings": [issue.to_snapshot() for issue in result.warnings],
        "ast_digest": result.ast_digest,
    }
    return replace(
        outcome,
        quality=quality,
        hocon=hocon,
        gate_passed=result.passed,
        gate_report=gate_report,
    )


async def freeze_pipeline_version(
    *,
    store: DemoSeedStore,
    ledger: EvidenceLedgerService,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    pipeline: Any,
    plan: EtlPlan,
    quality: QualityContract,
    supervision: RuntimeSupervisionContract,
    hocon: str,
    gate_report: Mapping[str, Any],
    version_no: int = 1,
) -> Any:
    """静态门禁通过后冻结不可变 ``PipelineVersion``（SHA256 + 账本锚点）。"""
    if not gate_report.get("passed"):
        raise ValueError("确定性静态门禁未通过，禁止冻结 PipelineVersion")
    source_ds = await store.get_datasource(pipeline.source_ds_id)
    target_ds = await store.get_datasource(pipeline.target_ds_id)
    source_profiles = [
        profile.schema_snapshot for profile in await store.list_metadata_profiles([source_ds.id])
    ]
    target_profiles = await store.list_metadata_profiles([target_ds.id])
    target_snapshot = (
        target_profiles[0].schema_snapshot if target_profiles else dict(SCENARIO1_TARGET_PROFILE)
    )
    schema_mapping = build_schema_mapping_snapshot(plan, source_profiles, target_snapshot)
    version_sha256 = compute_pipeline_version_sha256(
        plan=plan,
        quality=quality,
        supervision=supervision,
        hocon_text=hocon,
        schema_mapping=schema_mapping,
        source_datasource_id=source_ds.id,
        target_datasource_id=target_ds.id,
    )
    now = datetime.now(UTC)
    version = await store.add_pipeline_version(
        pipeline_id=pipeline.id,
        version_no=version_no,
        version_sha256=version_sha256,
        etl_plan_json=plan.model_dump(mode="json"),
        hocon_content=hocon,
        quality_contract_json=quality.model_dump(mode="json"),
        supervision_contract_json=supervision.model_dump(mode="json"),
        schema_mapping_json=schema_mapping,
        gate_status=GateStatusEnum.PASSED,
        gate_report_json=dict(gate_report),
        created_by=actor_id,
        created_at=now,
    )
    await ledger.append_event(
        store,
        tenant_id,
        actor_id,
        ARTIFACT_VERSION_FROZEN,
        version_sha256,
        {
            "pipeline_id": str(pipeline.id),
            "pipeline_version_id": str(version.id),
            "version_no": version_no,
            "version_sha256": version_sha256,
            "gate_status": GateStatusEnum.PASSED.value,
            "gate_ast_digest": str(gate_report.get("ast_digest") or ""),
            "target_table": plan.target_table,
            "source_tables": list(plan.source_tables),
        },
        timestamp=now,
    )
    await store.commit()
    return version


# ---------------------------------------------------------------------------
# 一键环境装配
# ---------------------------------------------------------------------------
def _make_users(tenant_id: uuid.UUID | None = None) -> dict[str, UserContext]:
    """构造五个独立演示账号。

    **复用** ``app.core.security`` 中规范的演示账号（固定 UUID + 固定租户），这样
    ``seed_control_plane`` 写入数据库的行与本环境引用的 ``maker_id`` / ``operator_id``
    完全一致，``preparations`` / ``execution_runs`` 的外键才不会违约。
    """
    from app.core.security import get_demo_personas

    personas = {persona.user.username: persona for persona in get_demo_personas()}
    users: dict[str, UserContext] = {}
    for key, (username, _role) in DEMO_PERSONAS.items():
        persona = personas.get(username)
        if persona is None:  # pragma: no cover - 演示账号常量被破坏
            raise ValueError(f"演示账号缺失：{username}")
        users[key] = UserContext(
            user_id=persona.user.user_id,
            tenant_id=tenant_id or persona.user.tenant_id,
            username=persona.user.username,
            roles=set(persona.user.roles),
        )
    return users


def demo_tenant_id() -> uuid.UUID:
    """规范演示租户 ID（与 ``app.core.security`` / ``seed_control_plane`` 一致）。"""
    from app.core.security import get_demo_personas

    return get_demo_personas()[0].user.tenant_id


def build_graph_profiles(
    source_profiles: Sequence[Mapping[str, Any]],
    pii_columns: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    """把 PII 标记合并进元数据快照，供 LangGraph 生成器自动选择脱敏策略。"""
    profiles: list[dict[str, Any]] = []
    for profile in source_profiles:
        table_name = str(profile["table_name"])
        entries = list(pii_columns.get(table_name, ()))
        snapshot = dict(profile)
        if entries:
            snapshot["pii_columns"] = [
                {"column_name": item["column"], "pii_type": item["pii_type"]} for item in entries
            ]
        profiles.append(snapshot)
    return profiles


async def _seed_scenario(
    *,
    store: DemoSeedStore,
    ledger: EvidenceLedgerService,
    secret_provider: Any,
    tenant_id: uuid.UUID,
    maker_id: uuid.UUID,
    name: str,
    source_database: str,
    target_database: str,
    source_path: Path,
    target_path: Path,
    source_profiles: Sequence[Mapping[str, Any]],
    target_profile: Mapping[str, Any],
    pii_columns: Mapping[str, Sequence[Mapping[str, Any]]],
    user_request: str,
    resume_answers: Mapping[str, Any],
    source_secret: str,
    target_secret: str,
    quality_enricher: Any | None = None,
) -> ScenarioArtifacts:
    """装配一个场景：数据源 + 秘密 + 元数据快照 + 自然语言生成 + 版本冻结。"""
    graph_source_profiles = build_graph_profiles(source_profiles, pii_columns)
    source_reference = await secret_provider.store_secret(
        tenant_id=tenant_id,
        raw_secret=source_secret,
    )
    target_reference = await secret_provider.store_secret(
        tenant_id=tenant_id,
        raw_secret=target_secret,
    )
    await store.add_secret_reference(source_reference)
    await store.add_secret_reference(target_reference)

    source_ds = await store.add_datasource(
        tenant_id=tenant_id,
        name=f"{source_database}_source",
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=EnvironmentEnum.PROD,
        host="localhost",
        port=3306,
        database_name=source_database,
        username="etl_reader",
        secret_ref_id=source_reference.id,
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
        extra_params={"sqlite_path": str(source_path), "read_only": True},
        status=DataSourceStatusEnum.ACTIVE,
    )
    target_ds = await store.add_datasource(
        tenant_id=tenant_id,
        name=f"{target_database}_target",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=EnvironmentEnum.PROD,
        host="localhost",
        port=5433,
        database_name=target_database,
        username="dw_writer",
        secret_ref_id=target_reference.id,
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
        extra_params={"sqlite_path": str(target_path)},
        status=DataSourceStatusEnum.ACTIVE,
    )

    for profile in source_profiles:
        table_name = str(profile["table_name"])
        pii_entries = [
            {"column": item["column"], "pii_type": item["pii_type"]}
            for item in pii_columns.get(table_name, ())
        ]
        snapshot = dict(profile)
        if pii_entries:
            # 生成器需要 column_name 形式的 PII 标记，才能自动选择脱敏策略
            snapshot["pii_columns"] = [
                {"column_name": item["column"], "pii_type": item["pii_type"]}
                for item in pii_entries
            ]
        await store.add_metadata_profile(
            datasource_id=source_ds.id,
            table_name=table_name,
            approx_row_count=profile.get("approx_row_count"),
            pii_columns=pii_entries,
            schema_snapshot=snapshot,
        )
    await store.add_metadata_profile(
        datasource_id=target_ds.id,
        table_name=str(target_profile["table_name"]),
        approx_row_count=None,
        pii_columns=[],
        schema_snapshot=dict(target_profile),
    )

    pipeline = await store.add_pipeline(
        tenant_id=tenant_id,
        name=name,
        source_ds_id=source_ds.id,
        target_ds_id=target_ds.id,
        created_by=maker_id,
    )

    attempt = await generate_plan_via_graph(
        pipeline_id=pipeline.id,
        tenant_id=tenant_id,
        maker_id=maker_id,
        user_request=user_request,
        source_ds=source_ds,
        target_ds=target_ds,
        source_profiles=graph_source_profiles,
        target_profile=target_profile,
        resume_answers=resume_answers,
    )
    if quality_enricher is not None:
        enriched_quality = quality_enricher(attempt.quality)
        if enriched_quality != attempt.quality:
            attempt = recompile_and_regate(
                attempt,
                quality=enriched_quality,
                source_ds=source_ds,
                target_ds=target_ds,
                source_profiles=graph_source_profiles,
                target_profile=target_profile,
            )
    version = await freeze_pipeline_version(
        store=store,
        ledger=ledger,
        tenant_id=tenant_id,
        actor_id=maker_id,
        pipeline=pipeline,
        plan=attempt.plan,
        quality=attempt.quality,
        supervision=attempt.supervision,
        hocon=attempt.hocon,
        gate_report=attempt.gate_report,
    )
    return ScenarioArtifacts(
        name=name,
        source_ds=source_ds,
        target_ds=target_ds,
        pipeline=pipeline,
        version=version,
        plan=attempt.plan,
        quality=attempt.quality,
        supervision=attempt.supervision,
        hocon=attempt.hocon,
        gate_report=attempt.gate_report,
        attempt=attempt,
    )


async def seed_demo_environment(
    *,
    store: DemoSeedStore,
    dataset: DemoDataset,
    secret_provider: Any,
    ledger: EvidenceLedgerService,
    tool_broker: ToolBroker,
    redis: Any,
    verifier: CapabilityVerifier,
    key_manager: Ed25519KeyManager,
    tenant_id: uuid.UUID | None = None,
    client: SeaTunnelZetaClient | None = None,
    batch_size: int = 500,
    connection_factory: Any | None = None,
) -> DemoEnvironment:
    """一键重置并初始化两个场景的数据源、元数据、账号与冻结版本。"""
    resolved_tenant = tenant_id or demo_tenant_id()
    users = _make_users(resolved_tenant)
    maker_id = users["maker"].user_id

    scenario1 = await _seed_scenario(
        store=store,
        ledger=ledger,
        secret_provider=secret_provider,
        tenant_id=resolved_tenant,
        maker_id=maker_id,
        name="场景 1：MySQL → 数仓业务宽表增量同步与投产",
        source_database="shop_oltp",
        target_database="dw_olap",
        source_path=dataset.source_path,
        target_path=dataset.target_path,
        source_profiles=SCENARIO1_SOURCE_PROFILES,
        target_profile=SCENARIO1_TARGET_PROFILE,
        pii_columns=SCENARIO1_SOURCE_PII_COLUMNS,
        user_request=SCENARIO1_MAKER_REQUEST,
        resume_answers=SCENARIO1_CLARIFICATION_ANSWERS,
        source_secret=DEMO_SCENARIO1_SOURCE_SECRET,
        target_secret=DEMO_SCENARIO1_TARGET_SECRET,
    )
    scenario2 = await _seed_scenario(
        store=store,
        ledger=ledger,
        secret_provider=secret_provider,
        tenant_id=resolved_tenant,
        maker_id=maker_id,
        name="场景 2：海量日志清洗与脏数据超 20% 硬中断",
        source_database="shop_logs",
        target_database="dw_olap",
        source_path=dataset.log_source_path,
        target_path=dataset.log_target_path,
        source_profiles=SCENARIO2_SOURCE_PROFILES,
        target_profile=SCENARIO2_TARGET_PROFILE,
        pii_columns={},
        user_request=SCENARIO2_MAKER_REQUEST,
        resume_answers={},
        source_secret=DEMO_SCENARIO2_SOURCE_SECRET,
        target_secret=DEMO_SCENARIO2_TARGET_SECRET,
        quality_enricher=with_latency_quality_rule,
    )

    resolved_client = client or SeaTunnelZetaClient(mode=ExecutionMode.EMBEDDED)
    worker_context = WorkerContext(
        store=store,
        verifier=verifier,
        ledger=ledger,
        secret_provider=secret_provider,
        connection_factory=connection_factory or _demo_connection_factory(),
        client=resolved_client,
        batch_size=batch_size,
        control_redis=redis,
        replay_guard=tool_broker.replay_guard,
    )
    return DemoEnvironment(
        tenant_id=resolved_tenant,
        store=store,
        dataset=dataset,
        users=users,
        key_manager=key_manager,
        ledger=ledger,
        issuer=tool_broker.issuer,
        verifier=verifier,
        replay_guard=tool_broker.replay_guard,
        outbox_service=tool_broker.outbox,
        tool_broker=tool_broker,
        preparation_service=_preparation_service(ledger),
        approval_service=ApprovalService(ledger=ledger),
        redis=redis,
        worker_context=worker_context,
        scenario1=scenario1,
        scenario2=scenario2,
    )


def _preparation_service(ledger: EvidenceLedgerService) -> Any:
    from app.harness.preparation_service import PreparationService

    return PreparationService(ledger=ledger, pdp=PolicyDecisionPoint())


def _demo_connection_factory() -> Any:
    """按数据源 ``extra_params`` 建立真实数据面连接（SQLite 仿真库 / PG DSN）。"""

    def factory(datasource: Any) -> Any:
        extra = dict(getattr(datasource, "extra_params", {}) or {})
        sqlite_path = extra.get("sqlite_path")
        if isinstance(sqlite_path, str) and sqlite_path.strip():
            if bool(extra.get("read_only")):
                return SqliteStreamingConnection(sqlite_path.strip(), read_only=True)
            return resolve_connection(sqlite_path.strip())
        dsn = extra.get("dsn")
        if isinstance(dsn, str) and dsn.strip():
            return resolve_connection(dsn.strip())
        raise ValueError("演示环境仅支持 SQLite 仿真库或显式 dsn；生产请启动 SeaTunnel Zeta 容器")

    return factory


def _status_value(record: Any) -> str:
    """取出执行状态枚举的字符串值（兼容 ORM ``SAEnum`` 与内存 dataclass）。"""
    status = record.status
    return str(getattr(status, "value", status))


# ---------------------------------------------------------------------------
# 场景 1：宽表去重同步与原子投产
# ---------------------------------------------------------------------------
async def approve_and_commit(
    env: DemoEnvironment,
    artifacts: ScenarioArtifacts,
) -> Any:
    """Prepare -> 四眼独立审批 -> Operator Commit（签发单次 Capability）。"""
    view = await env.preparation_service.prepare(
        env.store,
        user=env.users["maker"],
        pipeline_version_id=artifacts.version.id,
        justification=artifacts.name,
    )
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        "DATA_REVIEW",
        env.users["data_approver"],
        "APPROVED",
        "数据口径、主键去重与质量规则已复核",
    )
    await env.approval_service.submit_decision(
        env.store,
        view.id,
        "SECURITY_REVIEW",
        env.users["security_approver"],
        "APPROVED",
        "凭据隔离、影子表与 PII 脱敏策略已复核",
    )
    return await env.tool_broker.commit_and_enqueue_execution(
        env.store,
        env.redis,
        view.id,
        env.users["operator"],
    )


async def _dispatch_demo_outbox(env: DemoEnvironment):
    """仿真演示环境专用内联分发器：把 Outbox 事件直接转交本地 Worker 仿真执行。"""

    async def _inline_dispatcher(event: Any) -> None:
        payload = dict(getattr(event, "payload_json", None) or {})
        await execute_pipeline_workflow(
            uuid.UUID(str(payload["run_id"])),
            str(payload["capability_token_str"]),
            context=env.worker_context,
        )

    return await outbox_relay_workflow(env.worker_context, dispatcher=_inline_dispatcher)


async def run_scenario1(env: DemoEnvironment) -> DemoScenarioResult:
    """执行场景 1 全链路，并返回可断言的真实结果。"""
    artifacts = env.scenario1
    run_view = await approve_and_commit(env, artifacts)
    relay_report = await _dispatch_demo_outbox(env)
    # 共享 PostgreSQL 的 Benchmark 可能同时存在其他用例的 PENDING outbox 事件，
    # 因此只要求本次 relay 至少投递一条，而不是严格等于 1。
    if relay_report.dispatched < 1:
        raise RuntimeError(f"Outbox Relay 未投递执行事件：{relay_report}")

    run = await env.store.get_execution_run(run_view.execution_run_id)
    report = await env.store.get_quality_report(run_view.execution_run_id)
    chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    ledger_entries = list(await env.store.list_ledger_entries(env.tenant_id))
    target_rows = await count_table_rows(env.dataset.target_path, artifacts.plan.target_table)
    shadow_rows = await count_table_rows(env.dataset.target_path, artifacts.plan.shadow_table)
    error_rows = await count_table_rows(env.dataset.target_path, artifacts.plan.error_table)
    return DemoScenarioResult(
        scenario="SCENARIO_1_WIDE_TABLE_ATOMIC_PUBLISH",
        execution_run_id=run_view.execution_run_id,
        status=ExecutionStatusEnum(_status_value(run)),
        read_rows=int(getattr(run, "read_rows", 0)),
        valid_write_rows=int(getattr(run, "valid_write_rows", 0)),
        error_redirect_rows=int(getattr(run, "error_redirect_rows", 0)),
        rejection_rate=float(getattr(run, "rejection_rate", 0.0) or 0.0),
        swap_executed=bool(getattr(report, "swap_executed", False)),
        target_table_rows=target_rows,
        shadow_table_rows=shadow_rows,
        error_table_rows=error_rows,
        ledger_event_types=[entry.event_type for entry in ledger_entries],
        ledger_valid=chain.is_valid,
        ledger_head_hash=chain.head_hash,
        diagnosis=getattr(run, "root_cause_diagnosis_json", None),
        clarification_request=artifacts.attempt.clarification_request,
        artifact_sha256=artifacts.version.version_sha256,
        preparation_fingerprint=str(
            getattr(
                await env.store.get_preparation(run.preparation_id),
                "preparation_fingerprint",
                "",
            )
        ),
        error_code_distribution=dict(
            getattr(report, "error_code_distribution", None) or {}
        ),
    )


# ---------------------------------------------------------------------------
# 场景 2：脏数据超 20% 硬中断与受管回滚
# ---------------------------------------------------------------------------
async def run_scenario2(env: DemoEnvironment) -> DemoScenarioResult:
    """执行场景 2 全链路（硬中断 + 根因诊断 + 受管回滚）。"""
    artifacts = env.scenario2
    run_view = await approve_and_commit(env, artifacts)
    relay_report = await _dispatch_demo_outbox(env)
    if relay_report.dispatched < 1:
        raise RuntimeError(f"Outbox Relay 未投递执行事件：{relay_report}")

    run_id = run_view.execution_run_id
    run = await env.store.get_execution_run(run_id)
    aborted_status = ExecutionStatusEnum(_status_value(run))

    preparation = await env.store.get_preparation(run.preparation_id)
    prep_scope = dict(getattr(preparation, "resource_scope_json", {}) or {})
    token_str, _jti = await env.tool_broker.issue_rollback_capability(
        env.store,
        preparation_id=run.preparation_id,
        execution_run_id=run_id,
        operator_context=env.users["operator"],
        artifact_sha256=str(artifacts.version.version_sha256),
        scope={
            "target_table": prep_scope.get("target_table") or artifacts.plan.target_table,
            "shadow_table": prep_scope.get("shadow_table") or artifacts.plan.shadow_table,
            "error_table": prep_scope.get("error_table") or artifacts.plan.error_table,
            "execution_run_id": str(run_id),
        },
    )
    rollback_outcome = await rollback_execution_workflow(
        run_id,
        env.users["operator"].user_id,
        token_str,
        context=env.worker_context,
    )
    rolled_back = await env.store.get_execution_run(run_id)
    chain = await env.ledger.verify_tenant_chain(env.store, env.tenant_id)
    ledger_entries = list(await env.store.list_ledger_entries(env.tenant_id))
    target_rows = await count_table_rows(
        env.dataset.log_target_path,
        artifacts.plan.target_table,
    )
    shadow_rows = await count_table_rows(
        env.dataset.log_target_path,
        artifacts.plan.shadow_table,
    )
    error_rows = await count_table_rows(
        env.dataset.log_target_path,
        artifacts.plan.error_table,
    )
    report = await env.store.get_quality_report(run_id)
    return DemoScenarioResult(
        scenario="SCENARIO_2_DIRTY_LOG_HARD_ABORT_AND_ROLLBACK",
        execution_run_id=run_id,
        status=ExecutionStatusEnum(_status_value(rolled_back)),
        read_rows=int(getattr(run, "read_rows", 0)),
        valid_write_rows=int(getattr(run, "valid_write_rows", 0)),
        error_redirect_rows=int(getattr(run, "error_redirect_rows", 0)),
        rejection_rate=float(getattr(run, "rejection_rate", 0.0) or 0.0),
        swap_executed=bool(getattr(report, "swap_executed", False)),
        target_table_rows=target_rows,
        shadow_table_rows=shadow_rows,
        error_table_rows=error_rows,
        ledger_event_types=[entry.event_type for entry in ledger_entries],
        ledger_valid=chain.is_valid,
        ledger_head_hash=chain.head_hash,
        diagnosis=getattr(run, "root_cause_diagnosis_json", None),
        clarification_request=artifacts.attempt.clarification_request,
        artifact_sha256=artifacts.version.version_sha256,
        preparation_fingerprint=str(getattr(preparation, "preparation_fingerprint", "")),
        rollback=rollback_outcome,
        aborted_status=aborted_status,
        error_code_distribution=dict(
            getattr(report, "error_code_distribution", None) or {}
        ),
    )


__all__ += ["scenario2_aborted_status"]


#: 场景 2 硬中断阶段的状态（``run_scenario2`` 返回的 ``aborted_status``）——便于调用方
#: 在不解析 ``rollback`` 的情况下断言「硬中断 -> 受管回滚」两阶段状态迁移。
def scenario2_aborted_status(result: DemoScenarioResult) -> ExecutionStatusEnum:
    return result.aborted_status or result.status
