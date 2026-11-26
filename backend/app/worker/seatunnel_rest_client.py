"""纯 SeaTunnel Zeta REST API v2 数据面客户端。

仅负责与 SeaTunnel Zeta REST API v2 通信：作业提交、状态与指标轮询、终态核验、作业取消，
以及 Worker 内存中的 HOCON ``${SECRET_*}`` 凭据物化（零明文落盘/日志）。

T4-01 约束：仅 ``FINISHED`` / ``SUCCEEDED`` 视为成功；``CANCELED`` / ``CANCELLED`` 抛出
:class:`SeaTunnelJobCanceledError`；``NOT_RUNNING`` 必须二次核验 ``/finished-jobs``，
查无记录或返回 ``FAILED`` / ``UNKNOWABLE`` 等任意非成功终态一律抛出
:class:`SeaTunnelJobFailedError`。
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Protocol

import httpx

from app.schemas.etl_plan import EtlPlan, QualityContract

__all__ = [
    "CAPTURED_AT_COLUMN", "DEFAULT_MICRO_BATCH_SIZE", "ERROR_CODE_COLUMN",
    "RAW_RECORD_COLUMN", "RULE_EXPR_COLUMN", "BatchMetricsSnapshot",
    "ExecutionMode", "JobExecutionResult", "JobExecutionStatus",
    "MetricsCallback", "RestApiFamily", "SeaTunnelConfigurationError",
    "SeaTunnelCredentialError", "SeaTunnelExecutionError",
    "SeaTunnelJobCanceledError", "SeaTunnelJobFailedError",
    "SeaTunnelRestClient", "SeaTunnelSchemaError", "SeaTunnelZetaClient",
    "StreamingSqlConnection", "ZetaJobStatus", "materialize_hocon_secrets",
    "quote_identifier", "quote_relation",
]

logger = logging.getLogger(__name__)

DEFAULT_MICRO_BATCH_SIZE: Final[int] = 50
ERROR_CODE_COLUMN: Final[str] = "error_code"
RULE_EXPR_COLUMN: Final[str] = "rule_expr"
RAW_RECORD_COLUMN: Final[str] = "raw_record_json"
CAPTURED_AT_COLUMN: Final[str] = "captured_at"

_PLACEHOLDER_RE: Final[re.Pattern[str]] = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SQL_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_JOB_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

_V2_PROBE_PATHS: Final[tuple[str, ...]] = ("/overview", "/health")
_V2_SUBMIT_PATHS: Final[tuple[str, ...]] = ("/submit-job", "/seatunnel/api/v1/job/submit")
_V2_JOB_INFO_PATH: Final[str] = "/job-info"
_V2_FINISHED_JOBS_PATH: Final[str] = "/finished-jobs"
_V2_STOP_PATH: Final[str] = "/stop-job"

_ACTIVE_ZETA_STATES: Final[frozenset[str]] = frozenset(
    {"CREATED", "INITIALIZING", "SCHEDULED", "RUNNING", "PENDING", "DOING_SAVEPOINT"}
)
_SUCCESS_ZETA_STATES: Final[frozenset[str]] = frozenset({"FINISHED", "SUCCEEDED"})
_CANCELED_ZETA_STATES: Final[frozenset[str]] = frozenset({"CANCELED", "CANCELLED"})

_READ_KEYS: Final[tuple[str, ...]] = (
    "readRowCount", "sourceReceivedCount", "sourceReadCount", "readRows",
)
_WRITE_KEYS: Final[tuple[str, ...]] = (
    "writeRowCount", "sinkWriteCount", "sinkWriteRows", "writeRows",
)
_WRITE_BYTES_KEYS: Final[tuple[str, ...]] = (
    "writeBytes", "sinkWriteBytes", "sinkWriteByteCount",
)
_ERROR_KEYS: Final[tuple[str, ...]] = (
    "errorRowCount", "errorRedirectRows", "sinkErrorCount",
)
_AMP_KEYS: Final[tuple[str, ...]] = ("amplificationRatio", "amplification_ratio")


class SeaTunnelExecutionError(RuntimeError):
    """数据面执行失败基类；异常消息严禁包含明文凭据。"""


class SeaTunnelConfigurationError(SeaTunnelExecutionError):
    """客户端配置不完整或参数非法。"""


class SeaTunnelSchemaError(SeaTunnelExecutionError):
    """影子表 / 错误表结构缺失或与冻结计划不一致。"""


class SeaTunnelCredentialError(SeaTunnelExecutionError):
    """HOCON 中仍有未物化的 ``${SECRET_*}`` 占位符。"""


class SeaTunnelJobFailedError(SeaTunnelExecutionError):
    """引擎作业以失败、未知或未确认终态结束。"""


class SeaTunnelJobCanceledError(SeaTunnelExecutionError):
    """引擎作业被显式取消（人工中断或监督硬中断）。"""


@dataclass(frozen=True, slots=True)
class BatchMetricsSnapshot:
    """一次轮询或批次结束时的累计运行时指标快照。"""

    read_rows: int
    valid_write_rows: int
    error_redirect_rows: int
    write_bytes: int
    elapsed_seconds: float
    rejection_rate: float
    amplification_ratio: float

    def __post_init__(self) -> None:
        for name in ("read_rows", "valid_write_rows", "error_redirect_rows", "write_bytes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} 必须是非负整数")
        if self.elapsed_seconds < 0:
            raise ValueError("elapsed_seconds 不得为负数")
        if not 0.0 <= self.rejection_rate <= 1.0:
            raise ValueError("rejection_rate 必须位于 [0, 1]")
        if self.amplification_ratio < 0:
            raise ValueError("amplification_ratio 不得为负数")

    @classmethod
    def from_counters(
        cls,
        *,
        read_rows: int,
        valid_write_rows: int,
        error_redirect_rows: int,
        write_bytes: int,
        elapsed_seconds: float,
        source_baseline_rows: int,
    ) -> BatchMetricsSnapshot:
        rejection_rate = 0.0 if read_rows == 0 else error_redirect_rows / read_rows
        baseline = max(int(source_baseline_rows), 1)
        return cls(
            read_rows=read_rows,
            valid_write_rows=valid_write_rows,
            error_redirect_rows=error_redirect_rows,
            write_bytes=write_bytes,
            elapsed_seconds=elapsed_seconds,
            rejection_rate=rejection_rate,
            amplification_ratio=read_rows / baseline,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "read_rows": self.read_rows,
            "valid_write_rows": self.valid_write_rows,
            "error_redirect_rows": self.error_redirect_rows,
            "write_bytes": self.write_bytes,
            "elapsed_seconds": self.elapsed_seconds,
            "rejection_rate": self.rejection_rate,
            "amplification_ratio": self.amplification_ratio,
        }


class ExecutionMode(StrEnum):
    ZETA_REST = "ZETA_REST"


class JobExecutionStatus(StrEnum):
    SUBMITTED = "SUBMITTED"
    RUNNING = "RUNNING"
    FINISHED = "FINISHED"
    CANCELED = "CANCELED"
    FAILED = "FAILED"


class RestApiFamily(StrEnum):
    V2 = "V2"


@dataclass(frozen=True, slots=True)
class JobExecutionResult:
    job_id: str
    mode: ExecutionMode
    status: JobExecutionStatus
    metrics: BatchMetricsSnapshot
    shadow_table: str
    error_table: str
    duplicate_rows_dropped: int = 0
    engine_error: str | None = None


@dataclass(frozen=True, slots=True)
class ZetaJobStatus:
    job_id: str
    state: str
    read_rows: int = 0
    write_rows: int = 0
    write_bytes: int = 0
    error_rows: int = 0
    amplification_ratio: float | None = None
    payload: Mapping[str, Any] | None = None


MetricsCallback = Callable[[BatchMetricsSnapshot], Awaitable[None]]


class StreamingSqlConnection(Protocol):
    """目标库最小异步 SQL 连接协议（供原子 Swap 与根因诊断器复用）。"""

    dialect: str

    def stream(
        self,
        sql: str,
        params: Sequence[Any] = (),
        *,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
    ) -> AsyncIterator[list[dict[str, Any]]]: ...
    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]: ...
    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int: ...
    async def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> int: ...
    async def execute_transaction(self, statements: Sequence[str]) -> None: ...
    async def table_exists(self, table: str) -> bool: ...
    async def column_names(self, table: str) -> list[str]: ...
    async def count_rows(self, table: str) -> int: ...
    async def close(self) -> None: ...


def _split_relation(relation: str) -> tuple[str, ...]:
    if not isinstance(relation, str) or not relation.strip():
        raise SeaTunnelConfigurationError("表名不得为空")
    parts = relation.strip().split(".")
    if not 1 <= len(parts) <= 3:
        raise SeaTunnelConfigurationError(f"非法表名：{relation!r}")
    for part in parts:
        if not _SQL_IDENTIFIER_RE.fullmatch(part):
            raise SeaTunnelConfigurationError(f"非法表名片段：{part!r}")
    return tuple(parts)


def quote_identifier(identifier: str) -> str:
    if not _SQL_IDENTIFIER_RE.fullmatch(identifier):
        raise SeaTunnelConfigurationError(f"非法 SQL 标识符：{identifier!r}")
    return f'"{identifier}"'


def quote_relation(relation: str) -> str:
    return ".".join(f'"{part}"' for part in _split_relation(relation))


def _escape_hocon_string(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def materialize_hocon_secrets(hocon_text: str, secrets: Mapping[str, str]) -> str:
    """在 Worker 内存中将 ``${SECRET_*}`` 占位符替换为真实口令（绝不落盘或打印）。"""
    if not isinstance(hocon_text, str) or not hocon_text.strip():
        raise SeaTunnelConfigurationError("HOCON 文本不得为空")
    if not secrets:
        missing = sorted(
            {
                m.group(1)
                for m in _PLACEHOLDER_RE.finditer(hocon_text)
                if m.group(1).startswith("SECRET_")
            }
        )
        if missing:
            raise SeaTunnelCredentialError(f"HOCON 存在未物化的凭据占位符：{', '.join(missing)}")
        return hocon_text

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in secrets:
            return _escape_hocon_string(secrets[name])
        if name.startswith("SECRET_"):
            raise SeaTunnelCredentialError(f"HOCON 存在未物化的凭据占位符：{name}")
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, hocon_text)


class SeaTunnelRestClient:
    """纯 SeaTunnel Zeta REST API v2 客户端（作业提交、轮询、取消与指标拉取）。"""

    def __init__(
        self,
        *,
        zeta_rest_url: str | None = None,
        mode: ExecutionMode | str | None = None,
        http_client: httpx.AsyncClient | None = None,
        request_timeout: float = 10.0,
        probe_timeout: float = 2.0,
        poll_interval: float = 0.5,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if mode is not None and str(mode).upper() != ExecutionMode.ZETA_REST.value:
            raise SeaTunnelConfigurationError(
                f"仅支持 {ExecutionMode.ZETA_REST.value} 模式，不支持：{mode!r}"
            )
        self._zeta_rest_url = (zeta_rest_url or "").rstrip("/") or None
        self._http_client = http_client
        self._owns_http_client = http_client is None
        self._request_timeout = request_timeout
        self._probe_timeout = probe_timeout
        self._poll_interval = poll_interval
        self._headers = dict(headers or {})
        self._api_family: RestApiFamily = RestApiFamily.V2
        self._job_states: dict[str, JobExecutionStatus] = {}
        self._cancel_requested: set[str] = set()
        self._closed = False

    @property
    def api_family(self) -> RestApiFamily:
        return self._api_family

    async def detect_mode(self) -> ExecutionMode:
        return ExecutionMode.ZETA_REST

    async def probe(self) -> bool:
        if self._zeta_rest_url is None:
            return False
        client = self._get_http_client()
        for path in _V2_PROBE_PATHS:
            try:
                resp = await client.get(
                    f"{self._zeta_rest_url}{path}",
                    timeout=self._probe_timeout,
                    headers=self._headers,
                )
            except httpx.HTTPError:
                continue
            if 200 <= resp.status_code < 400 or resp.status_code in {401, 403, 405}:
                return True
        return False

    def job_status(self, job_id: str) -> JobExecutionStatus | None:
        return self._job_states.get(job_id)

    def is_cancel_requested(self, job_id: str) -> bool:
        return job_id in self._cancel_requested

    def _set_job_status(self, job_id: str, status: JobExecutionStatus) -> None:
        self._job_states[job_id] = status

    @staticmethod
    def _new_job_id() -> str:
        return f"etl-agent-{uuid.uuid4().hex[:16]}"

    async def execute(
        self,
        *,
        plan: EtlPlan | None = None,
        quality: QualityContract | None = None,
        target_connection: StreamingSqlConnection | None = None,
        hocon_text: str | None = None,
        secrets: Mapping[str, str] | None = None,
        on_metrics: MetricsCallback | None = None,
        supervisor: Any | None = None,
        batch_size: int = DEFAULT_MICRO_BATCH_SIZE,
        poll_timeout_seconds: float | None = None,
    ) -> JobExecutionResult:
        del quality, batch_size
        if self._closed:
            raise SeaTunnelConfigurationError("客户端已关闭")
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("ZETA_REST 模式必须配置 zeta_rest_url")
        if hocon_text is None:
            raise SeaTunnelConfigurationError("ZETA_REST 模式必须提供冻结的 HOCON 文本")

        job_id = await self.submit_job(
            hocon_text, job_name=f"etl-agent-{self._new_job_id()}", secrets=secrets
        )
        if supervisor is not None and callable(getattr(supervisor, "bind_job", None)):
            supervisor.bind_job(job_id, self)

        async def _report(snapshot: BatchMetricsSnapshot) -> None:
            if on_metrics is not None:
                await on_metrics(snapshot)
            if supervisor is not None:
                await supervisor.check(snapshot)

        try:
            return await self._poll_until_terminal(
                job_id=job_id,
                plan=plan,
                target_connection=target_connection,
                report=_report,
                poll_timeout_seconds=poll_timeout_seconds,
            )
        except BaseException as exc:
            is_cancel = getattr(exc, "breach_type", None) is not None or isinstance(
                exc, (SeaTunnelJobCanceledError, asyncio.CancelledError)
            )
            if is_cancel:
                await self._cancel_quietly(job_id)
                self._set_job_status(job_id, JobExecutionStatus.CANCELED)
            else:
                self._set_job_status(job_id, JobExecutionStatus.FAILED)
            raise

    async def _poll_until_terminal(
        self,
        *,
        job_id: str,
        plan: EtlPlan | None,
        target_connection: StreamingSqlConnection | None,
        report: Callable[[BatchMetricsSnapshot], Awaitable[None]],
        poll_timeout_seconds: float | None,
    ) -> JobExecutionResult:
        self._set_job_status(job_id, JobExecutionStatus.RUNNING)
        started = time.perf_counter()
        deadline = None if poll_timeout_seconds is None else started + poll_timeout_seconds

        while True:
            status = await self.get_job_status(job_id)
            state_upper = status.state.strip().upper()
            if state_upper == "NOT_RUNNING":
                finished = await self.get_finished_job_status(job_id)
                if finished is None or finished.state.strip().upper() == "NOT_RUNNING":
                    self._set_job_status(job_id, JobExecutionStatus.FAILED)
                    raise SeaTunnelJobFailedError(
                        f"SeaTunnel 作业不在运行队列且未在 finished-jobs 确认终态：job_id={job_id}"
                    )
                status = finished
                state_upper = status.state.strip().upper()

            metrics = await self._snapshot_from_zeta(
                status,
                target_connection=target_connection,
                plan=plan,
                elapsed_seconds=time.perf_counter() - started,
            )
            if state_upper in _CANCELED_ZETA_STATES:
                await report(metrics)
                self._set_job_status(job_id, JobExecutionStatus.CANCELED)
                raise SeaTunnelJobCanceledError(
                    f"SeaTunnel 作业已取消：job_id={job_id} state={status.state}"
                )
            if state_upper in _SUCCESS_ZETA_STATES:
                await report(metrics)
                self._set_job_status(job_id, JobExecutionStatus.FINISHED)
                return JobExecutionResult(
                    job_id=job_id,
                    mode=ExecutionMode.ZETA_REST,
                    status=JobExecutionStatus.FINISHED,
                    metrics=metrics,
                    shadow_table=plan.shadow_table if plan is not None else "",
                    error_table=plan.error_table if plan is not None else "",
                )
            if state_upper not in _ACTIVE_ZETA_STATES:
                # 覆盖 FAILED / FAILING / CANCELING / UNKNOWABLE / UNKNOWN 等非成功终态
                await report(metrics)
                self._set_job_status(job_id, JobExecutionStatus.FAILED)
                raise SeaTunnelJobFailedError(
                    f"SeaTunnel 作业非成功终止：job_id={job_id} state={status.state}"
                )
            await report(metrics)
            if deadline is not None and time.perf_counter() > deadline:
                await self.cancel_job(job_id)
                raise SeaTunnelJobFailedError(f"SeaTunnel 作业轮询超时：job_id={job_id}")
            await asyncio.sleep(self._poll_interval)

    async def submit_job(
        self,
        hocon_text: str,
        *,
        job_name: str | None = None,
        secrets: Mapping[str, str] | None = None,
    ) -> str:
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("未配置 zeta_rest_url")
        materialized = materialize_hocon_secrets(hocon_text, dict(secrets or {}))
        resolved_name = job_name or self._new_job_id()
        client = self._get_http_client()
        attempted: list[str] = []
        for path in _V2_SUBMIT_PATHS:
            try:
                resp = await client.post(
                    f"{self._zeta_rest_url}{path}",
                    params={"format": "hocon", "jobName": resolved_name},
                    content=materialized.encode("utf-8"),
                    headers={**self._headers, "Content-Type": "text/plain; charset=utf-8"},
                )
            except httpx.HTTPError as exc:
                raise SeaTunnelExecutionError(
                    f"SeaTunnel submit-job 网络异常：{type(exc).__name__}"
                ) from None
            attempted.append(f"{path}:{resp.status_code}")
            if resp.status_code == 404:
                continue
            if resp.status_code >= 400:
                raise SeaTunnelExecutionError(f"SeaTunnel submit-job 失败：HTTP {resp.status_code}")
            returned = self._job_id_from_response(resp)
            self._set_job_status(returned, JobExecutionStatus.SUBMITTED)
            return returned
        raise SeaTunnelExecutionError("SeaTunnel submit-job 全部路径 404：" + ", ".join(attempted))

    async def get_job_status(self, job_id: str) -> ZetaJobStatus:
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("未配置 zeta_rest_url")
        if not _JOB_ID_RE.fullmatch(job_id):
            raise SeaTunnelConfigurationError(f"非法作业 ID：{job_id!r}")
        try:
            resp = await self._get_http_client().get(
                f"{self._zeta_rest_url}{_V2_JOB_INFO_PATH}/{job_id}", headers=self._headers
            )
        except httpx.HTTPError as exc:
            raise SeaTunnelExecutionError(
                f"SeaTunnel job-info 网络异常：{type(exc).__name__}"
            ) from None
        if resp.status_code == 404:
            return ZetaJobStatus(job_id=job_id, state="NOT_RUNNING")
        if resp.status_code >= 400:
            raise SeaTunnelExecutionError(
                f"SeaTunnel job-info 查询失败：HTTP {resp.status_code}"
            )
        payload = self._decode_json(resp)
        status = self._status_from_payload(job_id, payload)
        if status.state.upper() == "RUNNING":
            self._set_job_status(job_id, JobExecutionStatus.RUNNING)
        return status

    async def get_finished_job_status(self, job_id: str) -> ZetaJobStatus | None:
        if self._zeta_rest_url is None:
            raise SeaTunnelConfigurationError("未配置 zeta_rest_url")
        if not _JOB_ID_RE.fullmatch(job_id):
            raise SeaTunnelConfigurationError(f"非法作业 ID：{job_id!r}")
        try:
            resp = await self._get_http_client().get(
                f"{self._zeta_rest_url}{_V2_FINISHED_JOBS_PATH}", headers=self._headers
            )
        except httpx.HTTPError as exc:
            raise SeaTunnelJobFailedError(
                f"SeaTunnel finished-jobs 网络异常：{type(exc).__name__}"
            ) from None
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            raise SeaTunnelJobFailedError(
                f"SeaTunnel finished-jobs 查询失败：HTTP {resp.status_code}"
            )
        try:
            raw_payload = resp.json()
        except ValueError:
            return None
        matched = self._extract_finished_job_payload(raw_payload, job_id)
        return None if matched is None else self._status_from_payload(job_id, matched)

    async def cancel_job(self, job_id: str) -> bool:
        if not isinstance(job_id, str) or not _JOB_ID_RE.fullmatch(job_id):
            raise SeaTunnelConfigurationError(f"非法作业 ID：{job_id!r}")
        if self._zeta_rest_url is None:
            return False
        try:
            resp = await self._get_http_client().post(
                f"{self._zeta_rest_url}{_V2_STOP_PATH}",
                json={"jobId": job_id},
                headers=self._headers,
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "SeaTunnel stop-job 失败：job_id=%s error=%s", job_id, type(exc).__name__
            )
            return False
        if resp.status_code >= 400:
            logger.warning("SeaTunnel stop-job 异常：job_id=%s status=%s", job_id, resp.status_code)
            return False
        self._cancel_requested.add(job_id)
        self._set_job_status(job_id, JobExecutionStatus.CANCELED)
        return True

    async def _cancel_quietly(self, job_id: str) -> None:
        try:
            await self.cancel_job(job_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("作业取消失败：job_id=%s error=%s", job_id, type(exc).__name__)

    async def _snapshot_from_zeta(
        self,
        status: ZetaJobStatus,
        *,
        target_connection: StreamingSqlConnection | None,
        plan: EtlPlan | None,
        elapsed_seconds: float,
    ) -> BatchMetricsSnapshot:
        valid_rows, error_rows = status.write_rows, status.error_rows
        if plan is not None and target_connection is not None:
            if await target_connection.table_exists(plan.shadow_table):
                valid_rows = await target_connection.count_rows(plan.shadow_table)
            if await target_connection.table_exists(plan.error_table):
                error_rows = await target_connection.count_rows(plan.error_table)
        read_rows = max(status.read_rows, valid_rows + error_rows)
        return BatchMetricsSnapshot(
            read_rows=read_rows,
            valid_write_rows=valid_rows,
            error_redirect_rows=error_rows,
            write_bytes=status.write_bytes,
            elapsed_seconds=elapsed_seconds,
            rejection_rate=0.0 if read_rows == 0 else error_rows / read_rows,
            amplification_ratio=(
                status.amplification_ratio if status.amplification_ratio is not None else 1.0
            ),
        )

    def _status_from_payload(self, job_id: str, payload: Mapping[str, Any]) -> ZetaJobStatus:
        state = self._find_text(payload, ("jobStatus", "jobState", "status", "state"))
        return ZetaJobStatus(
            job_id=job_id,
            state=state or "UNKNOWABLE",
            read_rows=self._find_number(payload, _READ_KEYS),
            write_rows=self._find_number(payload, _WRITE_KEYS),
            write_bytes=self._find_number(payload, _WRITE_BYTES_KEYS),
            error_rows=self._find_number(payload, _ERROR_KEYS),
            amplification_ratio=self._find_float(payload, _AMP_KEYS),
            payload=payload,
        )

    def _get_http_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=self._request_timeout)
        return self._http_client

    @staticmethod
    def _decode_json(response: httpx.Response) -> Mapping[str, Any]:
        try:
            payload = response.json()
        except ValueError:
            return {}
        return payload if isinstance(payload, Mapping) else {}

    def _job_id_from_response(self, response: httpx.Response) -> str:
        value = self._find_value(self._decode_json(response), ("jobId", "job_id"))
        if value is not None and not isinstance(value, bool):
            candidate = str(value).strip()
            if candidate and _JOB_ID_RE.fullmatch(candidate):
                return candidate
        text = (response.text or "").strip()
        if text and _JOB_ID_RE.fullmatch(text):
            return text
        raise SeaTunnelExecutionError("SeaTunnel submit-job 未返回作业 ID")

    @classmethod
    def _extract_finished_job_payload(cls, raw: Any, job_id: str) -> Mapping[str, Any] | None:
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
            for item in raw:
                if isinstance(item, Mapping):
                    item_id = cls._find_value(item, ("jobId", "job_id"))
                    if item_id is not None and not isinstance(item_id, bool):
                        if str(item_id).strip() == job_id:
                            return item
            return None
        if isinstance(raw, Mapping):
            for key in ("jobs", "finishedJobs", "data", "items"):
                nested = raw.get(key)
                if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)):
                    return cls._extract_finished_job_payload(nested, job_id)
            item_id = cls._find_value(raw, ("jobId", "job_id"))
            if item_id is not None and not isinstance(item_id, bool):
                return raw if str(item_id).strip() == job_id else None
            if cls._find_text(raw, ("jobStatus", "jobState", "status", "state")) is not None:
                return raw
        return None

    @classmethod
    def _find_text(cls, payload: Any, keys: Sequence[str]) -> str | None:
        val = cls._find_value(payload, keys)
        return str(val) if isinstance(val, str) and val else None

    @classmethod
    def _find_number(cls, payload: Any, keys: Sequence[str]) -> int:
        val = cls._find_value(payload, keys)
        if isinstance(val, bool) or val is None:
            return 0
        try:
            return max(int(float(val)), 0)
        except (TypeError, ValueError):
            return 0

    @classmethod
    def _find_float(cls, payload: Any, keys: Sequence[str]) -> float | None:
        val = cls._find_value(payload, keys)
        if isinstance(val, bool) or val is None:
            return None
        try:
            return float(val)
        except (TypeError, ValueError):
            return None

    @classmethod
    def _find_value(cls, payload: Any, keys: Sequence[str]) -> Any:
        if isinstance(payload, Mapping):
            for key in keys:
                if key in payload and not isinstance(payload[key], Mapping):
                    return payload[key]
            for val in payload.values():
                if (found := cls._find_value(val, keys)) is not None:
                    return found
        elif isinstance(payload, (list, tuple)):
            for item in payload:
                if (found := cls._find_value(item, keys)) is not None:
                    return found
        return None

    async def aclose(self) -> None:
        self._closed = True
        if self._http_client is not None and self._owns_http_client:
            await self._http_client.aclose()
            self._http_client = None


SeaTunnelZetaClient = SeaTunnelRestClient
