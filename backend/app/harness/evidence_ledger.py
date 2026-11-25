"""Evidence Ledger（不可篡改证据账本）哈希链与全链验真服务。

实现项目分析文档 **1.3.4** 的链式区块哈希与 Ed25519 签名公式：

```python
preimage = (
    f"{prev_hash}|{seq_no}|{tenant_id}|{timestamp_iso}|{actor_id}|"
    f"{event_type}|{artifact_hash}|{canonical_payload_json}"
).encode("utf-8")
current_hash = sha256(preimage).hexdigest()
ed25519_signature = sign(current_hash.encode("utf-8"))   # Base64URL
```

设计约定：

- 每个租户维护一条**独立**哈希链，创世区块 ``seq_no = 1``、``prev_hash = "0" * 64``；
- 追加前必须通过 ``latest_ledger_entry(..., for_update=True)`` 对租户最新区块加
  ``SELECT ... FOR UPDATE`` 行锁，避免并发分叉；``(tenant_id, seq_no)`` 唯一约束是
  最后一道数据库级防线；
- 本模块只做纯 I/O 之外的**全部**哈希/验签/链校验逻辑，持久化通过 ``LedgerStore``
  端口注入（生产实现为 ``SqlAlchemyHarnessStore``，测试使用等价内存实现）；
- ``verify_tenant_chain`` 逐条重算哈希、比对 ``prev_hash`` 链接、验证 Ed25519 签名，
  任一中间区块被篡改都会导致检测在首个损坏区块处失败。
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Protocol

from fastapi import Depends

from app.core.config import Settings, get_settings
from app.core.crypto_canonical import Ed25519KeyManager, canonical_json_bytes
from app.schemas.harness import EvidenceLedgerEntryView, LedgerVerificationReport

__all__ = [
    "GENESIS_PREV_HASH",
    "EvidenceLedgerService",
    "LedgerStore",
    "append_event",
    "build_ledger_block",
    "compute_ledger_block_hash",
    "format_ledger_timestamp",
    "get_default_evidence_ledger_service",
    "get_evidence_ledger_service",
    "get_ledger_key_manager",
    "ledger_entry_view",
    "resolve_ledger_key_manager",
    "verify_tenant_chain",
]

logger = logging.getLogger(__name__)

GENESIS_PREV_HASH = "0" * 64
LEDGER_KEY_ID = "etl-agent-harness-ledger-k1"
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# 持久化端口（仅 I/O；哈希与验签逻辑不落在仓储里）
# ---------------------------------------------------------------------------
class LedgerStore(Protocol):
    """证据账本的持久化端口。"""

    async def latest_ledger_entry(
        self,
        tenant_id: uuid.UUID,
        *,
        for_update: bool = False,
    ) -> Any | None: ...

    async def add_ledger_entry(self, entry: Mapping[str, Any]) -> Any: ...

    async def list_ledger_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> Sequence[Any]: ...

    async def count_ledger_entries(self, tenant_id: uuid.UUID) -> int: ...


# ---------------------------------------------------------------------------
# 纯函数：时间戳格式化、区块哈希、区块构造
# ---------------------------------------------------------------------------
def _as_uuid(value: uuid.UUID | str) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def format_ledger_timestamp(timestamp: datetime) -> str:
    """把时间戳格式化为 UTC ISO-8601 微秒精度（``...Z``）。

    数据库（PostgreSQL TIMESTAMPTZ / SQLite TEXT）可能返回 naive datetime，本函数把
    naive 值按 UTC 解释，保证同一区块在写入与验真时得到完全相同的字符串。
    """
    if not isinstance(timestamp, datetime):
        raise TypeError("timestamp 必须是 datetime")
    aware = timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp
    return aware.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def build_ledger_preimage(
    *,
    prev_hash: str,
    seq_no: int,
    tenant_id: uuid.UUID,
    timestamp_iso: str,
    actor_id: uuid.UUID,
    event_type: str,
    artifact_hash: str,
    payload_canonical_json: str,
) -> bytes:
    """按 1.3.4 公式拼接待哈希原文（UTF-8 bytes）。"""
    return (
        f"{prev_hash}|"
        f"{seq_no}|"
        f"{tenant_id}|"
        f"{timestamp_iso}|"
        f"{actor_id}|"
        f"{event_type}|"
        f"{artifact_hash}|"
        f"{payload_canonical_json}"
    ).encode()


def compute_ledger_block_hash(
    *,
    prev_hash: str,
    seq_no: int,
    tenant_id: uuid.UUID,
    timestamp_iso: str,
    actor_id: uuid.UUID,
    event_type: str,
    artifact_hash: str,
    payload_canonical_json: str,
) -> str:
    """计算区块 ``current_hash``（SHA256 小写十六进制）。"""
    return hashlib.sha256(
        build_ledger_preimage(
            prev_hash=prev_hash,
            seq_no=seq_no,
            tenant_id=tenant_id,
            timestamp_iso=timestamp_iso,
            actor_id=actor_id,
            event_type=event_type,
            artifact_hash=artifact_hash,
            payload_canonical_json=payload_canonical_json,
        )
    ).hexdigest()


def build_ledger_block(
    *,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    event_type: str,
    artifact_hash: str,
    payload: Mapping[str, Any],
    seq_no: int,
    prev_hash: str,
    signing_key: Ed25519KeyManager,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """构造一条待插入 ``evidence_ledger`` 的完整区块字典。

    该函数是**纯函数**（除 Ed25519 签名外无副作用），便于独立复算与审计。
    """
    if seq_no < 1:
        raise ValueError("账本 seq_no 必须从 1 开始")
    if not isinstance(prev_hash, str) or len(prev_hash) != 64:
        raise ValueError("prev_hash 必须是 64 位十六进制字符串")
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_type 不得为空")
    if not isinstance(payload, Mapping):
        raise TypeError("payload 必须是 Mapping")
    if not _HASH_RE.match(str(artifact_hash)):
        raise ValueError("artifact_hash 必须是 64 位小写十六进制 SHA256")

    block_timestamp = timestamp or datetime.now(UTC)
    timestamp_iso = format_ledger_timestamp(block_timestamp)
    payload_canonical_json = canonical_json_bytes(dict(payload)).decode("utf-8")
    current_hash = compute_ledger_block_hash(
        prev_hash=prev_hash,
        seq_no=seq_no,
        tenant_id=tenant_id,
        timestamp_iso=timestamp_iso,
        actor_id=actor_id,
        event_type=event_type,
        artifact_hash=artifact_hash,
        payload_canonical_json=payload_canonical_json,
    )
    # 严格按 1.3.4：对 current_hash 的 UTF-8 字节做 Ed25519 签名（Base64URL 无填充）。
    signature = signing_key.sign_detached(current_hash.encode("utf-8"))
    return {
        "tenant_id": tenant_id,
        "seq_no": seq_no,
        "prev_hash": prev_hash,
        "current_hash": current_hash,
        "timestamp_iso": block_timestamp,
        "actor_id": actor_id,
        "event_type": event_type,
        "artifact_hash": str(artifact_hash),
        "payload_canonical_json": payload_canonical_json,
        "ed25519_signature": signature,
    }


def ledger_entry_view(entry: Any) -> EvidenceLedgerEntryView:
    """把 ORM 记录/内存记录投影为 API 视图。"""
    payload_text = str(_attr(entry, "payload_canonical_json", "") or "")
    try:
        payload = json.loads(payload_text) if payload_text else {}
    except json.JSONDecodeError:
        # 被篡改的账本仍要能被查询（验真会报告失败），此处绝不掩盖错误。
        payload = {"_unparsable_canonical_json": payload_text}
    timestamp = _attr(entry, "timestamp_iso")
    return EvidenceLedgerEntryView(
        id=_attr(entry, "id"),
        tenant_id=_as_uuid(_attr(entry, "tenant_id")),
        seq_no=int(_attr(entry, "seq_no")),
        prev_hash=str(_attr(entry, "prev_hash")),
        current_hash=str(_attr(entry, "current_hash")),
        timestamp_iso=timestamp,
        timestamp_text=format_ledger_timestamp(timestamp),
        actor_id=_as_uuid(_attr(entry, "actor_id")),
        event_type=str(_attr(entry, "event_type")),
        artifact_hash=str(_attr(entry, "artifact_hash")),
        payload=payload,
        ed25519_signature=str(_attr(entry, "ed25519_signature")),
    )


# ---------------------------------------------------------------------------
# 服务
# ---------------------------------------------------------------------------
class EvidenceLedgerService:
    """链式哈希追加与全链验真。"""

    def __init__(self, signing_key: Ed25519KeyManager) -> None:
        if signing_key is None:
            raise TypeError("EvidenceLedgerService 必须注入 Ed25519 密钥管理器")
        self._signing_key = signing_key

    # ------------------------------------------------------------- properties
    @property
    def signing_key(self) -> Ed25519KeyManager:
        return self._signing_key

    # ----------------------------------------------------------------- append
    async def append_event(
        self,
        db: LedgerStore,
        tenant_id: uuid.UUID,
        actor_id: uuid.UUID,
        event_type: str,
        artifact_hash: str,
        payload_dict: Mapping[str, Any],
        *,
        timestamp: datetime | None = None,
    ) -> Any:
        """在当前事务内追加一条账本事件。

        先锁定租户最新区块（``SELECT ... FOR UPDATE``）取得 ``prev_seq_no`` 与
        ``prev_hash``，再按 1.3.4 公式计算 ``current_hash`` 与 Ed25519 签名。
        **不在此处 commit**：账本写入必须与业务状态变更处于同一个事务。
        """
        if not isinstance(payload_dict, Mapping):
            raise TypeError("payload_dict 必须是 Mapping")
        tenant_uuid = _as_uuid(tenant_id)
        actor_uuid = _as_uuid(actor_id)

        acquire_lock = getattr(db, "acquire_tenant_ledger_lock", None)
        if callable(acquire_lock):
            await acquire_lock(tenant_uuid)

        previous = await db.latest_ledger_entry(tenant_uuid, for_update=True)
        if previous is None:
            seq_no = 1
            prev_hash = GENESIS_PREV_HASH
        else:
            seq_no = int(_attr(previous, "seq_no")) + 1
            prev_hash = str(_attr(previous, "current_hash"))

        block = build_ledger_block(
            tenant_id=tenant_uuid,
            actor_id=actor_uuid,
            event_type=event_type,
            artifact_hash=artifact_hash,
            payload=payload_dict,
            seq_no=seq_no,
            prev_hash=prev_hash,
            signing_key=self._signing_key,
            timestamp=timestamp,
        )
        return await db.add_ledger_entry(block)

    # ----------------------------------------------------------------- verify
    async def verify_tenant_chain(
        self,
        db: LedgerStore,
        tenant_id: uuid.UUID,
    ) -> LedgerVerificationReport:
        """逐条重算哈希、比对链接并验签；返回首个损坏区块。"""
        tenant_uuid = _as_uuid(tenant_id)
        entries = list(await db.list_ledger_entries(tenant_uuid, limit=None, offset=0))

        if not entries:
            return LedgerVerificationReport(
                tenant_id=tenant_uuid,
                total_blocks=0,
                is_valid=True,
                head_hash=GENESIS_PREV_HASH,
                broken_at_seq_no=None,
                error_detail=None,
            )

        expected_seq_no = 1
        expected_prev_hash = GENESIS_PREV_HASH
        head_hash = GENESIS_PREV_HASH

        for entry in entries:
            seq_no = int(_attr(entry, "seq_no"))
            head_hash = str(_attr(entry, "current_hash"))

            if seq_no != expected_seq_no:
                return self._broken_report(
                    tenant_uuid,
                    entries,
                    head_hash,
                    seq_no,
                    (
                        f"区块序号不连续：期望 seq_no={expected_seq_no}，"
                        f"实际 seq_no={seq_no}（疑似区块被删除或插入）"
                    ),
                )

            prev_hash = str(_attr(entry, "prev_hash"))
            if prev_hash != expected_prev_hash:
                return self._broken_report(
                    tenant_uuid,
                    entries,
                    head_hash,
                    seq_no,
                    (
                        f"prev_hash 断裂：期望 {expected_prev_hash}，"
                        f"实际 {prev_hash}（前序区块内容已被篡改）"
                    ),
                )

            timestamp = _attr(entry, "timestamp_iso")
            timestamp_iso = format_ledger_timestamp(timestamp)
            payload_canonical_json = str(_attr(entry, "payload_canonical_json"))
            recomputed = compute_ledger_block_hash(
                prev_hash=prev_hash,
                seq_no=seq_no,
                tenant_id=_as_uuid(_attr(entry, "tenant_id")),
                timestamp_iso=timestamp_iso,
                actor_id=_as_uuid(_attr(entry, "actor_id")),
                event_type=str(_attr(entry, "event_type")),
                artifact_hash=str(_attr(entry, "artifact_hash")),
                payload_canonical_json=payload_canonical_json,
            )
            stored_hash = str(_attr(entry, "current_hash"))
            if recomputed != stored_hash:
                return self._broken_report(
                    tenant_uuid,
                    entries,
                    head_hash,
                    seq_no,
                    (
                        "区块哈希不匹配：按 1.3.4 公式重算得到 "
                        f"{recomputed}，库内记录为 {stored_hash}"
                    ),
                )

            signature = str(_attr(entry, "ed25519_signature"))
            if not self._signing_key.verify_detached(
                recomputed.encode("utf-8"),
                signature,
            ):
                return self._broken_report(
                    tenant_uuid,
                    entries,
                    head_hash,
                    seq_no,
                    "Ed25519 签名验签失败：区块签名与账本公钥不匹配",
                )

            expected_seq_no += 1
            expected_prev_hash = stored_hash

        return LedgerVerificationReport(
            tenant_id=tenant_uuid,
            total_blocks=len(entries),
            is_valid=True,
            head_hash=head_hash,
            broken_at_seq_no=None,
            error_detail=None,
        )

    @staticmethod
    def _broken_report(
        tenant_id: uuid.UUID,
        entries: Sequence[Any],
        head_hash: str,
        broken_at_seq_no: int,
        error_detail: str,
    ) -> LedgerVerificationReport:
        return LedgerVerificationReport(
            tenant_id=tenant_id,
            total_blocks=len(entries),
            is_valid=False,
            head_hash=head_hash,
            broken_at_seq_no=broken_at_seq_no,
            error_detail=error_detail,
        )

    # ------------------------------------------------------------------- query
    async def list_entries(
        self,
        db: LedgerStore,
        tenant_id: uuid.UUID,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Any]:
        return list(
            await db.list_ledger_entries(
                _as_uuid(tenant_id),
                limit=max(1, min(int(limit), 500)),
                offset=max(0, int(offset)),
            )
        )

    async def count_entries(self, db: LedgerStore, tenant_id: uuid.UUID) -> int:
        return int(await db.count_ledger_entries(_as_uuid(tenant_id)))


# ---------------------------------------------------------------------------
# 默认服务与 FastAPI 依赖
# ---------------------------------------------------------------------------
@lru_cache(maxsize=64)
def _cached_key_manager(
    private_key_pem: str | None,
    public_key_pem: str | None,
    key_id: str,
) -> Ed25519KeyManager:
    """按 PEM 缓存密钥管理器：同一进程内签名与验签必须使用同一对密钥。"""
    return Ed25519KeyManager(
        private_key_pem=private_key_pem,
        public_key_pem=public_key_pem,
        key_id=key_id,
    )


@lru_cache(maxsize=64)
def _cached_service(
    private_key_pem: str | None,
    public_key_pem: str | None,
    key_id: str,
) -> EvidenceLedgerService:
    return EvidenceLedgerService(_cached_key_manager(private_key_pem, public_key_pem, key_id))


def resolve_ledger_key_manager(
    settings: Settings | None = None,
) -> Ed25519KeyManager:
    """进程级共享的账本签名密钥解析器（供 API、Studio 与 Worker 统一复用）。

    未配置 ``ED25519_PRIVATE_KEY_PEM`` 时进程内仅生成一对临时密钥并缓存，
    避免控制面冻结与 Harness 写入使用不同临时密钥导致验签失败。
    """
    resolved = settings or get_settings()
    return _cached_key_manager(
        resolved.ed25519_private_key_pem,
        resolved.ed25519_public_key_pem,
        resolved.ed25519_key_id,
    )


def get_ledger_key_manager(settings: Settings = Depends(get_settings)) -> Ed25519KeyManager:
    """证据账本签名密钥；测试可覆盖为固定密钥对以验证签名。"""
    return resolve_ledger_key_manager(settings)


def get_evidence_ledger_service(
    key_manager: Ed25519KeyManager = Depends(get_ledger_key_manager),
) -> EvidenceLedgerService:
    return EvidenceLedgerService(key_manager)


def get_default_evidence_ledger_service(
    settings: Settings | None = None,
) -> EvidenceLedgerService:
    """进程级默认证据账本服务（与 ``resolve_ledger_key_manager`` 共享同一缓存密钥）。"""
    resolved = settings or get_settings()
    return _cached_service(
        resolved.ed25519_private_key_pem,
        resolved.ed25519_public_key_pem,
        resolved.ed25519_key_id,
    )


# ---------------------------------------------------------------------------
# 任务卡要求的模块级函数入口
# ---------------------------------------------------------------------------
async def append_event(
    db: LedgerStore,
    tenant_id: uuid.UUID,
    actor_id: uuid.UUID,
    event_type: str,
    artifact_hash: str,
    payload_dict: Mapping[str, Any],
    *,
    timestamp: datetime | None = None,
) -> Any:
    """模块级便捷入口：使用默认签名密钥追加账本事件。"""
    return await get_default_evidence_ledger_service().append_event(
        db,
        tenant_id,
        actor_id,
        event_type,
        artifact_hash,
        payload_dict,
        timestamp=timestamp,
    )


async def verify_tenant_chain(
    db: LedgerStore,
    tenant_id: uuid.UUID,
) -> LedgerVerificationReport:
    """模块级便捷入口：使用默认公钥验真整条租户账本链。"""
    return await get_default_evidence_ledger_service().verify_tenant_chain(db, tenant_id)
