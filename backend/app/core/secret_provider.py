"""受管凭据（SecretProvider）与零明文泄露守卫。

本模块是 Agent.md 红线第 2 条（全链路零敏感明文泄露）的唯一实现入口：

1. ``BaseSecretProvider`` 定义统一契约：加密写入、按租户解析、密钥轮换；
2. ``EncryptedDatabaseSecretProvider`` 使用 ``AesGcmEnvelope``（AES-256-GCM）
   把连接密码/Token 加密后写入 ``secret_references`` 表，库内只保存
   ``ciphertext_blob``、``nonce`` 与 ``key_version``，**任何时刻都不落明文**；
3. ``HashiCorpVaultSecretProvider`` 通过真实 HTTP 调用 Vault KV v2 API
   (``/v1/secret/data/...``)，Vault 中存放的同样是 AES-256-GCM 信封密文
   （纵深防御：Vault 自身加密 + 应用层信封加密）；
4. ``resolve_secret_for_worker_only`` 只允许在连通性探查或通过验签的 Celery
   Worker 上下文（``secret_access_scope``）中调用；URI 内租户与调用租户不一致
   时直接拒绝，杜绝横向越权；
5. ``SecretRedactionRegistry`` + ``SecretRedactingFilter`` 在日志/异常链路上
   兜底擦除已经物化的明文，避免明文随运维日志外泄。

异常消息、``__repr__`` 与日志中一律只出现 ``secret_uri``、状态码、错误码等
非敏感元数据，严禁出现明文凭据、密文原文或 Vault Token。
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ClassVar, Final, Protocol, Self
from urllib.parse import urlparse

import httpx
from cryptography.exceptions import InvalidTag
from sqlalchemy import Select, Update, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto_canonical import AesGcmEnvelope
from app.models.datasource import SecretReference
from app.models.enums import SecretProviderTypeEnum

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_REDACTION_TTL_SECONDS",
    "MAX_RAW_SECRET_LENGTH",
    "MASKED_SECRET",
    "SECRET_REDACTION",
    "SECRET_URI_PATTERN",
    "BaseSecretProvider",
    "EncryptedDatabaseSecretProvider",
    "HashiCorpVaultSecretProvider",
    "SecretAccessDeniedError",
    "SecretAccessPurpose",
    "SecretBackendUnavailableError",
    "SecretMaterialCorruptedError",
    "SecretNotFoundError",
    "SecretProviderConfigurationError",
    "SecretProviderError",
    "SecretRedactingFilter",
    "SecretRedactionRegistry",
    "SecretReferenceRepository",
    "SecretValidationError",
    "SqlAlchemySecretReferenceRepository",
    "build_secret_uri",
    "build_select_secret_reference_statement",
    "build_update_secret_material_statement",
    "create_secret_provider",
    "install_log_redaction",
    "parse_secret_uri",
    "secret_access_scope",
    "validate_raw_secret",
]

MASKED_SECRET: Final[str] = "********"  # noqa: S105 - 掩码常量，不是凭据
MAX_RAW_SECRET_LENGTH: Final[int] = 4096
DEFAULT_REDACTION_TTL_SECONDS: Final[int] = 300
MAX_REDACTION_ENTRIES: Final[int] = 64

_URI_SCHEME_PREFIX: Final[str] = "secret://tenant"
SECRET_URI_TEMPLATE: Final[str] = f"{_URI_SCHEME_PREFIX}/{{tenant_id}}/ref/{{secret_id}}"
_UUID_PATTERN: Final[str] = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
SECRET_URI_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"^{re.escape(_URI_SCHEME_PREFIX)}/"
    rf"(?P<tenant_id>{_UUID_PATTERN})"
    "/ref/"
    rf"(?P<secret_id>{_UUID_PATTERN})$"
)

VAULT_MOUNT_POINT: Final[str] = "secret"
VAULT_DATA_API_PREFIX: Final[str] = "/v1"
VAULT_PATH_TEMPLATE: Final[str] = "etl-agent/tenants/{tenant_id}/secrets/{secret_id}"
VAULT_TIMEOUT_SECONDS: Final[float] = 5.0


# ---------------------------------------------------------------------------
# 异常体系（消息中严禁携带明文凭据）
# ---------------------------------------------------------------------------
class SecretProviderError(Exception):
    """受管凭据操作基类异常；消息只允许包含非敏感元数据。"""


class SecretProviderConfigurationError(SecretProviderError):
    """Provider 配置缺失或非法（例如缺少 AES 主密钥 / Vault 地址）。"""


class SecretValidationError(SecretProviderError):
    """入参校验失败（空密钥、超长密钥、非法 ``secret_uri``）。"""


class SecretNotFoundError(SecretProviderError):
    """凭据引用不存在或已被轮换下线。"""


class SecretAccessDeniedError(SecretProviderError):
    """跨租户访问、缺少 Worker 授权上下文等越权场景。"""


class SecretMaterialCorruptedError(SecretProviderError):
    """密文损坏、GCM tag 校验失败或 Vault 中的信封结构非法。"""


class SecretBackendUnavailableError(SecretProviderError):
    """后端存储不可用（Vault 网络故障、非 2xx 响应、数据库异常）。"""


# ---------------------------------------------------------------------------
# 调用上下文：只有探查器 / 验签通过的 Worker 才能解析明文
# ---------------------------------------------------------------------------
class SecretAccessPurpose(StrEnum):
    """允许解析明文的两种受控上下文。"""

    CONNECTIVITY_PROBE = "CONNECTIVITY_PROBE"
    WORKER_VERIFIED = "WORKER_VERIFIED"


_SECRET_ACCESS_PURPOSE: ContextVar[str | None] = ContextVar(
    "secret_access_purpose",
    default=None,
)


@contextmanager
def secret_access_scope(
    purpose: SecretAccessPurpose = SecretAccessPurpose.CONNECTIVITY_PROBE,
) -> Iterator[SecretAccessPurpose]:
    """声明调用方处于“允许物化明文”的受控上下文。

    仅连通性探查协程与 Celery Worker 验签通过后的执行瞬间可以进入；退出时
    一定会复位 ``ContextVar``，避免作用域泄漏到其他请求。
    """
    if not isinstance(purpose, SecretAccessPurpose):
        raise SecretAccessDeniedError("SECRET_ACCESS_PURPOSE_INVALID")
    token = _SECRET_ACCESS_PURPOSE.set(purpose.value)
    try:
        yield purpose
    finally:
        _SECRET_ACCESS_PURPOSE.reset(token)


def current_secret_access_purpose() -> SecretAccessPurpose | None:
    """返回当前协程上下文的明文访问用途（未授权时返回 ``None``）。"""
    raw = _SECRET_ACCESS_PURPOSE.get()
    if raw is None:
        return None
    try:
        return SecretAccessPurpose(raw)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# 运行时脱敏登记表（日志 / 异常兜底）
# ---------------------------------------------------------------------------
class SecretRedactionRegistry:
    """已物化明文的短期登记表，用于日志与异常信息的兜底擦除。

    - 登记带 TTL（默认 300 秒），过期条目在下次访问时惰性清理；
    - 条目数量有上限，超出时淘汰最早到期的一项，保证内存有界；
    - ``redact`` 按长度倒序替换，避免短密钥破坏长密钥的完整匹配。
    """

    def __init__(
        self,
        *,
        max_entries: int = MAX_REDACTION_ENTRIES,
        default_ttl_seconds: int = DEFAULT_REDACTION_TTL_SECONDS,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries 必须为正整数")
        if default_ttl_seconds < 1:
            raise ValueError("default_ttl_seconds 必须为正整数")
        self._lock = threading.Lock()
        self._entries: dict[str, float] = {}
        self._max_entries = max_entries
        self._default_ttl_seconds = default_ttl_seconds

    def register(self, value: str, *, ttl_seconds: int | None = None) -> None:
        """登记一个需要脱敏的明文值。空值直接忽略。"""
        if not isinstance(value, str) or not value:
            return
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if not isinstance(ttl, int) or ttl < 1:
            raise ValueError("ttl_seconds 必须为正整数")

        now = time.monotonic()
        with self._lock:
            self._prune(now)
            self._entries.pop(value, None)
            if len(self._entries) >= self._max_entries:
                self._entries.pop(min(self._entries, key=self._entries.__getitem__), None)
            self._entries[value] = now + ttl

    def unregister(self, value: str) -> None:
        """立即注销某个明文值（例如 Worker 执行完毕）。"""
        with self._lock:
            self._entries.pop(value, None)

    def clear(self) -> None:
        """清空全部登记项。"""
        with self._lock:
            self._entries.clear()

    def is_registered(self, value: str) -> bool:
        """判断某个值当前是否处于登记有效期内。"""
        if not isinstance(value, str) or not value:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            return value in self._entries

    def redact(self, text: str) -> str:
        """把文本中出现的已登记明文替换为 ``********``。"""
        if not isinstance(text, str) or not text:
            return text
        with self._lock:
            self._prune(time.monotonic())
            values = sorted(self._entries, key=len, reverse=True)
        redacted = text
        for value in values:
            if value in redacted:
                redacted = redacted.replace(value, MASKED_SECRET)
        return redacted

    def _prune(self, now: float) -> None:
        expired = [value for value, expire_at in self._entries.items() if expire_at <= now]
        for value in expired:
            del self._entries[value]


SECRET_REDACTION: Final[SecretRedactionRegistry] = SecretRedactionRegistry()


class SecretRedactingFilter(logging.Filter):
    """日志脱敏过滤器：对消息体与异常堆栈执行明文擦除。"""

    def __init__(
        self,
        registry: SecretRedactionRegistry | None = None,
        name: str = "",
    ) -> None:
        super().__init__(name=name)
        self._registry = registry or SECRET_REDACTION

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            return True

        redacted_message = self._registry.redact(message)
        if redacted_message != message:
            record.msg = redacted_message
            record.args = ()

        if record.exc_text:
            record.exc_text = self._registry.redact(record.exc_text)
        elif record.exc_info:
            raw_traceback = logging.Formatter().formatException(record.exc_info)
            redacted_traceback = self._registry.redact(raw_traceback)
            if redacted_traceback != raw_traceback:
                record.exc_text = redacted_traceback
                record.exc_info = None
        return True


def install_log_redaction(
    registry: SecretRedactionRegistry | None = None,
    *,
    logger: logging.Logger | None = None,
) -> SecretRedactingFilter:
    """把脱敏过滤器挂载到目标 logger 及其现有 handler 上（幂等）。

    默认目标是 root logger：这样所有通过 ``logging.getLogger(__name__)``
    输出的业务日志都会在经过现有 handler 时被擦除。
    """
    target = logger if logger is not None else logging.getLogger()
    for existing in target.filters:
        if isinstance(existing, SecretRedactingFilter):
            return existing

    redaction_filter = SecretRedactingFilter(registry)
    target.addFilter(redaction_filter)
    for handler in list(target.handlers):
        if not any(isinstance(item, SecretRedactingFilter) for item in handler.filters):
            handler.addFilter(redaction_filter)
    return redaction_filter


# ---------------------------------------------------------------------------
# URI 与入参工具
# ---------------------------------------------------------------------------
def normalize_tenant_id(tenant_id: uuid.UUID | str) -> uuid.UUID:
    """把租户标识归一为 ``UUID``；拒绝任意字符串形式的注入。"""
    if isinstance(tenant_id, uuid.UUID):
        return tenant_id
    if isinstance(tenant_id, str):
        try:
            return uuid.UUID(tenant_id.strip())
        except (ValueError, AttributeError):
            raise SecretValidationError("SECRET_TENANT_ID_INVALID") from None
    raise SecretValidationError("SECRET_TENANT_ID_INVALID")


def validate_raw_secret(raw_secret: str) -> str:
    """校验一次性输入的明文凭据，返回原值（绝不放入异常消息）。"""
    if not isinstance(raw_secret, str):
        raise SecretValidationError("SECRET_VALUE_INVALID_TYPE")
    if not raw_secret or not raw_secret.strip():
        raise SecretValidationError("SECRET_VALUE_EMPTY")
    if len(raw_secret) > MAX_RAW_SECRET_LENGTH:
        raise SecretValidationError("SECRET_VALUE_TOO_LONG")
    return raw_secret


def build_secret_uri(tenant_id: uuid.UUID, secret_id: uuid.UUID) -> str:
    """构造 ``secret://tenant/{tenant_id}/ref/{secret_id}`` 形式的引用 URI。"""
    return SECRET_URI_TEMPLATE.format(
        tenant_id=str(normalize_tenant_id(tenant_id)),
        secret_id=str(uuid.UUID(str(secret_id))),
    )


def parse_secret_uri(secret_uri: str) -> tuple[uuid.UUID, uuid.UUID]:
    """解析 ``secret_uri``，返回 ``(tenant_id, secret_id)``。"""
    if not isinstance(secret_uri, str):
        raise SecretValidationError("SECRET_URI_INVALID")
    match = SECRET_URI_PATTERN.match(secret_uri.strip())
    if match is None:
        raise SecretValidationError("SECRET_URI_INVALID")
    return uuid.UUID(match.group("tenant_id")), uuid.UUID(match.group("secret_id"))


def _encode_material(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_material(encoded: Any, *, field: str, secret_uri: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise SecretMaterialCorruptedError(f"VAULT_MATERIAL_INVALID field={field} uri={secret_uri}")
    try:
        padded = encoded.encode("ascii") + b"=" * (-len(encoded) % 4)
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise SecretMaterialCorruptedError(
            f"VAULT_MATERIAL_INVALID field={field} uri={secret_uri}"
        ) from None


# ---------------------------------------------------------------------------
# 持久化端口：生产实现绑定 AsyncSession，测试可注入内存实现
# ---------------------------------------------------------------------------
class SecretReferenceRepository(Protocol):
    """``secret_references`` 表的最小读写端口。"""

    async def add(self, reference: SecretReference) -> None:
        """持久化新的凭据引用。"""
        ...

    async def get_by_uri(self, secret_uri: str) -> SecretReference | None:
        """按 ``secret_uri`` 查询凭据引用。"""
        ...

    async def update_material(
        self,
        *,
        secret_uri: str,
        tenant_id: uuid.UUID,
        ciphertext: bytes | None,
        nonce: bytes | None,
        key_version: int,
        rotated_at: datetime | None,
    ) -> bool:
        """更新密文材料与轮换元数据，返回是否命中唯一一行。"""
        ...


def build_select_secret_reference_statement(secret_uri: str) -> Select[tuple[SecretReference]]:
    """构造参数化的凭据查询语句（供生产实现与静态检查共用）。"""
    return select(SecretReference).where(SecretReference.secret_uri == secret_uri)


def build_update_secret_material_statement(
    *,
    secret_uri: str,
    tenant_id: uuid.UUID,
    ciphertext: bytes | None,
    nonce: bytes | None,
    key_version: int,
    rotated_at: datetime | None,
) -> Update:
    """构造参数化的密文轮换语句；租户条件强制进入 WHERE 子句。"""
    return (
        update(SecretReference)
        .where(
            SecretReference.secret_uri == secret_uri,
            SecretReference.tenant_id == tenant_id,
        )
        .values(
            ciphertext_blob=ciphertext,
            nonce=nonce,
            key_version=key_version,
            rotated_at=rotated_at,
        )
    )


class SqlAlchemySecretReferenceRepository:
    """基于 ``AsyncSession`` 的生产级凭据仓库实现。

    事务边界由调用方（API 服务层 / Worker）控制：``add`` 只做 ``flush`` 让主键
    与唯一约束立刻生效，``commit`` 仍由上层统一提交，保证与数据源创建、审计账本
    写入处于同一个数据库事务。
    """

    def __init__(self, session: AsyncSession, *, flush_on_add: bool = True) -> None:
        if session is None:
            raise SecretProviderConfigurationError("SECRET_REPOSITORY_SESSION_MISSING")
        self._session = session
        self._flush_on_add = flush_on_add

    async def add(self, reference: SecretReference) -> None:
        self._session.add(reference)
        if self._flush_on_add:
            await self._session.flush()

    async def get_by_uri(self, secret_uri: str) -> SecretReference | None:
        statement = build_select_secret_reference_statement(secret_uri)
        result = await self._session.execute(statement)
        return result.scalar_one_or_none()

    async def update_material(
        self,
        *,
        secret_uri: str,
        tenant_id: uuid.UUID,
        ciphertext: bytes | None,
        nonce: bytes | None,
        key_version: int,
        rotated_at: datetime | None,
    ) -> bool:
        statement = build_update_secret_material_statement(
            secret_uri=secret_uri,
            tenant_id=tenant_id,
            ciphertext=ciphertext,
            nonce=nonce,
            key_version=key_version,
            rotated_at=rotated_at,
        )
        result = await self._session.execute(statement)
        return result.rowcount == 1


# ---------------------------------------------------------------------------
# Provider 抽象基类
# ---------------------------------------------------------------------------
class BaseSecretProvider(ABC):
    """受管凭据读写抽象。

    子类只负责“材料最终存放位置”（数据库密文列 / Vault KV v2），
    加密、URI 校验、租户隔离、轮换元数据与泄露防护全部在本类统一实现。
    """

    provider_type: ClassVar[SecretProviderTypeEnum]
    allowed_purposes: ClassVar[frozenset[SecretAccessPurpose]] = frozenset(
        {
            SecretAccessPurpose.CONNECTIVITY_PROBE,
            SecretAccessPurpose.WORKER_VERIFIED,
        }
    )

    def __init__(
        self,
        *,
        envelope: AesGcmEnvelope,
        repository: SecretReferenceRepository,
        key_version: int = 1,
        redaction_ttl_seconds: int = DEFAULT_REDACTION_TTL_SECONDS,
    ) -> None:
        if not isinstance(envelope, AesGcmEnvelope):
            raise SecretProviderConfigurationError("AES_GCM_ENVELOPE_INVALID")
        for method_name in ("add", "get_by_uri", "update_material"):
            if not callable(getattr(repository, method_name, None)):
                raise SecretProviderConfigurationError(
                    f"SECRET_REPOSITORY_INVALID missing={method_name}"
                )
        if not isinstance(key_version, int) or key_version < 1:
            raise SecretProviderConfigurationError("SECRET_KEY_VERSION_INVALID")
        if not isinstance(redaction_ttl_seconds, int) or redaction_ttl_seconds < 1:
            raise SecretProviderConfigurationError("SECRET_REDACTION_TTL_INVALID")

        self._envelope = envelope
        self._repository = repository
        self._key_version = key_version
        self._redaction_ttl_seconds = redaction_ttl_seconds
        self._closed = False

    # ------------------------------------------------------------- properties
    @property
    def provider_type_value(self) -> str:
        return self.provider_type.value

    @property
    def key_version(self) -> int:
        return self._key_version

    @property
    def repository(self) -> SecretReferenceRepository:
        return self._repository

    # ------------------------------------------------------------------ store
    async def store_secret(
        self,
        *,
        tenant_id: uuid.UUID | str,
        raw_secret: str,
        key_version: int | None = None,
    ) -> SecretReference:
        """加密并登记一条新的受管凭据，返回待提交的 ``SecretReference``。"""
        self._ensure_open()
        tenant_uuid = normalize_tenant_id(tenant_id)
        plaintext = validate_raw_secret(raw_secret)
        resolved_version = self._resolve_key_version(key_version)

        secret_id = uuid.uuid4()
        reference = SecretReference(
            id=secret_id,
            tenant_id=tenant_uuid,
            secret_uri=build_secret_uri(tenant_uuid, secret_id),
            provider_type=self.provider_type,
            ciphertext_blob=None,
            nonce=None,
            key_version=resolved_version,
            rotated_at=None,
        )

        ciphertext, nonce = self._envelope.encrypt_secret(plaintext)
        try:
            await self._persist_material(
                reference,
                ciphertext=ciphertext,
                nonce=nonce,
                key_version=resolved_version,
                rotated_at=None,
                rotate=False,
            )
        except SecretProviderError:
            raise
        except Exception as exc:  # noqa: BLE001 - 统一转为不含明文的领域异常
            raise SecretProviderError("SECRET_PERSISTENCE_FAILED") from exc
        return reference

    # ---------------------------------------------------------------- resolve
    async def resolve_secret_for_worker_only(
        self,
        secret_uri: str,
        tenant_id: uuid.UUID | str,
    ) -> str:
        """在受控上下文中解析明文凭据。

        仅允许在 ``secret_access_scope(...)`` 内部调用；URI 中的租户必须与调用
        租户一致，数据库行也必须属于同一租户，任一环节不符立即拒绝。
        """
        self._ensure_open()
        purpose = current_secret_access_purpose()
        if purpose not in self.allowed_purposes:
            raise SecretAccessDeniedError(
                "SECRET_ACCESS_SCOPE_REQUIRED "
                "resolve_secret_for_worker_only must run inside secret_access_scope(...)"
            )

        tenant_uuid = normalize_tenant_id(tenant_id)
        uri_tenant_id, secret_id = parse_secret_uri(secret_uri)
        if uri_tenant_id != tenant_uuid:
            raise SecretAccessDeniedError(f"SECRET_TENANT_MISMATCH uri={secret_uri}")

        reference = await self._load_reference(secret_uri, tenant_uuid)
        if reference.id != secret_id:
            raise SecretAccessDeniedError(f"SECRET_URI_ID_MISMATCH uri={secret_uri}")

        plaintext = await self._load_plaintext(reference)
        SECRET_REDACTION.register(plaintext, ttl_seconds=self._redaction_ttl_seconds)
        return plaintext

    # ----------------------------------------------------------------- rotate
    async def rotate_secret(
        self,
        secret_uri: str,
        tenant_id: uuid.UUID | str,
        new_raw_secret: str,
        *,
        key_version: int | None = None,
    ) -> SecretReference:
        """原地轮换凭据：重新加密、刷新 ``rotated_at`` 与 ``key_version``。"""
        self._ensure_open()
        tenant_uuid = normalize_tenant_id(tenant_id)
        uri_tenant_id, secret_id = parse_secret_uri(secret_uri)
        if uri_tenant_id != tenant_uuid:
            raise SecretAccessDeniedError(f"SECRET_TENANT_MISMATCH uri={secret_uri}")

        plaintext = validate_raw_secret(new_raw_secret)
        reference = await self._load_reference(secret_uri, tenant_uuid)
        if reference.id != secret_id:
            raise SecretAccessDeniedError(f"SECRET_URI_ID_MISMATCH uri={secret_uri}")

        resolved_version = self._resolve_key_version(key_version)
        rotated_at = datetime.now(UTC)
        ciphertext, nonce = self._envelope.encrypt_secret(plaintext)
        try:
            await self._persist_material(
                reference,
                ciphertext=ciphertext,
                nonce=nonce,
                key_version=resolved_version,
                rotated_at=rotated_at,
                rotate=True,
            )
        except SecretProviderError:
            raise
        except Exception as exc:  # noqa: BLE001 - 统一转为不含明文的领域异常
            raise SecretProviderError("SECRET_ROTATION_FAILED") from exc
        reference.key_version = resolved_version
        reference.rotated_at = rotated_at
        return reference

    # ---------------------------------------------------------------- helpers
    def _ensure_open(self) -> None:
        if self._closed:
            raise SecretProviderError("SECRET_PROVIDER_CLOSED")

    def _resolve_key_version(self, key_version: int | None) -> int:
        if key_version is None:
            return self._key_version
        if not isinstance(key_version, int) or key_version < 1:
            raise SecretValidationError("SECRET_KEY_VERSION_INVALID")
        return key_version

    async def _load_reference(
        self,
        secret_uri: str,
        tenant_id: uuid.UUID,
    ) -> SecretReference:
        try:
            reference = await self._repository.get_by_uri(secret_uri)
        except SecretProviderError:
            raise
        except Exception as exc:  # noqa: BLE001 - 统一转为不含明文的领域异常
            raise SecretBackendUnavailableError("SECRET_STORE_UNAVAILABLE") from exc

        if reference is None:
            raise SecretNotFoundError(f"SECRET_NOT_FOUND uri={secret_uri}")

        stored_tenant = normalize_tenant_id(reference.tenant_id)
        if stored_tenant != tenant_id:
            raise SecretAccessDeniedError(f"SECRET_TENANT_MISMATCH uri={secret_uri}")
        if reference.provider_type != self.provider_type:
            raise SecretProviderError(
                f"SECRET_PROVIDER_MISMATCH uri={secret_uri} expected={self.provider_type.value}"
            )
        return reference

    def _decrypt_material(self, ciphertext: bytes, nonce: bytes, *, secret_uri: str) -> str:
        try:
            return self._envelope.decrypt_secret(ciphertext, nonce)
        except (InvalidTag, ValueError, TypeError):
            raise SecretMaterialCorruptedError(
                f"SECRET_DECRYPTION_FAILED uri={secret_uri}"
            ) from None

    async def aclose(self) -> None:
        """标记 Provider 关闭；仍在执行的调用会立即失败。"""
        self._closed = True

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    # ------------------------------------------------------ subclass hooks
    @abstractmethod
    async def _persist_material(
        self,
        reference: SecretReference,
        *,
        ciphertext: bytes,
        nonce: bytes,
        key_version: int,
        rotated_at: datetime | None,
        rotate: bool,
    ) -> None:
        """把密文材料写入最终存储位置（数据库列或 Vault）。"""

    @abstractmethod
    async def _load_plaintext(self, reference: SecretReference) -> str:
        """读取并解密该引用对应的明文。"""


# ---------------------------------------------------------------------------
# 实现一：数据库 AES-256-GCM 信封加密
# ---------------------------------------------------------------------------
class EncryptedDatabaseSecretProvider(BaseSecretProvider):
    """把密文直接保存在 ``secret_references`` 表中的 Provider。"""

    provider_type: ClassVar[SecretProviderTypeEnum] = SecretProviderTypeEnum.LOCAL_AES_GCM

    def __repr__(self) -> str:
        return f"EncryptedDatabaseSecretProvider(key_version={self._key_version})"

    async def _persist_material(
        self,
        reference: SecretReference,
        *,
        ciphertext: bytes,
        nonce: bytes,
        key_version: int,
        rotated_at: datetime | None,
        rotate: bool,
    ) -> None:
        if rotate:
            try:
                updated = await self._repository.update_material(
                    secret_uri=reference.secret_uri,
                    tenant_id=normalize_tenant_id(reference.tenant_id),
                    ciphertext=ciphertext,
                    nonce=nonce,
                    key_version=key_version,
                    rotated_at=rotated_at,
                )
            except SecretProviderError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise SecretBackendUnavailableError("SECRET_STORE_UNAVAILABLE") from exc
            if not updated:
                raise SecretNotFoundError(f"SECRET_NOT_FOUND uri={reference.secret_uri}")
            reference.ciphertext_blob = ciphertext
            reference.nonce = nonce
            reference.key_version = key_version
            reference.rotated_at = rotated_at
            return

        reference.ciphertext_blob = ciphertext
        reference.nonce = nonce
        reference.key_version = key_version
        try:
            await self._repository.add(reference)
        except SecretProviderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise SecretBackendUnavailableError("SECRET_STORE_UNAVAILABLE") from exc

    async def _load_plaintext(self, reference: SecretReference) -> str:
        if reference.ciphertext_blob is None or reference.nonce is None:
            raise SecretMaterialCorruptedError(
                f"SECRET_MATERIAL_MISSING uri={reference.secret_uri}"
            )
        return self._decrypt_material(
            bytes(reference.ciphertext_blob),
            bytes(reference.nonce),
            secret_uri=reference.secret_uri,
        )


# ---------------------------------------------------------------------------
# 实现二：HashiCorp Vault KV v2
# ---------------------------------------------------------------------------
class HashiCorpVaultSecretProvider(BaseSecretProvider):
    """通过 Vault KV v2 HTTP API 读写信封密文的 Provider。

    - 写入：``POST /v1/secret/data/{path}``，payload 仅包含 AES-GCM 密文、
      nonce、密钥版本等元数据；
    - 读取：``GET /v1/secret/data/{path}``，校验 KV v2 结构后本地解密；
    - 清理：数据库写入失败时对 Vault 路径做补偿删除，避免孤儿密文；
    - Token 仅通过请求头传递，永不落日志、异常或 ``repr``。
    """

    provider_type: ClassVar[SecretProviderTypeEnum] = SecretProviderTypeEnum.HASHICORP_VAULT

    def __init__(
        self,
        *,
        envelope: AesGcmEnvelope,
        repository: SecretReferenceRepository,
        vault_addr: str,
        vault_token: str,
        namespace: str | None = None,
        mount_point: str = VAULT_MOUNT_POINT,
        timeout_seconds: float = VAULT_TIMEOUT_SECONDS,
        key_version: int = 1,
        redaction_ttl_seconds: int = DEFAULT_REDACTION_TTL_SECONDS,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(
            envelope=envelope,
            repository=repository,
            key_version=key_version,
            redaction_ttl_seconds=redaction_ttl_seconds,
        )

        self._vault_addr = self._normalize_vault_addr(vault_addr)
        if not isinstance(vault_token, str) or not vault_token.strip():
            raise SecretProviderConfigurationError("VAULT_TOKEN_MISSING")
        if not isinstance(mount_point, str) or not mount_point.strip("/"):
            raise SecretProviderConfigurationError("VAULT_MOUNT_POINT_INVALID")
        if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise SecretProviderConfigurationError("VAULT_TIMEOUT_INVALID")

        self._mount_point = mount_point.strip("/")
        self._namespace = namespace.strip() if isinstance(namespace, str) and namespace else None
        self._timeout_seconds = float(timeout_seconds)

        self._headers: dict[str, str] = {
            "X-Vault-Token": vault_token.strip(),
            "Accept": "application/json",
        }
        if self._namespace:
            self._headers["X-Vault-Namespace"] = self._namespace

        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=self._timeout_seconds)

    # ------------------------------------------------------------- properties
    @property
    def vault_addr(self) -> str:
        return self._vault_addr

    def __repr__(self) -> str:
        return (
            "HashiCorpVaultSecretProvider("
            f"vault_addr={self._vault_addr!r}, "
            f"mount_point={self._mount_point!r}, "
            f"namespace={self._namespace!r}, "
            f"key_version={self._key_version})"
        )

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _normalize_vault_addr(vault_addr: str) -> str:
        if not isinstance(vault_addr, str) or not vault_addr.strip():
            raise SecretProviderConfigurationError("VAULT_ADDR_MISSING")
        parsed = urlparse(vault_addr.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise SecretProviderConfigurationError("VAULT_ADDR_INVALID")
        if parsed.query or parsed.fragment:
            raise SecretProviderConfigurationError("VAULT_ADDR_INVALID")
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"

    def _vault_path(self, reference: SecretReference) -> str:
        return VAULT_PATH_TEMPLATE.format(
            tenant_id=reference.tenant_id,
            secret_id=reference.id,
        )

    def _data_url(self, reference: SecretReference) -> str:
        return (
            f"{self._vault_addr}{VAULT_DATA_API_PREFIX}/{self._mount_point}"
            f"/data/{self._vault_path(reference)}"
        )

    def _metadata_url(self, reference: SecretReference) -> str:
        return (
            f"{self._vault_addr}{VAULT_DATA_API_PREFIX}/{self._mount_point}"
            f"/metadata/{self._vault_path(reference)}"
        )

    async def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        try:
            return await self._client.request(
                method,
                url,
                json=json_body,
                headers=self._headers,
            )
        except httpx.HTTPError:
            # 严禁把 URL/Token/请求体写进异常消息；只保留操作语义。
            raise SecretBackendUnavailableError(f"VAULT_UNAVAILABLE method={method}") from None

    # ------------------------------------------------------------- persistence
    async def _persist_material(
        self,
        reference: SecretReference,
        *,
        ciphertext: bytes,
        nonce: bytes,
        key_version: int,
        rotated_at: datetime | None,
        rotate: bool,
    ) -> None:
        envelope_payload: dict[str, Any] = {
            "alg": "AES-256-GCM",
            "ciphertext": _encode_material(ciphertext),
            "nonce": _encode_material(nonce),
            "key_version": key_version,
            "secret_uri": reference.secret_uri,
            "written_at": (rotated_at or datetime.now(UTC)).isoformat(),
        }
        response = await self._request(
            "POST",
            self._data_url(reference),
            json_body={"data": envelope_payload},
        )
        if response.status_code not in (200, 204):
            raise SecretBackendUnavailableError(
                f"VAULT_WRITE_REJECTED status={response.status_code}"
            )

        try:
            if rotate:
                updated = await self._repository.update_material(
                    secret_uri=reference.secret_uri,
                    tenant_id=normalize_tenant_id(reference.tenant_id),
                    ciphertext=None,
                    nonce=None,
                    key_version=key_version,
                    rotated_at=rotated_at,
                )
                if not updated:
                    raise SecretNotFoundError(f"SECRET_NOT_FOUND uri={reference.secret_uri}")
                reference.key_version = key_version
                reference.rotated_at = rotated_at
            else:
                await self._repository.add(reference)
        except Exception:
            # 仅新建场景做补偿删除：轮换时旧信封已被覆盖，删除只会让凭据彻底丢失。
            if not rotate:
                await self._delete_quietly(reference)
            raise

    async def _load_plaintext(self, reference: SecretReference) -> str:
        response = await self._request("GET", self._data_url(reference))
        if response.status_code == 404:
            raise SecretNotFoundError(f"SECRET_NOT_FOUND uri={reference.secret_uri}")
        if response.status_code != 200:
            raise SecretBackendUnavailableError(
                f"VAULT_READ_REJECTED status={response.status_code}"
            )

        try:
            body = response.json()
        except ValueError:
            raise SecretMaterialCorruptedError(
                f"VAULT_RESPONSE_INVALID uri={reference.secret_uri}"
            ) from None
        if not isinstance(body, dict):
            raise SecretMaterialCorruptedError(f"VAULT_RESPONSE_INVALID uri={reference.secret_uri}")

        outer = body.get("data")
        if not isinstance(outer, dict):
            raise SecretMaterialCorruptedError(f"VAULT_RESPONSE_INVALID uri={reference.secret_uri}")
        material = outer.get("data")
        if not isinstance(material, dict):
            raise SecretMaterialCorruptedError(f"VAULT_RESPONSE_INVALID uri={reference.secret_uri}")

        ciphertext = _decode_material(
            material.get("ciphertext"),
            field="ciphertext",
            secret_uri=reference.secret_uri,
        )
        nonce = _decode_material(
            material.get("nonce"),
            field="nonce",
            secret_uri=reference.secret_uri,
        )
        return self._decrypt_material(ciphertext, nonce, secret_uri=reference.secret_uri)

    async def _delete_quietly(self, reference: SecretReference) -> None:
        try:
            await self._request("DELETE", self._metadata_url(reference))
        except SecretProviderError:
            logger.warning(
                "vault_orphan_cleanup_failed path=%s",
                self._vault_path(reference),
            )

    async def aclose(self) -> None:
        await super().aclose()
        if self._owns_client:
            await self._client.aclose()


# ---------------------------------------------------------------------------
# 工厂
# ---------------------------------------------------------------------------
def create_secret_provider(
    settings: Settings,
    repository: SecretReferenceRepository,
    *,
    client: httpx.AsyncClient | None = None,
    key_version: int | None = None,
) -> BaseSecretProvider:
    """按 ``SECRET_PROVIDER_TYPE`` 构造真实 Provider 实现。"""
    try:
        envelope = AesGcmEnvelope.from_settings(settings)
    except ValueError as exc:
        raise SecretProviderConfigurationError("AES_GCM_MASTER_KEY_MISSING") from exc

    resolved_version = key_version or getattr(settings, "aes_gcm_key_version", 1)
    raw_provider_type = getattr(settings, "secret_provider_type", None)
    try:
        provider_type = SecretProviderTypeEnum(
            raw_provider_type or SecretProviderTypeEnum.LOCAL_AES_GCM
        )
    except ValueError:
        raise SecretProviderConfigurationError("SECRET_PROVIDER_TYPE_INVALID") from None

    if provider_type is SecretProviderTypeEnum.HASHICORP_VAULT:
        vault_addr = getattr(settings, "vault_addr", None)
        vault_token = getattr(settings, "vault_token", None)
        if not vault_addr or not vault_token:
            raise SecretProviderConfigurationError("VAULT_ADDR_OR_TOKEN_MISSING")
        return HashiCorpVaultSecretProvider(
            envelope=envelope,
            repository=repository,
            vault_addr=vault_addr,
            vault_token=vault_token,
            namespace=getattr(settings, "vault_namespace", None),
            key_version=resolved_version,
            client=client,
        )

    return EncryptedDatabaseSecretProvider(
        envelope=envelope,
        repository=repository,
        key_version=resolved_version,
    )
