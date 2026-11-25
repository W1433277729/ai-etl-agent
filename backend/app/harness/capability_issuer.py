"""Ed25519 单次 Capability Token 签发与验签。

严格实现项目分析文档 **1.3.3**：

- Token 编码：``base64url(canonical_json_bytes(payload)) + "." +
  base64url(ed25519_signature)``；
- 硬性 TTL：``exp - iat == 300`` 秒；
- 声明绑定：``jti`` / ``iss`` / ``sub`` / ``tenant_id`` / ``tool`` / ``env`` /
  ``prep_id`` / ``prep_fp`` / ``artifact_sha256`` / ``scope`` / ``once = true``；
- 私钥只驻留控制面（``CapabilityIssuer``），``CapabilityVerifier`` 使用公钥验签；
- 签发后立即写入 ``capability_tokens`` 表（``status = ISSUED``），禁止在入队前
  提前核销；由数据面 Worker 认领执行时通过 ``ReplayGuard.consume_once``
  以 PostgreSQL 条件更新优先 + Redis SETNX 原子核销为 ``CONSUMED``。

任何格式错误、签名不匹配、TTL 被放宽、声明不匹配都统一抛出 403 结构化错误。
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from fastapi import Depends, HTTPException, status
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.crypto_canonical import Ed25519KeyManager, canonical_json_bytes
from app.models.enums import CapabilityTokenStatusEnum, EnvironmentEnum
from app.models.harness import CapabilityToken
from app.schemas.harness import CapabilityTokenClaims

__all__ = [
    "CAPABILITY_ISSUER",
    "CAPABILITY_TOKEN_TTL_SECONDS",
    "HARNESS_TOOL_ROLLBACK",
    "HARNESS_TOOL_SEATUNNEL",
    "CapabilityClaimMismatchError",
    "CapabilityExpiredError",
    "CapabilityIssuer",
    "CapabilityMalformedError",
    "CapabilityTokenError",
    "CapabilityVerifier",
    "IssuedCapability",
    "get_capability_issuer",
    "get_capability_signing_key",
    "get_capability_verifier",
]

CAPABILITY_TOKEN_TTL_SECONDS = 300
CAPABILITY_ISSUER = "etl-agent-harness-pdp"
HARNESS_TOOL_SEATUNNEL = "seatunnel.execute_pipeline"
HARNESS_TOOL_ROLLBACK = "seatunnel.rollback_pipeline"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# 错误
# ---------------------------------------------------------------------------
class CapabilityTokenError(HTTPException):
    """Capability Token 校验失败的基类（一律 403）。"""

    error_code = "CAPABILITY_TOKEN_INVALID"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=self.error_code,
        )
        self.message = message or self.error_code


class CapabilityMalformedError(CapabilityTokenError):
    error_code = "CAPABILITY_TOKEN_MALFORMED"


class CapabilitySignatureError(CapabilityTokenError):
    error_code = "CAPABILITY_TOKEN_SIGNATURE_INVALID"


class CapabilityExpiredError(CapabilityTokenError):
    error_code = "CAPABILITY_TOKEN_EXPIRED"


class CapabilityClaimMismatchError(CapabilityTokenError):
    error_code = "CAPABILITY_TOKEN_CLAIM_MISMATCH"


# ---------------------------------------------------------------------------
# Base64URL（无填充）工具
# ---------------------------------------------------------------------------
def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise CapabilityMalformedError("Token 分段为空")
    try:
        return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except (binascii.Error, ValueError) as exc:
        raise CapabilityMalformedError("Base64URL 解码失败") from exc


# ---------------------------------------------------------------------------
# 签发结果
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class IssuedCapability:
    """一次签发的完整产物（``token`` 为紧凑签名信封字符串）。"""

    token: str
    payload: dict[str, Any]
    jti: str
    issued_at: datetime
    expires_at: datetime
    signature: str

    @property
    def claims(self) -> CapabilityTokenClaims:
        return CapabilityTokenClaims.model_validate(self.payload)


# ---------------------------------------------------------------------------
# 签发器
# ---------------------------------------------------------------------------
class CapabilityIssuer:
    """控制面签发器：持有 Ed25519 私钥，负责签名与落库。"""

    def __init__(
        self,
        signing_key: Ed25519KeyManager,
        *,
        ttl_seconds: int = CAPABILITY_TOKEN_TTL_SECONDS,
        issuer: str = CAPABILITY_ISSUER,
    ) -> None:
        if signing_key is None or not signing_key.has_private_key:
            raise ValueError("CapabilityIssuer 必须持有一个含私钥的 Ed25519 密钥管理器")
        if ttl_seconds != CAPABILITY_TOKEN_TTL_SECONDS:
            raise ValueError(f"Capability Token TTL 必须严格等于 {CAPABILITY_TOKEN_TTL_SECONDS} 秒")
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("issuer 不得为空")
        self._signing_key = signing_key
        self._ttl_seconds = ttl_seconds
        self._issuer = issuer.strip()

    # ------------------------------------------------------------- properties
    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def ttl_seconds(self) -> int:
        return self._ttl_seconds

    @property
    def signing_key(self) -> Ed25519KeyManager:
        return self._signing_key

    # ----------------------------------------------------------------- payload
    def build_payload(
        self,
        *,
        tenant_id: uuid.UUID,
        operator_id: uuid.UUID,
        tool: str,
        environment: EnvironmentEnum | str,
        preparation_id: uuid.UUID,
        preparation_fingerprint: str,
        artifact_sha256: str,
        scope: dict[str, Any] | None = None,
        issued_at: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool 不得为空")
        if not _HEX64_RE.match(str(preparation_fingerprint)):
            raise ValueError("preparation_fingerprint 必须是 64 位小写十六进制")
        if not _HEX64_RE.match(str(artifact_sha256)):
            raise ValueError("artifact_sha256 必须是 64 位小写十六进制")

        moment = issued_at or datetime.now(UTC)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        moment = moment.astimezone(UTC).replace(microsecond=0)
        issued_ts = int(moment.timestamp())

        return {
            "v": 1,
            "jti": f"cap_{uuid.uuid4()}",
            "iss": self._issuer,
            "sub": str(operator_id),
            "tenant_id": str(tenant_id),
            "tool": tool,
            "env": (
                environment.value if isinstance(environment, EnvironmentEnum) else str(environment)
            ),
            "prep_id": str(preparation_id),
            "prep_fp": str(preparation_fingerprint),
            "artifact_sha256": str(artifact_sha256),
            "scope": dict(scope or {}),
            "iat": issued_ts,
            "exp": issued_ts + self._ttl_seconds,
            "once": True,
        }

    def encode_payload(self, payload: dict[str, Any]) -> tuple[str, str]:
        """把 payload 编码并签名，返回 ``(token, signature_b64url)``。"""
        canonical = canonical_json_bytes(payload)
        signature = self._signing_key.sign_detached(canonical)
        token = f"{_b64url_encode(canonical)}.{signature}"
        return token, signature

    # ------------------------------------------------------------------- issue
    async def issue(
        self,
        db: Any,
        *,
        tenant_id: uuid.UUID,
        operator_id: uuid.UUID,
        tool: str,
        environment: EnvironmentEnum | str,
        preparation_id: uuid.UUID,
        preparation_fingerprint: str,
        artifact_sha256: str,
        scope: dict[str, Any] | None = None,
        issued_at: datetime | None = None,
    ) -> IssuedCapability:
        """签发一枚 300 秒单次令牌并写入 ``capability_tokens``（``ISSUED``）。"""
        payload = self.build_payload(
            tenant_id=tenant_id,
            operator_id=operator_id,
            tool=tool,
            environment=environment,
            preparation_id=preparation_id,
            preparation_fingerprint=preparation_fingerprint,
            artifact_sha256=artifact_sha256,
            scope=scope,
            issued_at=issued_at,
        )
        token, signature = self.encode_payload(payload)
        issued_at_dt = datetime.fromtimestamp(int(payload["iat"]), tz=UTC)
        expires_at_dt = issued_at_dt + timedelta(seconds=self._ttl_seconds)

        record = CapabilityToken(
            jti=str(payload["jti"]),
            tenant_id=tenant_id,
            preparation_id=preparation_id,
            issued_to_operator_id=operator_id,
            tool_name=str(payload["tool"]),
            artifact_sha256=str(payload["artifact_sha256"]),
            payload_json=payload,
            ed25519_signature=signature,
            status=CapabilityTokenStatusEnum.ISSUED,
            issued_at=issued_at_dt,
            expires_at=expires_at_dt,
            consumed_at=None,
            consumed_by_run_id=None,
        )
        await db.add_capability_token(record)
        return IssuedCapability(
            token=token,
            payload=payload,
            jti=str(payload["jti"]),
            issued_at=issued_at_dt,
            expires_at=expires_at_dt,
            signature=signature,
        )


# ---------------------------------------------------------------------------
# 验签器
# ---------------------------------------------------------------------------
class CapabilityVerifier:
    """验签器：使用 Ed25519 公钥校验签名、TTL、工具名与制品指纹。"""

    def __init__(
        self,
        verify_key: Ed25519KeyManager,
        *,
        ttl_seconds: int = CAPABILITY_TOKEN_TTL_SECONDS,
    ) -> None:
        if verify_key is None:
            raise ValueError("CapabilityVerifier 必须注入 Ed25519 密钥管理器")
        if ttl_seconds != CAPABILITY_TOKEN_TTL_SECONDS:
            raise ValueError(f"Capability Token TTL 必须严格等于 {CAPABILITY_TOKEN_TTL_SECONDS} 秒")
        self._verify_key = verify_key
        self._ttl_seconds = ttl_seconds

    @property
    def verify_key(self) -> Ed25519KeyManager:
        return self._verify_key

    # ------------------------------------------------------------------ decode
    def decode(self, token_str: str) -> dict[str, Any]:
        """拆解紧凑签名信封并验签（不做声明时效校验）。"""
        if not isinstance(token_str, str) or not token_str.strip():
            raise CapabilityMalformedError("Token 不得为空")
        parts = token_str.strip().split(".")
        if len(parts) != 2:
            raise CapabilityMalformedError("Token 必须由 payload.signature 两段组成")
        payload_b64, signature_b64 = parts
        payload_bytes = _b64url_decode(payload_b64)

        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CapabilityMalformedError("Token payload 不是合法 JSON") from exc
        if not isinstance(payload, dict):
            raise CapabilityMalformedError("Token payload 必须是 JSON 对象")

        # 只接受 Canonical JSON 编码，杜绝同一 payload 的多种编码歧义。
        if canonical_json_bytes(payload) != payload_bytes:
            raise CapabilityMalformedError("Token payload 未使用 Canonical JSON 编码")

        if not self._verify_key.verify_detached(payload_bytes, signature_b64):
            raise CapabilitySignatureError("Ed25519 签名验签失败")
        return payload

    # ------------------------------------------------------------------ verify
    def verify(
        self,
        token_str: str,
        *,
        expected_tool: str | None = None,
        expected_artifact_sha256: str | None = None,
        expected_tenant_id: uuid.UUID | str | None = None,
        expected_preparation_id: uuid.UUID | str | None = None,
        expected_preparation_fingerprint: str | None = None,
        now: datetime | None = None,
    ) -> CapabilityTokenClaims:
        """完整校验并返回结构化声明。"""
        payload = self.decode(token_str)
        try:
            claims = CapabilityTokenClaims.model_validate(payload)
        except ValidationError as exc:
            raise CapabilityMalformedError("Token 声明字段不完整或类型非法") from exc

        if claims.v != 1:
            raise CapabilityMalformedError(f"不支持的 Token 版本: {claims.v}")
        if claims.once is not True:
            raise CapabilityMalformedError("Capability Token 必须声明 once=true")
        if claims.exp - claims.iat != self._ttl_seconds:
            raise CapabilityMalformedError(f"Token TTL 必须严格等于 {self._ttl_seconds} 秒")

        moment = now or datetime.now(UTC)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        if int(moment.timestamp()) > claims.exp:
            raise CapabilityExpiredError("Capability Token 已过期")

        if expected_tool is not None and claims.tool != expected_tool:
            raise CapabilityClaimMismatchError(
                f"Token tool 声明不匹配：期望 {expected_tool}，实际 {claims.tool}"
            )
        if (
            expected_artifact_sha256 is not None
            and claims.artifact_sha256 != expected_artifact_sha256
        ):
            raise CapabilityClaimMismatchError("Token artifact_sha256 与期望制品指纹不匹配")
        if expected_tenant_id is not None and claims.tenant_id != str(expected_tenant_id):
            raise CapabilityClaimMismatchError("Token tenant_id 与期望租户不匹配")
        if expected_preparation_id is not None and claims.prep_id != str(expected_preparation_id):
            raise CapabilityClaimMismatchError("Token prep_id 与期望准备单不匹配")
        if (
            expected_preparation_fingerprint is not None
            and claims.prep_fp != expected_preparation_fingerprint
        ):
            raise CapabilityClaimMismatchError("Token prep_fp 与准备单指纹不匹配")
        return claims


# ---------------------------------------------------------------------------
# FastAPI 依赖
# ---------------------------------------------------------------------------
@lru_cache(maxsize=4)
def _cached_capability_key(
    private_key_pem: str | None,
    public_key_pem: str | None,
    key_id: str,
) -> Ed25519KeyManager:
    """按 PEM 缓存密钥管理器：签发与验签必须使用同一对密钥。"""
    return Ed25519KeyManager(
        private_key_pem=private_key_pem,
        public_key_pem=public_key_pem,
        key_id=key_id,
    )


def get_capability_signing_key(
    settings: Settings = Depends(get_settings),
) -> Ed25519KeyManager:
    """Capability Token 签名密钥（控制面私钥）；测试可覆盖为固定密钥对。"""
    return _cached_capability_key(
        settings.ed25519_private_key_pem,
        settings.ed25519_public_key_pem,
        settings.ed25519_key_id,
    )


def get_capability_issuer(
    signing_key: Ed25519KeyManager = Depends(get_capability_signing_key),
    settings: Settings = Depends(get_settings),
) -> CapabilityIssuer:
    return CapabilityIssuer(
        signing_key,
        ttl_seconds=settings.capability_token_ttl_seconds,
    )


def get_capability_verifier(
    signing_key: Ed25519KeyManager = Depends(get_capability_signing_key),
    settings: Settings = Depends(get_settings),
) -> CapabilityVerifier:
    return CapabilityVerifier(
        signing_key,
        ttl_seconds=settings.capability_token_ttl_seconds,
    )
