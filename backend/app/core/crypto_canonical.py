"""确定性序列化与密码学原语底座。

包含：
- ``canonical_json_bytes`` / ``compute_sha256_hex`` / ``sha256_hex``：Canonical JSON 与摘要。
- ``AesGcmEnvelope``：真实的 AES-256-GCM 信封加密（随机 96-bit nonce）。
"""

from __future__ import annotations

import binascii
import hashlib
import json
import os
from typing import Any, Final

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel

from app.core.utils import b64url_decode

__all__ = [
    "AesGcmEnvelope",
    "canonical_json_bytes",
    "compute_sha256_hex",
    "sha256_hex",
]

AES_256_KEY_BYTES: Final[int] = 32
AES_GCM_NONCE_BYTES: Final[int] = 12


def canonical_json_bytes(data: Any) -> bytes:
    """把数据序列化为确定性 UTF-8 JSON 字节。"""
    if isinstance(data, BaseModel):
        data = data.model_dump(mode="json")
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_sha256_hex(data: dict[str, Any]) -> str:
    """对 Canonical JSON 字节计算 SHA256 小写十六进制摘要。"""
    return hashlib.sha256(canonical_json_bytes(data)).hexdigest()


sha256_hex = compute_sha256_hex


class AesGcmEnvelope:
    """AES-256-GCM 信封加密。"""

    def __init__(
        self,
        key: bytes | None = None,
        *,
        key_b64: str | None = None,
    ) -> None:
        if key is not None and key_b64 is not None:
            raise ValueError("key 与 key_b64 只能提供其一")

        resolved: bytes | None
        if key_b64 is not None:
            try:
                resolved = b64url_decode(key_b64.strip())
            except (binascii.Error, ValueError, TypeError) as exc:
                raise ValueError("AES_GCM_MASTER_KEY_B64 不是合法的 Base64URL 字符串") from exc
        elif key is not None:
            resolved = bytes(key)
        else:
            env_key = os.environ.get("AES_GCM_MASTER_KEY_B64")
            resolved = b64url_decode(env_key.strip()) if env_key else None

        if resolved is None:
            resolved = AESGCM.generate_key(bit_length=256)

        if len(resolved) != AES_256_KEY_BYTES:
            raise ValueError(
                f"AES-256-GCM 密钥必须为 {AES_256_KEY_BYTES} 字节，实际为 {len(resolved)} 字节"
            )

        self._key = resolved
        self._aead = AESGCM(resolved)

    @property
    def key_fingerprint(self) -> str:
        """密钥指纹（SHA256 前 16 位十六进制），用于日志/版本识别，不泄露密钥。"""
        return hashlib.sha256(self._key).hexdigest()[:16]

    def encrypt_secret(self, plaintext: str) -> tuple[bytes, bytes]:
        """加密明文，返回 ``(ciphertext, nonce)``。"""
        if not isinstance(plaintext, str):
            raise TypeError("plaintext 必须是 str")
        nonce = os.urandom(AES_GCM_NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, plaintext.encode("utf-8"), None)
        return ciphertext, nonce

    def decrypt_secret(self, ciphertext: bytes, nonce: bytes) -> str:
        """解密并校验 GCM tag；密文/密钥/nonce 不匹配时抛 ``InvalidTag``。"""
        if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
            raise TypeError("ciphertext 必须是 bytes")
        if not isinstance(nonce, (bytes, bytearray, memoryview)):
            raise TypeError("nonce 必须是 bytes")

        nonce_bytes = bytes(nonce)
        if len(nonce_bytes) != AES_GCM_NONCE_BYTES:
            raise ValueError(
                f"AES-GCM nonce 必须为 {AES_GCM_NONCE_BYTES} 字节，实际为 {len(nonce_bytes)} 字节"
            )

        plaintext = self._aead.decrypt(nonce_bytes, bytes(ciphertext), None)
        return plaintext.decode("utf-8")

    @classmethod
    def from_settings(cls, settings: Any) -> AesGcmEnvelope:
        key_b64 = getattr(settings, "aes_gcm_master_key_b64", None)
        if not key_b64:
            raise ValueError("AES_GCM_MASTER_KEY_B64 未配置，无法构造 AesGcmEnvelope")
        return cls(key_b64=key_b64)
