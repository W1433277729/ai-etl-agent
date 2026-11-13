"""确定性序列化与密码学原语底座。

包含：
- ``canonical_json_bytes`` / ``compute_sha256_hex``：Canonical JSON 与 SHA256 指纹。
- ``Ed25519KeyManager``：真实的 Ed25519 签发/验签（Base64URL 无填充签名）。
- ``AesGcmEnvelope``：真实的 AES-256-GCM 信封加密（随机 96-bit nonce）。

严禁使用 Mock、伪随机数拼接或硬编码签名替代真实密码学调用。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel

__all__ = [
    "Ed25519KeyManager",
    "AesGcmEnvelope",
    "canonical_json_bytes",
    "compute_sha256_hex",
]

AES_256_KEY_BYTES: Final[int] = 32
AES_GCM_NONCE_BYTES: Final[int] = 12
ED25519_SIGNATURE_BYTES: Final[int] = 64
DEFAULT_ED25519_KEY_ID: Final[str] = "etl-agent-harness-k1"


# ---------------------------------------------------------------------------
# Canonical JSON + SHA256
# ---------------------------------------------------------------------------
def canonical_json_bytes(data: Any) -> bytes:
    """把数据序列化为确定性 UTF-8 JSON 字节。

    规则（与项目分析文档 1.3.2 完全一致）：
    - 字典 Key 递归升序；
    - 分隔符无空白（``,`` 与 ``:``）；
    - 保留非 ASCII 字符（UTF-8）；
    - 禁止 NaN / Infinity。

    Pydantic v2 模型会先以 ``mode="json"`` 转成原生 JSON 结构，保证 UUID、日期等
    类型可稳定序列化。
    """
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


# ---------------------------------------------------------------------------
# Base64URL helpers（无填充）
# ---------------------------------------------------------------------------
def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    if not isinstance(encoded, str):
        raise TypeError("Base64URL 输入必须是字符串")
    padded = encoded + "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


# ---------------------------------------------------------------------------
# Ed25519
# ---------------------------------------------------------------------------
def _as_pem_bytes(value: str | bytes) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise TypeError("PEM 必须是 str 或 bytes")


def _load_private_key(value: str | bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(_as_pem_bytes(value), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("提供的 PEM 不是 Ed25519 私钥")
    return key


def _load_public_key(value: str | bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(_as_pem_bytes(value))
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("提供的 PEM 不是 Ed25519 公钥")
    return key


class Ed25519KeyManager:
    """Ed25519 密钥管理器。

    支持三种构造方式：
    1. 同时提供私钥与公钥（会校验二者是否匹配）；
    2. 仅提供公钥（只读验证者，签名时抛 ``RuntimeError``）；
    3. 都不提供（自动生成一对新密钥，仅用于开发/测试）。

    ``from_env()`` 从 ``ED25519_PRIVATE_KEY_PEM`` / ``ED25519_PUBLIC_KEY_PEM`` /
    ``ED25519_KEY_ID`` 加载；``from_settings()`` 从 ``Settings`` 加载。
    """

    def __init__(
        self,
        private_key_pem: str | bytes | None = None,
        public_key_pem: str | bytes | None = None,
        key_id: str = DEFAULT_ED25519_KEY_ID,
    ) -> None:
        if not key_id or not key_id.strip():
            raise ValueError("key_id 不得为空")
        self._key_id = key_id.strip()

        private_key: Ed25519PrivateKey | None = None
        if private_key_pem is not None:
            private_key = _load_private_key(private_key_pem)

        if private_key is not None:
            derived_public = private_key.public_key()
            if public_key_pem is not None:
                supplied_public = _load_public_key(public_key_pem)
                if supplied_public.public_bytes_raw() != derived_public.public_bytes_raw():
                    raise ValueError("提供的 Ed25519 公钥与私钥不匹配")
                public_key = supplied_public
            else:
                public_key = derived_public
        elif public_key_pem is not None:
            public_key = _load_public_key(public_key_pem)
        else:
            private_key = Ed25519PrivateKey.generate()
            public_key = private_key.public_key()

        self._private_key = private_key
        self._public_key = public_key

    # ------------------------------------------------------------- properties
    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def has_private_key(self) -> bool:
        return self._private_key is not None

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    # --------------------------------------------------------------- PEM export
    def export_private_key_pem(self) -> str:
        if self._private_key is None:
            raise RuntimeError("当前实例没有私钥，无法导出")
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")

    def export_public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    # ---------------------------------------------------------------- signing
    def sign_detached(self, message: bytes) -> str:
        """对消息做 Ed25519 分离签名，返回 Base64URL 无填充字符串。"""
        if self._private_key is None:
            raise RuntimeError("当前实例没有私钥，无法签名")
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message 必须是 bytes")
        signature = self._private_key.sign(bytes(message))
        return _b64url_encode(signature)

    def verify_detached(self, message: bytes, signature_b64: str) -> bool:
        """验证 Ed25519 分离签名；任何格式错误或验签失败都返回 False。"""
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message 必须是 bytes")
        if not isinstance(signature_b64, str):
            return False

        candidate = signature_b64.strip()
        if not candidate:
            return False

        try:
            signature = _b64url_decode(candidate)
        except (binascii.Error, ValueError, TypeError):
            return False

        if len(signature) != ED25519_SIGNATURE_BYTES:
            return False

        try:
            self._public_key.verify(signature, bytes(message))
        except InvalidSignature:
            return False
        return True

    # ----------------------------------------------------------------- loaders
    @classmethod
    def from_env(cls, key_id: str | None = None) -> Ed25519KeyManager:
        # 空字符串等同于未配置，避免 .env 中的空占位符触发 PEM 解析错误。
        return cls(
            private_key_pem=os.environ.get("ED25519_PRIVATE_KEY_PEM") or None,
            public_key_pem=os.environ.get("ED25519_PUBLIC_KEY_PEM") or None,
            key_id=key_id or os.environ.get("ED25519_KEY_ID", DEFAULT_ED25519_KEY_ID),
        )

    @classmethod
    def from_settings(cls, settings: Any) -> Ed25519KeyManager:
        return cls(
            private_key_pem=getattr(settings, "ed25519_private_key_pem", None),
            public_key_pem=getattr(settings, "ed25519_public_key_pem", None),
            key_id=getattr(settings, "ed25519_key_id", DEFAULT_ED25519_KEY_ID),
        )


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
class AesGcmEnvelope:
    """AES-256-GCM 信封加密。

    - 密钥必须为 32 字节（256 bit）。
    - 每次加密生成独立的 96-bit 随机 nonce，返回 ``(ciphertext, nonce)``；
      密文已包含 GCM tag，解密时由 ``AESGCM.decrypt`` 校验完整性。
    - 未显式传入密钥时依次尝试 ``AES_GCM_MASTER_KEY_B64`` 环境变量；仍不存在则生成
      临时的随机密钥（仅供开发/测试，进程重启后旧密文不可解）。
    """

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
                resolved = _b64url_decode(key_b64.strip())
            except (binascii.Error, ValueError, TypeError) as exc:
                raise ValueError("AES_GCM_MASTER_KEY_B64 不是合法的 Base64URL 字符串") from exc
        elif key is not None:
            resolved = bytes(key)
        else:
            env_key = os.environ.get("AES_GCM_MASTER_KEY_B64")
            resolved = _b64url_decode(env_key.strip()) if env_key else None

        if resolved is None:
            resolved = AESGCM.generate_key(bit_length=256)

        if len(resolved) != AES_256_KEY_BYTES:
            raise ValueError(
                f"AES-256-GCM 密钥必须为 {AES_256_KEY_BYTES} 字节，实际为 {len(resolved)} 字节"
            )

        self._key = resolved
        self._aead = AESGCM(resolved)

    # ------------------------------------------------------------- properties
    @property
    def key_fingerprint(self) -> str:
        """密钥指纹（SHA256 前 16 位十六进制），用于日志/版本识别，不泄露密钥。"""
        return hashlib.sha256(self._key).hexdigest()[:16]

    # -------------------------------------------------------------- encrypt
    def encrypt_secret(self, plaintext: str) -> tuple[bytes, bytes]:
        """加密明文，返回 ``(ciphertext, nonce)``。"""
        if not isinstance(plaintext, str):
            raise TypeError("plaintext 必须是 str")
        nonce = os.urandom(AES_GCM_NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, plaintext.encode("utf-8"), None)
        return ciphertext, nonce

    # -------------------------------------------------------------- decrypt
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

    # ----------------------------------------------------------------- loaders
    @classmethod
    def from_settings(cls, settings: Any) -> AesGcmEnvelope:
        key_b64 = getattr(settings, "aes_gcm_master_key_b64", None)
        if not key_b64:
            raise ValueError("AES_GCM_MASTER_KEY_B64 未配置，无法构造 AesGcmEnvelope")
        return cls(key_b64=key_b64)
