"""pytest 公共夹具。

T1.2 提供密码学与配置相关夹具；后续任务（T1.3 模型、T1.4 RBAC/SoD）在此基础上扩展。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# 保证无论从仓库根目录还是 backend/ 目录运行 pytest，都能 import app.*
BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# 让测试可以直接 import 同目录下的测试支撑模块（如 support_fakes）。
TESTS_ROOT = Path(__file__).resolve().parent
if str(TESTS_ROOT) not in sys.path:
    sys.path.insert(0, str(TESTS_ROOT))

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.crypto_canonical import AesGcmEnvelope, Ed25519KeyManager  # noqa: E402


@pytest.fixture(scope="session")
def backend_root() -> Path:
    """backend/ 目录的绝对路径。"""
    return BACKEND_ROOT


@pytest.fixture()
def settings() -> Settings:
    """隔离宿主机环境变量的测试配置。"""
    get_settings.cache_clear()
    return Settings(
        app_env="test",
        ed25519_private_key_pem=None,
        ed25519_public_key_pem=None,
        aes_gcm_master_key_b64=None,
        capability_token_ttl_seconds=300,
        capability_replay_ttl_seconds=600,
    )


@pytest.fixture()
def ed25519_manager() -> Ed25519KeyManager:
    """自动生成一对真实 Ed25519 密钥，供签发/验签测试使用。"""
    return Ed25519KeyManager(key_id="test-capability-key-1")


@pytest.fixture()
def ed25519_public_only_manager(ed25519_manager: Ed25519KeyManager) -> Ed25519KeyManager:
    """仅含公钥的只读验证者。"""
    return Ed25519KeyManager(
        public_key_pem=ed25519_manager.export_public_key_pem(),
        key_id="test-capability-key-1-public",
    )


@pytest.fixture()
def aes_gcm_key() -> bytes:
    """固定 32 字节测试密钥，保证测试可复现。"""
    return bytes(range(32))


@pytest.fixture()
def aes_gcm_envelope(aes_gcm_key: bytes) -> AesGcmEnvelope:
    return AesGcmEnvelope(key=aes_gcm_key)
