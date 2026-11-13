"""全局配置（Pydantic Settings v2）。

安全约束：
- 任何密钥只允许通过环境变量 / .env / Vault 注入；代码中的默认值仅用于本地开发。
- ``APP_ENV=production`` 时强制校验 Ed25519 私钥/公钥、AES-256-GCM 主密钥与 JWT 密钥，
  缺失或仍为占位符会直接抛错，避免带着弱密钥上线。
- Capability Token 的 TTL 被硬性锁定为 300 秒（Agent.md 红线第 5 条）。
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/app/core/config.py -> backend/
_BACKEND_DIR = Path(__file__).resolve().parents[2]
_DEFAULT_ENV_FILE = _BACKEND_DIR / ".env"

AppEnv = Literal["development", "staging", "production", "test"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
SecretProviderType = Literal["LOCAL_AES_GCM", "HASHICORP_VAULT"]
JwtAlgorithm = Literal["HS256", "HS384", "HS512"]


class Settings(BaseSettings):
    """进程级全局配置。

    环境变量名与字段名大小写不敏感，例如 ``ED25519_PRIVATE_KEY_PEM`` 对应
    ``ed25519_private_key_pem``。
    """

    model_config = SettingsConfigDict(
        env_file=(str(_DEFAULT_ENV_FILE),),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        validate_default=True,
    )

    # ------------------------------------------------------------------ app
    app_name: str = "2.8 ETL-Agent Data Integration Platform"
    app_env: AppEnv = "development"
    log_level: LogLevel = "INFO"
    api_host: str = "0.0.0.0"
    api_port: int = Field(default=8000, ge=1, le=65535)

    # ------------------------------------------------------------ datastores
    control_database_url: str = (
        "postgresql+asyncpg://etl_control:etl_control_dev_password@localhost:5432/control_db"
    )
    target_database_url: str = (
        "postgresql+asyncpg://dw_user:dw_user_dev_password@localhost:5433/dw_olap"
    )
    redis_url: str = "redis://:redis_dev_password@localhost:6379/0"

    # ------------------------------------------- Ed25519 capability-token keys
    ed25519_private_key_pem: str | None = None
    ed25519_public_key_pem: str | None = None
    ed25519_key_id: str = "etl-agent-harness-k1"

    # ------------------------------------------------ AES-256-GCM secret vault
    aes_gcm_master_key_b64: str | None = None
    aes_gcm_key_version: int = Field(default=1, ge=1)

    # ------------------------------------------------------- capability token
    capability_token_ttl_seconds: int = Field(default=300, ge=300, le=300)
    capability_replay_ttl_seconds: int = Field(default=600, ge=300)

    # ------------------------------------------------------ JWT (Phase 1 RBAC)
    jwt_secret_key: str = "CHANGE_ME_jwt_secret_key_at_least_32_chars"
    jwt_algorithm: JwtAlgorithm = "HS256"
    jwt_expire_minutes: int = Field(default=60, ge=1, le=1440)

    # ------------------------------------------------ SecretProvider (Phase 2)
    secret_provider_type: SecretProviderType = "LOCAL_AES_GCM"
    vault_addr: str | None = None
    vault_token: str | None = None
    vault_namespace: str | None = None

    # -------------------------------------------- metadata explorer (Phase 2)
    metadata_query_timeout_seconds: int = Field(default=5, ge=1, le=60)
    metadata_sample_limit: int = Field(default=10, ge=1, le=100)

    # -------------------------------------------------- data plane (Phase 5/6)
    #: SeaTunnel Zeta REST API 根地址；为空时 Worker 直接落到内置 Embedded Runner。
    seatunnel_rest_url: str | None = None
    #: REST 请求超时与作业状态轮询间隔（秒）。
    seatunnel_request_timeout_seconds: float = Field(default=10.0, gt=0)
    seatunnel_poll_interval_seconds: float = Field(default=0.5, gt=0)
    #: 嵌入式 Runner 的 micro-batch 行数。
    worker_batch_size: int = Field(default=50, ge=1, le=100_000)

    # ------------------------------------------------------------- validators
    @field_validator(
        "ed25519_private_key_pem",
        "ed25519_public_key_pem",
        mode="before",
    )
    @classmethod
    def _normalize_pem(cls, value: object) -> str | None:
        """把 .env 中常见的字面量 ``\\n`` 还原为真实换行，并把空串归一为 None。"""
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError("PEM 配置必须是字符串")
        normalized = value.strip()
        if not normalized:
            return None
        return normalized.replace("\\n", "\n")

    @field_validator("ed25519_key_id", "jwt_secret_key")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("配置项不得为空")
        return value.strip()

    @field_validator("capability_token_ttl_seconds")
    @classmethod
    def _enforce_capability_ttl(cls, value: int) -> int:
        # Agent.md 红线第 5 条：有效期严格限制为 300 秒。
        if value != 300:
            raise ValueError("CAPABILITY_TOKEN_TTL_SECONDS 必须严格等于 300 秒")
        return value

    @model_validator(mode="after")
    def _validate_cross_field_constraints(self) -> Settings:
        if self.capability_replay_ttl_seconds < self.capability_token_ttl_seconds:
            raise ValueError("CAPABILITY_REPLAY_TTL_SECONDS 不得小于 Capability Token TTL")

        if self.app_env == "production":
            if not self.ed25519_private_key_pem or not self.ed25519_public_key_pem:
                raise ValueError(
                    "生产环境必须配置 ED25519_PRIVATE_KEY_PEM 与 ED25519_PUBLIC_KEY_PEM"
                )
            if not self.aes_gcm_master_key_b64:
                raise ValueError("生产环境必须配置 AES_GCM_MASTER_KEY_B64")
            if self.jwt_secret_key.startswith("CHANGE_ME") or len(self.jwt_secret_key) < 32:
                raise ValueError("生产环境必须配置长度 >=32 的真实 JWT_SECRET_KEY")
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """返回进程级单例配置。

    测试中可调用 ``get_settings.cache_clear()`` 重置缓存后重新构造。
    """
    return Settings()
