"""全局配置（Pydantic Settings v2）。

安全约束：
- 任何密钥只允许通过环境变量 / .env 注入；代码中的默认值仅用于本地开发。
- ``APP_ENV=production`` 时强制校验 AES-256-GCM 主密钥与 JWT 密钥，
  缺失或仍为占位符会直接抛错，避免带着弱密钥上线。
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_DIR = Path(__file__).resolve().parents[2]
_DEFAULT_ENV_FILE = _BACKEND_DIR / ".env"

AppEnv = Literal["development", "staging", "production", "test"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
SecretProviderType = Literal["LOCAL_AES_GCM"]
JwtAlgorithm = Literal["HS256", "HS384", "HS512"]
LlmProviderType = Literal["DETERMINISTIC", "OPENAI", "ANTHROPIC", "DEEPSEEK"]


class Settings(BaseSettings):
    """进程级全局配置。"""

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
    api_host: str = "0.0.0.0"  # noqa: S104
    api_port: int = Field(default=8000, ge=1, le=65535)

    # ------------------------------------------------------------ datastores
    control_database_url: str = (
        "postgresql+asyncpg://etl_control:etl_control_dev_password@localhost:5432/control_db"
    )
    target_database_url: str = (
        "postgresql+asyncpg://dw_user:dw_user_dev_password@localhost:5433/dw_olap"
    )
    redis_url: str = "redis://:redis_dev_password@localhost:6379/0"
    checkpointer_pool_min_size: int = Field(default=2, ge=1, le=100)
    checkpointer_pool_max_size: int = Field(default=10, ge=1, le=200)

    # ------------------------------------------------ AES-256-GCM secret vault
    aes_gcm_master_key_b64: str | None = None
    aes_gcm_key_version: int = Field(default=1, ge=1)

    # ------------------------------------------------------ JWT (RBAC)
    jwt_secret_key: str = "CHANGE_ME_jwt_secret_key_at_least_32_chars"  # noqa: S105
    jwt_algorithm: JwtAlgorithm = "HS256"
    jwt_expire_minutes: int = Field(default=60, ge=1, le=1440)

    # ------------------------------------------------ SecretProvider
    secret_provider_type: SecretProviderType = "LOCAL_AES_GCM"  # noqa: S105

    # ------------------------------------------- LLM Provider（可选，默认离线）
    etl_llm_provider: LlmProviderType = "DETERMINISTIC"
    etl_llm_api_key: SecretStr | None = None
    etl_llm_base_url: str | None = None
    etl_llm_model: str | None = None
    etl_llm_model_intent_recall: str | None = None
    etl_llm_model_sql_repair: str | None = None
    etl_llm_model_rca_diagnosis: str | None = None
    etl_llm_timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    etl_llm_max_output_tokens: int = Field(default=4096, gt=0, le=131_072)
    etl_llm_temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    etl_llm_max_retries: int = Field(default=2, ge=0, le=5)
    etl_llm_tenant_rpm_limit: int = Field(default=60, ge=0, le=100_000)
    etl_llm_tenant_daily_token_limit: int = Field(default=500_000, ge=0, le=100_000_000)

    # ------------------------------------------------- observability & trace
    metrics_enabled: bool = True

    # -------------------------------------------- metadata explorer
    metadata_query_timeout_seconds: int = Field(default=5, ge=1, le=60)
    metadata_sample_limit: int = Field(default=10, ge=1, le=100)
    metadata_file_allowed_root: str = ""
    metadata_fetch_timeout_seconds: float = Field(default=10.0, gt=0, le=30.0)
    metadata_max_file_bytes: int = Field(
        default=64 * 1024 * 1024,
        ge=1024,
        le=512 * 1024 * 1024,
    )

    # -------------------------------------------------- data plane (SeaTunnel)
    seatunnel_rest_url: str | None = None
    seatunnel_execution_mode: str | None = None
    seatunnel_request_timeout_seconds: float = Field(default=10.0, gt=0)
    seatunnel_poll_interval_seconds: float = Field(default=0.5, gt=0)
    worker_batch_size: int = Field(default=50, ge=1, le=100_000)

    # ------------------------------------------------------------- validators
    @field_validator("jwt_secret_key")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("配置项不得为空")
        return value.strip()

    @field_validator("etl_llm_provider", mode="before")
    @classmethod
    def _normalize_llm_provider(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator(
        "etl_llm_base_url",
        "etl_llm_model",
        "etl_llm_model_intent_recall",
        "etl_llm_model_sql_repair",
        "etl_llm_model_rca_diagnosis",
        mode="before",
    )
    @classmethod
    def _normalize_llm_text(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError("LLM 配置项必须是字符串")
        normalized = value.strip()
        return normalized or None

    @field_validator("etl_llm_base_url")
    @classmethod
    def _validate_llm_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("ETL_LLM_BASE_URL 必须是合法的 http(s) URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("ETL_LLM_BASE_URL 不得包含内嵌凭据")
        return value.rstrip("/")

    @field_validator("metadata_file_allowed_root", mode="before")
    @classmethod
    def _normalize_metadata_file_allowed_root(cls, value: object) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise TypeError("METADATA_FILE_ALLOWED_ROOT 必须是字符串")
        return value.strip()

    @model_validator(mode="after")
    def _validate_cross_field_constraints(self) -> Settings:
        if self.checkpointer_pool_min_size > self.checkpointer_pool_max_size:
            raise ValueError("CHECKPOINTER_POOL_MIN_SIZE 不得大于 CHECKPOINTER_POOL_MAX_SIZE")

        if self.metadata_file_allowed_root:
            self.metadata_file_allowed_root = str(
                Path(self.metadata_file_allowed_root).expanduser().resolve()
            )
        elif self.app_env == "test":
            self.metadata_file_allowed_root = str((_BACKEND_DIR / ".pytest-artifacts").resolve())
        else:
            self.metadata_file_allowed_root = str(
                (_BACKEND_DIR / "data" / "metadata_files").resolve()
            )

        if self.app_env == "production":
            if not self.aes_gcm_master_key_b64:
                raise ValueError("生产环境必须配置 AES_GCM_MASTER_KEY_B64")
            if self.jwt_secret_key.startswith("CHANGE_ME") or len(self.jwt_secret_key) < 32:
                raise ValueError("生产环境必须配置长度 >=32 的真实 JWT_SECRET_KEY")

        if self.etl_llm_provider != "DETERMINISTIC":
            api_key_value = (
                self.etl_llm_api_key.get_secret_value().strip()
                if self.etl_llm_api_key is not None
                else ""
            )
            if self.app_env == "production":
                if not api_key_value:
                    raise ValueError(
                        "生产环境启用 ETL_LLM_PROVIDER 时必须配置 ETL_LLM_API_KEY"
                    )
                if self.etl_llm_base_url and not self.etl_llm_base_url.startswith("https://"):
                    raise ValueError("生产环境 ETL_LLM_BASE_URL 必须是 https://")
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
