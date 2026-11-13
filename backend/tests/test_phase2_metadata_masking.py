"""Phase 2 验收测试。

T2.1 覆盖受管凭据（SecretProvider）与零明文泄露守卫：
- AES-256-GCM 信封加密落库、``secret_uri`` 契约与按租户解析；
- 禁止在日志 / 异常 / API Response / 探查样本中出现明文凭据；
- Vault KV v2 HTTP 契约与失败补偿；
- 凭据轮换与密钥版本；
- ``DataSourceCreateRequest`` / ``DataSourceResponse`` 的写后即焚语义。

T2.2（只读探查与 PII 脱敏）、T2.3（数据源 API）会继续向本文件追加用例。
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import shutil
import uuid
from collections.abc import Iterator, Sequence
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.dialects import postgresql

from app.api.v1.datasources import (
    DataSourceContext,
    get_datasource_context,
)
from app.api.v1.overview import OverviewCounts, get_overview_repository
from app.core.config import Settings, get_settings
from app.core.crypto_canonical import AesGcmEnvelope
from app.core.secret_provider import (
    MASKED_SECRET,
    SECRET_REDACTION,
    BaseSecretProvider,
    EncryptedDatabaseSecretProvider,
    HashiCorpVaultSecretProvider,
    SecretAccessDeniedError,
    SecretAccessPurpose,
    SecretBackendUnavailableError,
    SecretMaterialCorruptedError,
    SecretNotFoundError,
    SecretProviderConfigurationError,
    SecretProviderError,
    SecretRedactingFilter,
    SecretRedactionRegistry,
    SecretValidationError,
    SqlAlchemySecretReferenceRepository,
    build_secret_uri,
    build_select_secret_reference_statement,
    build_update_secret_material_statement,
    create_secret_provider,
    current_secret_access_purpose,
    install_log_redaction,
    parse_secret_uri,
    secret_access_scope,
)
from app.core.security import UserContext, create_access_token
from app.main import create_app
from app.models.datasource import DataSource, MetadataProfile, SecretReference
from app.models.enums import (
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    RoleEnum,
    SecretProviderTypeEnum,
    SensitivityLevelEnum,
)
from app.schemas.datasource import (
    MASKED_CREDENTIAL_HINT,
    ColumnMeta,
    ConnectionTestResponse,
    DataSourceCreateRequest,
    DataSourceResponse,
    DataSourceUpdateRequest,
    MetadataProfilePayload,
    PiiColumnInfo,
    SecretReferenceResponse,
)
from app.services.metadata_explorer.explorer import (
    DataSourceTarget,
    ExplorerConfigurationError,
    ExplorerTableNotFoundError,
    ReadOnlyMetadataExplorer,
    SqlDialect,
    open_read_only_session,
)
from app.services.metadata_explorer.masker import (
    DataMasker,
    detect_pii_type_from_column_name,
    detect_pii_type_from_value,
    mask_value_for_pii_type,
)


# ===========================================================================
# 测试替身：仅替代数据库 I/O，加密 / URI / 租户隔离 / 上下文守卫全部走真实实现
# ===========================================================================
class InMemorySecretReferenceRepository:
    """内存版 ``secret_references`` 仓库，接口与生产实现完全一致。"""

    def __init__(self) -> None:
        self.rows: dict[str, SecretReference] = {}

    async def add(self, reference: SecretReference) -> None:
        if reference.secret_uri in self.rows:
            raise ValueError("duplicate secret_uri")
        self.rows[reference.secret_uri] = reference

    async def get_by_uri(self, secret_uri: str) -> SecretReference | None:
        return self.rows.get(secret_uri)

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
        reference = self.rows.get(secret_uri)
        if reference is None or reference.tenant_id != tenant_id:
            return False
        reference.ciphertext_blob = ciphertext
        reference.nonce = nonce
        reference.key_version = key_version
        reference.rotated_at = rotated_at
        return True


class _FailingAddRepository(InMemorySecretReferenceRepository):
    """模拟存储层写失败，用于验证 Vault 侧孤儿密文补偿删除。"""

    async def add(self, reference: SecretReference) -> None:
        raise RuntimeError("simulated storage outage")


class _VaultKVv2Transport(httpx.AsyncBaseTransport):
    """实现 Vault KV v2 服务端读写语义的进程内传输层。

    通过真实的 ``httpx.AsyncBaseTransport`` 协议接管 HTTP 往返，从而在无 Vault
    容器的环境下仍然完整验证请求方法、路径、头部、KV v2 信封结构与错误码映射。
    """

    def __init__(self) -> None:
        self.secrets: dict[str, dict[str, Any]] = {}
        self.requests: list[httpx.Request] = []
        self.forced_status: int | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        response = self._respond(request)
        response.request = request
        return response

    def _respond(self, request: httpx.Request) -> httpx.Response:
        if self.forced_status is not None:
            return httpx.Response(
                self.forced_status,
                json={"errors": ["permission denied"]},
            )

        path = request.url.path
        if request.method == "DELETE":
            # Vault 删除的是 /metadata/ 路径，等价于移除 /data/ 下的全部版本。
            self.secrets.pop(path.replace("/metadata/", "/data/", 1), None)
            self.secrets.pop(path, None)
            return httpx.Response(204)

        if request.method == "POST":
            payload = json.loads(request.content.decode("utf-8"))
            self.secrets[path] = payload["data"]
            return httpx.Response(
                200,
                json={
                    "data": {"data": payload["data"], "metadata": {"version": 1}},
                },
            )

        if request.method == "GET":
            if path not in self.secrets:
                return httpx.Response(404, json={"errors": []})
            return httpx.Response(
                200,
                json={
                    "data": {"data": self.secrets[path], "metadata": {"version": 1}},
                },
            )

        return httpx.Response(405, json={"errors": ["method not allowed"]})


class _VaultNoContentTransport(httpx.AsyncBaseTransport):
    """只返回 204 的传输层，用于验证 Provider 工厂的装配结果。"""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = httpx.Response(204)
        response.request = request
        return response


# ===========================================================================
# 夹具
# ===========================================================================
@pytest.fixture(autouse=True)
def _reset_secret_redaction() -> Iterator[None]:
    SECRET_REDACTION.clear()
    yield
    SECRET_REDACTION.clear()


@pytest.fixture()
def tenant_id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture()
def repository() -> InMemorySecretReferenceRepository:
    return InMemorySecretReferenceRepository()


@pytest.fixture()
def db_provider(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
) -> EncryptedDatabaseSecretProvider:
    return EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
        key_version=1,
    )


# ===========================================================================
# T2.1 核心：零明文泄露
# ===========================================================================
async def test_secret_provider_zero_leakage(
    db_provider: EncryptedDatabaseSecretProvider,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    plaintext = "P@ssw0rd-零明文-9f2c"

    reference = await db_provider.store_secret(tenant_id=tenant_id, raw_secret=plaintext)

    # 1) secret_uri 契约
    assert reference.secret_uri == build_secret_uri(tenant_id, reference.id)
    assert reference.secret_uri == f"secret://tenant/{tenant_id}/ref/{reference.id}"
    assert parse_secret_uri(reference.secret_uri) == (tenant_id, reference.id)

    # 2) 落库材料只有密文 + nonce + 密钥版本，绝无明文
    assert reference.provider_type is SecretProviderTypeEnum.LOCAL_AES_GCM
    assert isinstance(reference.ciphertext_blob, bytes)
    assert isinstance(reference.nonce, bytes)
    assert len(reference.nonce) == 12
    assert reference.key_version == 1
    assert reference.rotated_at is None
    assert reference.ciphertext_blob != plaintext.encode("utf-8")
    assert plaintext.encode("utf-8") not in reference.ciphertext_blob
    assert plaintext not in repr(reference)

    stored = await repository.get_by_uri(reference.secret_uri)
    assert stored is reference
    assert plaintext not in repr(stored)
    assert plaintext.encode("utf-8") not in bytes(stored.ciphertext_blob or b"")

    # 3) 没有受控上下文时严禁解析明文
    with pytest.raises(SecretAccessDeniedError) as exc_info:
        await db_provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
    assert "SECRET_ACCESS_SCOPE_REQUIRED" in str(exc_info.value)
    assert plaintext not in str(exc_info.value)

    # 4) 连通性探查上下文内可解析，且解析后自动登记进脱敏表
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        assert current_secret_access_purpose() is SecretAccessPurpose.CONNECTIVITY_PROBE
        resolved = await db_provider.resolve_secret_for_worker_only(
            reference.secret_uri,
            tenant_id,
        )
    assert resolved == plaintext
    assert current_secret_access_purpose() is None

    assert SECRET_REDACTION.is_registered(plaintext) is True
    assert SECRET_REDACTION.redact(f"dsn password={plaintext}, host=mysql") == (
        f"dsn password={MASKED_SECRET}, host=mysql"
    )

    # 5) Worker 验签上下文同样可用；每次解析都能正确解密
    with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
        assert (
            await db_provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
            == plaintext
        )

    # 6) 传入非法用途时拒绝进入受控上下文
    invalid_scope = secret_access_scope("NOT_A_PURPOSE")  # type: ignore[arg-type]
    with pytest.raises(SecretAccessDeniedError):
        invalid_scope.__enter__()


async def test_secret_provider_zero_leakage_logs_errors_and_responses(
    db_provider: EncryptedDatabaseSecretProvider,
    tenant_id: uuid.UUID,
) -> None:
    plaintext = "log-leak-canary-77a1"
    reference = await db_provider.store_secret(tenant_id=tenant_id, raw_secret=plaintext)
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        assert (
            await db_provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
            == plaintext
        )

    # 日志链路：消息、%-参数与异常堆栈都必须被擦除
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
    handler.addFilter(SecretRedactingFilter())

    isolated_logger = logging.getLogger("etl_agent.tests.phase2.leak")
    original_handlers = list(isolated_logger.handlers)
    original_propagate = isolated_logger.propagate
    original_level = isolated_logger.level
    isolated_logger.handlers = [handler]
    isolated_logger.propagate = False
    isolated_logger.setLevel(logging.DEBUG)
    try:
        isolated_logger.warning("connecting with password=%s", plaintext)
        isolated_logger.error("raw credential %s", plaintext)
        try:
            raise RuntimeError(f"dsn=secret:{plaintext}")
        except RuntimeError:
            isolated_logger.exception("handshake failed")
    finally:
        isolated_logger.handlers = original_handlers
        isolated_logger.propagate = original_propagate
        isolated_logger.setLevel(original_level)

    output = stream.getvalue()
    assert output, "日志未写入"
    assert plaintext not in output
    assert MASKED_SECRET in output
    assert "handshake failed" in output

    # 异常链路：密文被篡改后只暴露错误码与 secret_uri
    stored = await db_provider.repository.get_by_uri(reference.secret_uri)
    assert stored is not None
    tampered_nonce = bytearray(stored.nonce or b"")
    tampered_nonce[-1] ^= 0xFF
    stored.nonce = bytes(tampered_nonce)

    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        with pytest.raises(SecretMaterialCorruptedError) as exc_info:
            await db_provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
    message = str(exc_info.value)
    assert "SECRET_DECRYPTION_FAILED" in message
    assert reference.secret_uri in message
    assert plaintext not in message

    # 入参校验异常也不得回显明文
    with pytest.raises(SecretValidationError) as empty_error:
        await db_provider.store_secret(tenant_id=tenant_id, raw_secret="   ")
    assert "SECRET_VALUE_EMPTY" in str(empty_error.value)

    too_long = "s3cr3t" * 1000
    with pytest.raises(SecretValidationError) as long_error:
        await db_provider.store_secret(tenant_id=tenant_id, raw_secret=too_long)
    assert "SECRET_VALUE_TOO_LONG" in str(long_error.value)
    assert "s3cr3t" not in str(long_error.value)

    with pytest.raises(SecretValidationError):
        await db_provider.store_secret(
            tenant_id=tenant_id,
            raw_secret=123,  # type: ignore[arg-type]
        )


async def test_secret_provider_zero_leakage_cross_tenant_and_scope_guards(
    db_provider: EncryptedDatabaseSecretProvider,
    tenant_id: uuid.UUID,
) -> None:
    plaintext = "tenant-scoped-secret-31"
    reference = await db_provider.store_secret(tenant_id=tenant_id, raw_secret=plaintext)
    other_tenant = uuid.uuid4()

    # URI 内租户与调用租户不一致：不查库直接拒绝，避免存在性探测
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        with pytest.raises(SecretAccessDeniedError) as exc_info:
            await db_provider.resolve_secret_for_worker_only(
                reference.secret_uri,
                other_tenant,
            )
    assert "SECRET_TENANT_MISMATCH" in str(exc_info.value)
    assert plaintext not in str(exc_info.value)

    # URI 合法但库内记录被挪到其他租户：仍然拒绝
    reference.tenant_id = other_tenant
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        with pytest.raises(SecretAccessDeniedError) as exc_info:
            await db_provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
    assert "SECRET_TENANT_MISMATCH" in str(exc_info.value)

    # 不存在的 URI
    reference.tenant_id = tenant_id
    unknown_uri = build_secret_uri(tenant_id, uuid.uuid4())
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        with pytest.raises(SecretNotFoundError) as exc_info:
            await db_provider.resolve_secret_for_worker_only(unknown_uri, tenant_id)
    assert "SECRET_NOT_FOUND" in str(exc_info.value)

    # 非法 URI 直接校验失败
    for bad_uri in (
        "secret://tenant/not-a-uuid/ref/" + str(uuid.uuid4()),
        "vault://kv/data/tenant_1/mysql_prod",
        "",
    ):
        with pytest.raises(SecretValidationError):
            parse_secret_uri(bad_uri)

    # 已关闭的 Provider 拒绝一切操作
    await db_provider.aclose()
    with pytest.raises(SecretProviderError) as exc_info:
        await db_provider.store_secret(tenant_id=tenant_id, raw_secret="after-close")
    assert "SECRET_PROVIDER_CLOSED" in str(exc_info.value)


# ===========================================================================
# T2.1 轮换与密钥版本
# ===========================================================================
async def test_secret_provider_rotation_and_key_version(
    db_provider: EncryptedDatabaseSecretProvider,
    tenant_id: uuid.UUID,
) -> None:
    old_plaintext = "rotation-old-secret"
    new_plaintext = "rotation-new-secret"

    reference = await db_provider.store_secret(tenant_id=tenant_id, raw_secret=old_plaintext)
    old_ciphertext = bytes(reference.ciphertext_blob or b"")
    old_nonce = bytes(reference.nonce or b"")

    rotated = await db_provider.rotate_secret(
        reference.secret_uri,
        tenant_id,
        new_plaintext,
        key_version=2,
    )
    assert rotated is reference
    assert rotated.key_version == 2
    assert rotated.rotated_at is not None
    assert rotated.rotated_at.tzinfo is not None
    assert bytes(rotated.ciphertext_blob or b"") != old_ciphertext
    assert bytes(rotated.nonce or b"") != old_nonce
    assert new_plaintext.encode("utf-8") not in bytes(rotated.ciphertext_blob or b"")
    assert old_plaintext.encode("utf-8") not in bytes(rotated.ciphertext_blob or b"")

    with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
        assert (
            await db_provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
            == new_plaintext
        )

    # 跨租户轮换被拒绝
    with pytest.raises(SecretAccessDeniedError):
        await db_provider.rotate_secret(reference.secret_uri, uuid.uuid4(), "hijack-secret")

    # 不存在的引用无法轮换
    with pytest.raises(SecretNotFoundError):
        await db_provider.rotate_secret(
            build_secret_uri(tenant_id, uuid.uuid4()),
            tenant_id,
            "ghost-secret",
        )

    # 非法密钥版本
    with pytest.raises(SecretValidationError):
        await db_provider.rotate_secret(reference.secret_uri, tenant_id, "v0", key_version=0)


# ===========================================================================
# T2.1 Vault KV v2 契约
# ===========================================================================
async def test_secret_provider_zero_leakage_vault_kv_v2(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    vault_server = _VaultKVv2Transport()
    vault_token = "vault-dev-token-must-never-leak"
    client = httpx.AsyncClient(transport=vault_server)
    provider = HashiCorpVaultSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
        vault_addr="https://vault.example.test:8200",
        vault_token=vault_token,
        namespace="tenant-ns-1",
        timeout_seconds=3.0,
        client=client,
    )
    try:
        assert provider.provider_type is SecretProviderTypeEnum.HASHICORP_VAULT
        assert provider.vault_addr == "https://vault.example.test:8200"
        assert vault_token not in repr(provider)

        plaintext = "vault-managed-secret-77"
        reference = await provider.store_secret(tenant_id=tenant_id, raw_secret=plaintext)

        # Vault 中的信封密文，数据库行只保存引用元数据
        assert reference.ciphertext_blob is None
        assert reference.nonce is None
        assert reference.secret_uri == build_secret_uri(tenant_id, reference.id)

        write_request = vault_server.requests[0]
        assert write_request.method == "POST"
        expected_path = f"/v1/secret/data/etl-agent/tenants/{tenant_id}/secrets/{reference.id}"
        assert write_request.url.path == expected_path
        assert write_request.headers["X-Vault-Token"] == vault_token
        assert write_request.headers["X-Vault-Namespace"] == "tenant-ns-1"
        assert plaintext not in write_request.content.decode("utf-8")
        assert vault_token not in write_request.content.decode("utf-8")

        envelope_payload = vault_server.secrets[expected_path]
        assert envelope_payload["alg"] == "AES-256-GCM"
        assert envelope_payload["key_version"] == 1
        assert envelope_payload["secret_uri"] == reference.secret_uri
        assert plaintext not in json.dumps(envelope_payload, ensure_ascii=False)
        ciphertext = base64.urlsafe_b64decode(envelope_payload["ciphertext"])
        assert plaintext.encode("utf-8") not in ciphertext

        with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
            assert (
                await provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
                == plaintext
            )

        # 跨租户读取被拒绝
        with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
            with pytest.raises(SecretAccessDeniedError):
                await provider.resolve_secret_for_worker_only(
                    reference.secret_uri,
                    uuid.uuid4(),
                )

        # 权限错误只暴露状态码，不回显 Token / 明文
        vault_server.forced_status = 403
        with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
            with pytest.raises(SecretBackendUnavailableError) as exc_info:
                await provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
        message = str(exc_info.value)
        assert "VAULT_READ_REJECTED status=403" in message
        assert vault_token not in message
        assert plaintext not in message

        # 404 映射为 SecretNotFoundError
        vault_server.forced_status = 404
        with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
            with pytest.raises(SecretNotFoundError):
                await provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)

        # Vault 中破坏信封结构 -> 明确的材料损坏异常
        vault_server.forced_status = None
        vault_server.secrets[expected_path] = {"ciphertext": "!!!", "nonce": "!!!"}
        with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
            with pytest.raises(SecretMaterialCorruptedError):
                await provider.resolve_secret_for_worker_only(reference.secret_uri, tenant_id)
    finally:
        await provider.aclose()
        await client.aclose()


async def test_secret_provider_vault_orphan_cleanup_on_storage_failure(
    aes_gcm_envelope: AesGcmEnvelope,
    tenant_id: uuid.UUID,
) -> None:
    vault_server = _VaultKVv2Transport()
    client = httpx.AsyncClient(transport=vault_server)
    provider = HashiCorpVaultSecretProvider(
        envelope=aes_gcm_envelope,
        repository=_FailingAddRepository(),
        vault_addr="https://vault.example.test:8200",
        vault_token="vault-token-for-cleanup-test",
        client=client,
    )
    try:
        with pytest.raises(SecretProviderError) as exc_info:
            await provider.store_secret(tenant_id=tenant_id, raw_secret="cleanup-secret")
        assert "SECRET_PERSISTENCE_FAILED" in str(exc_info.value)
        assert "cleanup-secret" not in str(exc_info.value)

        # 先 POST 写入、后 DELETE 补偿删除
        assert [request.method for request in vault_server.requests] == ["POST", "DELETE"]
        assert vault_server.secrets == {}
        assert vault_server.requests[1].url.path.startswith("/v1/secret/metadata/")
    finally:
        await provider.aclose()
        await client.aclose()


# ===========================================================================
# T2.1 工厂、仓库 SQL 与配置守卫
# ===========================================================================
async def test_secret_provider_factory_from_settings(
    repository: InMemorySecretReferenceRepository,
) -> None:
    key_b64 = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")

    local_settings = Settings(
        app_env="test",
        aes_gcm_master_key_b64=key_b64,
        aes_gcm_key_version=3,
        secret_provider_type="LOCAL_AES_GCM",
    )
    local_provider = create_secret_provider(local_settings, repository)
    assert isinstance(local_provider, EncryptedDatabaseSecretProvider)
    assert local_provider.provider_type_value == "LOCAL_AES_GCM"
    assert local_provider.key_version == 3

    vault_settings = Settings(
        app_env="test",
        aes_gcm_master_key_b64=key_b64,
        secret_provider_type="HASHICORP_VAULT",
        vault_addr="https://vault.example.test:8200",
        vault_token="factory-vault-token",
        vault_namespace="factory-ns",
    )
    client = httpx.AsyncClient(transport=_VaultNoContentTransport())
    vault_provider = create_secret_provider(vault_settings, repository, client=client)
    try:
        assert isinstance(vault_provider, HashiCorpVaultSecretProvider)
        assert vault_provider.provider_type_value == "HASHICORP_VAULT"
        assert "factory-vault-token" not in repr(vault_provider)
    finally:
        await vault_provider.aclose()
        await client.aclose()

    # 缺少 AES 主密钥
    with pytest.raises(SecretProviderConfigurationError) as exc_info:
        create_secret_provider(
            Settings(app_env="test", aes_gcm_master_key_b64=None),
            repository,
        )
    assert "AES_GCM_MASTER_KEY_MISSING" in str(exc_info.value)

    # 缺少 Vault 地址 / Token
    with pytest.raises(SecretProviderConfigurationError) as exc_info:
        create_secret_provider(
            Settings(
                app_env="test",
                aes_gcm_master_key_b64=key_b64,
                secret_provider_type="HASHICORP_VAULT",
                vault_addr=None,
                vault_token=None,
            ),
            repository,
        )
    assert "VAULT_ADDR_OR_TOKEN_MISSING" in str(exc_info.value)

    # Provider 依赖注入守卫
    with pytest.raises(SecretProviderConfigurationError):
        EncryptedDatabaseSecretProvider(
            envelope=AesGcmEnvelope(key=bytes(range(32))),
            repository=object(),  # type: ignore[arg-type]
        )
    with pytest.raises(SecretProviderConfigurationError):
        SqlAlchemySecretReferenceRepository(None)  # type: ignore[arg-type]


def test_secret_provider_repository_statements_are_parameterized(
    tenant_id: uuid.UUID,
) -> None:
    uri = build_secret_uri(tenant_id, uuid.uuid4())
    dialect = postgresql.dialect()

    select_statement = build_select_secret_reference_statement(uri)
    compiled_select = select_statement.compile(dialect=dialect)
    select_sql = str(compiled_select)
    assert "FROM secret_references" in select_sql
    assert "secret_references.secret_uri = %(secret_uri_1)s" in select_sql
    assert uri in compiled_select.params.values()

    ciphertext = b"\x11" * 48
    nonce = b"\x22" * 12
    rotated_at = datetime.now(UTC)
    update_statement = build_update_secret_material_statement(
        secret_uri=uri,
        tenant_id=tenant_id,
        ciphertext=ciphertext,
        nonce=nonce,
        key_version=2,
        rotated_at=rotated_at,
    )
    compiled_update = update_statement.compile(dialect=dialect)
    update_sql = str(compiled_update)
    assert "UPDATE secret_references SET" in update_sql
    assert "secret_references.secret_uri = %(secret_uri_1)s" in update_sql
    assert "secret_references.tenant_id = %(tenant_id_1)s" in update_sql
    assert compiled_update.params["ciphertext_blob"] == ciphertext
    assert compiled_update.params["nonce"] == nonce
    assert compiled_update.params["key_version"] == 2
    assert compiled_update.params["secret_uri_1"] == uri


# ===========================================================================
# T2.1 Schema 零泄露契约
# ===========================================================================
def test_secret_provider_request_and_response_never_expose_secret(
    tenant_id: uuid.UUID,
) -> None:
    plaintext = "schema-leak-canary-42"
    request = DataSourceCreateRequest(
        name="mysql_prod_shop",
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=EnvironmentEnum.PROD,
        host="mysql-prod.internal",
        port=3306,
        database_name="shop_oltp",
        username="etl_reader",
        raw_secret=plaintext,
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
    )
    assert request.raw_secret == plaintext
    assert plaintext not in repr(request)
    assert request.model_dump()["raw_secret"] == MASKED_CREDENTIAL_HINT
    assert plaintext not in json.dumps(request.model_dump(), ensure_ascii=False)
    assert plaintext not in request.model_dump_json()

    # 密码字段被彻底移除
    response_fields = set(DataSourceResponse.model_fields)
    assert "password" not in response_fields
    assert "raw_secret" not in response_fields
    assert "ciphertext_blob" not in response_fields
    assert "nonce" not in response_fields
    assert {"secret_uri", "masked_credential_hint"} <= response_fields

    now = datetime.now(UTC)
    payload = {
        "id": uuid.uuid4(),
        "tenant_id": tenant_id,
        "name": "mysql_prod_shop",
        "ds_type": DataSourceTypeEnum.MYSQL,
        "environment": EnvironmentEnum.PROD,
        "host": "mysql-prod.internal",
        "port": 3306,
        "database_name": "shop_oltp",
        "username": "etl_reader",
        "secret_uri": build_secret_uri(tenant_id, uuid.uuid4()),
        "extra_params": {},
        "sensitivity_level": SensitivityLevelEnum.L3_CONFIDENTIAL,
        "status": DataSourceStatusEnum.ACTIVE,
        "created_at": now,
        "updated_at": now,
    }
    response = DataSourceResponse(**payload)
    assert response.masked_credential_hint == MASKED_CREDENTIAL_HINT
    assert response.secret_uri in response.model_dump_json()
    assert plaintext not in response.model_dump_json()

    # 额外字段（password / 明文 URI / 真实掩码内容）一律拒绝
    with pytest.raises(ValidationError):
        DataSourceResponse(**payload, password=plaintext)
    with pytest.raises(ValidationError):
        DataSourceResponse(**{**payload, "secret_uri": plaintext})
    with pytest.raises(ValidationError):
        DataSourceResponse(**{**payload, "masked_credential_hint": "abcd1234"})

    # 请求侧禁止未知字段与空明文
    with pytest.raises(ValidationError):
        DataSourceCreateRequest(
            **{
                "name": "bad",
                "ds_type": DataSourceTypeEnum.MYSQL,
                "environment": EnvironmentEnum.PROD,
                "host": "h",
                "port": 3306,
                "database_name": "db",
                "username": "u",
                "raw_secret": "",
            }
        )
    with pytest.raises(ValidationError):
        DataSourceCreateRequest(
            name="bad",
            ds_type=DataSourceTypeEnum.MYSQL,
            environment=EnvironmentEnum.PROD,
            host="h",
            port=3306,
            database_name="db",
            username="u",
            raw_secret="x",
            password=plaintext,  # type: ignore[call-arg]
        )

    # 更新请求：raw_secret 同样只序列化掩码
    update = DataSourceUpdateRequest(raw_secret=plaintext)
    assert update.raw_secret == plaintext
    assert update.model_dump()["raw_secret"] == MASKED_CREDENTIAL_HINT
    assert plaintext not in update.model_dump_json()
    with pytest.raises(ValidationError):
        DataSourceUpdateRequest()

    # SecretReferenceResponse 不暴露密文材料
    secret_reference_fields = set(SecretReferenceResponse.model_fields)
    assert "ciphertext_blob" not in secret_reference_fields
    assert "nonce" not in secret_reference_fields


def test_secret_provider_response_from_persisted_datasource(
    tenant_id: uuid.UUID,
) -> None:
    now = datetime.now(UTC)
    datasource = DataSource(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="dw_olap_prod",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=EnvironmentEnum.PROD,
        host="dw.internal",
        port=5433,
        database_name="dw_olap",
        username="dw_reader",
        secret_ref_id=uuid.uuid4(),
        extra_params={"sslmode": "require"},
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
        status=DataSourceStatusEnum.ACTIVE,
    )
    datasource.created_at = now
    datasource.updated_at = now

    secret_uri = build_secret_uri(tenant_id, uuid.uuid4())
    response = DataSourceResponse.from_persisted(datasource, secret_uri=secret_uri)

    assert response.id == datasource.id
    assert response.secret_uri == secret_uri
    assert response.masked_credential_hint == MASKED_CREDENTIAL_HINT
    assert response.extra_params == {"sslmode": "require"}
    dumped = response.model_dump(mode="json")
    assert "password" not in dumped
    assert "ciphertext_blob" not in dumped
    assert dumped["ds_type"] == "POSTGRESQL"
    assert dumped["secret_uri"] == secret_uri


def test_secret_provider_metadata_payload_contract() -> None:
    payload = MetadataProfilePayload(
        table_name="shop.users",
        columns=[
            ColumnMeta(
                name="id",
                data_type="BIGINT",
                nullable=False,
                is_primary_key=True,
                ordinal_position=1,
            ),
            ColumnMeta(name="phone", data_type="VARCHAR(32)", ordinal_position=2),
        ],
        primary_keys=["id"],
        approx_row_count=1200,
        approx_bytes=65536,
        detected_pii_columns=[
            PiiColumnInfo(
                column_name="phone",
                pii_type="PHONE",
                detection_method="BOTH",
                sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
            )
        ],
        inferred_sensitivity=SensitivityLevelEnum.L3_CONFIDENTIAL,
        masked_samples=[{"id": 1, "phone": "138****5678"}],
    )
    dumped = payload.model_dump()
    assert dumped["masked_samples"][0]["phone"] == "138****5678"
    assert dumped["inferred_sensitivity"] == SensitivityLevelEnum.L3_CONFIDENTIAL.value

    with pytest.raises(ValidationError):
        MetadataProfilePayload(table_name="shop.users", masked_samples=[{"password": "x"}])
    with pytest.raises(ValidationError):
        MetadataProfilePayload(
            table_name="shop.users",
            columns=[ColumnMeta(name="id", data_type="BIGINT")],
            primary_keys=["missing_column"],
        )
    with pytest.raises(ValidationError):
        MetadataProfilePayload(table_name="shop.users", primary_keys=["id", "id"])

    connection = ConnectionTestResponse(
        reachable=True,
        latency_ms=1.5,
        readonly_enforced=True,
        server_version="8.0.36",
    )
    assert connection.error_message is None
    with pytest.raises(ValidationError):
        ConnectionTestResponse(
            reachable=True,
            latency_ms=-1.0,
            readonly_enforced=True,
            server_version="8.0.36",
        )


# ===========================================================================
# T2.1 脱敏登记表与过滤器
# ===========================================================================
def test_secret_provider_redaction_registry_and_filter_installation() -> None:
    registry = SecretRedactionRegistry(max_entries=4, default_ttl_seconds=60)
    registry.register("alpha-secret")
    registry.register("beta-secret", ttl_seconds=1)

    assert registry.redact("alpha-secret and beta-secret") == (
        f"{MASKED_SECRET} and {MASKED_SECRET}"
    )
    assert registry.is_registered("alpha-secret") is True
    registry.unregister("alpha-secret")
    assert registry.redact("alpha-secret") == "alpha-secret"

    # 空值不登记，非法 TTL 被拒绝
    registry.register("")
    assert registry.is_registered("") is False
    with pytest.raises(ValueError):
        registry.register("gamma", ttl_seconds=0)
    with pytest.raises(ValueError):
        SecretRedactionRegistry(max_entries=0)

    # 容量上限淘汰最早到期条目
    bounded = SecretRedactionRegistry(max_entries=2, default_ttl_seconds=60)
    bounded.register("first", ttl_seconds=1)
    bounded.register("second", ttl_seconds=2)
    bounded.register("third", ttl_seconds=3)
    assert bounded.redact("first second third") == f"first {MASKED_SECRET} {MASKED_SECRET}"

    # 过滤器安装幂等，且能擦除异常堆栈
    target_logger = logging.getLogger("etl_agent.tests.phase2.install")
    first_filter = install_log_redaction(registry, logger=target_logger)
    second_filter = install_log_redaction(registry, logger=target_logger)
    try:
        assert first_filter is second_filter

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.addFilter(first_filter)
        target_logger.addHandler(handler)
        target_logger.setLevel(logging.INFO)
        target_logger.propagate = False
        try:
            registry.register("filter-canary")
            target_logger.info("value=%s", "filter-canary")
            try:
                raise ValueError("boom filter-canary")
            except ValueError:
                target_logger.exception("failed")
        finally:
            target_logger.removeHandler(handler)
            registry.unregister("filter-canary")

        emitted = stream.getvalue()
        assert "filter-canary" not in emitted
        assert MASKED_SECRET in emitted
    finally:
        if first_filter in target_logger.filters:
            target_logger.removeFilter(first_filter)


async def test_secret_provider_abstract_contract_cannot_be_instantiated(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
) -> None:
    with pytest.raises(TypeError):
        BaseSecretProvider(  # type: ignore[abstract]
            envelope=aes_gcm_envelope,
            repository=repository,
        )


# ===========================================================================
# T2.1 Provider 依赖注入与关闭语义（异步上下文）
# ===========================================================================
async def test_secret_provider_async_context_manager(
    db_provider: EncryptedDatabaseSecretProvider,
    tenant_id: uuid.UUID,
) -> None:
    async with db_provider as provider:
        assert provider is db_provider
        stored = await provider.store_secret(tenant_id=tenant_id, raw_secret="async-ctx-secret")
        assert stored.secret_uri.startswith("secret://tenant/")

    with pytest.raises(SecretProviderError):
        await db_provider.resolve_secret_for_worker_only(stored.secret_uri, tenant_id)


# ===========================================================================
# T2.2 只读元数据安全探查 + PII 自动脱敏
# ===========================================================================
class _ScriptedReadOnlySession:
    """按 SQL 语义返回预置结果的只读会话（替代真实数据库网络往返）。

    只替代连接与网络 I/O：只读锁定语句、元数据 SQL 文本、LIMIT 限制、结果解析、
    PII 识别与脱敏全部走生产实现。
    """

    def __init__(
        self,
        *,
        dialect: SqlDialect,
        columns_rows: list[tuple[Any, ...]],
        size_rows: list[tuple[Any, ...]],
        sample_rows: list[tuple[Any, ...]],
        primary_key_rows: list[tuple[Any, ...]] | None = None,
        table_rows: list[tuple[Any, ...]] | None = None,
        version_rows: list[tuple[Any, ...]] | None = None,
    ) -> None:
        self._dialect = dialect
        self._columns_rows = columns_rows
        self._size_rows = size_rows
        self._sample_rows = sample_rows
        self._primary_key_rows = primary_key_rows or []
        self._table_rows = table_rows or []
        self._version_rows = version_rows or [("8.0.36",)]
        self.statements: list[str] = []
        self.queries: list[str] = []
        self.closed = False

    @property
    def dialect(self) -> SqlDialect:
        return self._dialect

    async def execute(self, sql: str) -> None:
        self.statements.append(sql)

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        self.queries.append(sql)
        lowered = sql.lower()
        if (
            "information_schema.columns" in lowered
            or "system.columns" in lowered
            or "all_tab_columns" in lowered
        ):
            return self._columns_rows
        if "primary_key" in lowered:
            return self._primary_key_rows
        if (
            "table_rows" in lowered
            or "pg_class" in lowered
            or "system.parts" in lowered
            or "num_rows" in lowered
        ):
            return self._size_rows
        if lowered.startswith("select *"):
            return self._sample_rows
        if "version" in lowered:
            return self._version_rows
        return self._table_rows

    async def close(self) -> None:
        self.closed = True


class _AlwaysFailingContext:
    """在 ``__aenter__`` 阶段立即抛错的会话上下文。"""

    def __init__(self, error: BaseException) -> None:
        self._error = error

    async def __aenter__(self) -> Any:
        raise self._error

    async def __aexit__(self, *exc_info: object) -> bool:
        return False


class _FailingSessionFactory:
    """模拟连接失败，并故意在异常消息里回显密码，验证脱敏兜底。"""

    def __call__(
        self,
        target: DataSourceTarget,
        password: str,
        *,
        timeout_seconds: float,
    ) -> _AlwaysFailingContext:
        return _AlwaysFailingContext(RuntimeError(f"access denied for password={password}"))


class _ForbiddenSessionFactory:
    """记录任何不该发生的连接尝试，并立即失败。"""

    def __init__(self, opened: list[str]) -> None:
        self._opened = opened

    def __call__(
        self,
        target: DataSourceTarget,
        password: str,
        *,
        timeout_seconds: float,
    ) -> _AlwaysFailingContext:
        self._opened.append(target.database_name)
        return _AlwaysFailingContext(AssertionError("非法标识符校验失败前不得建立数据库连接"))


def _make_datasource(
    ds_type: DataSourceTypeEnum,
    *,
    host: str = "mysql-prod.internal",
    port: int = 3306,
    database_name: str = "shop_oltp",
    username: str = "etl_reader",
    extra_params: dict[str, Any] | None = None,
) -> DataSource:
    now = datetime.now(UTC)
    datasource = DataSource(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        name=f"{ds_type.value.lower()}_source",
        ds_type=ds_type,
        environment=EnvironmentEnum.PROD,
        host=host,
        port=port,
        database_name=database_name,
        username=username,
        secret_ref_id=uuid.uuid4(),
        extra_params=extra_params or {},
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
        status=DataSourceStatusEnum.ACTIVE,
    )
    datasource.created_at = now
    datasource.updated_at = now
    return datasource


def _make_session_factory(
    session: _ScriptedReadOnlySession,
    captured: dict[str, Any],
):
    @asynccontextmanager
    async def factory(
        target: DataSourceTarget,
        password: str,
        *,
        timeout_seconds: float,
    ):
        captured["target"] = target
        captured["password"] = password
        captured["timeout"] = timeout_seconds
        try:
            yield session
        finally:
            await session.close()

    return factory


def _explorer_settings() -> Settings:
    return Settings(
        app_env="test",
        metadata_sample_limit=10,
        metadata_query_timeout_seconds=5,
    )


@pytest.fixture()
def local_tmp_dir(backend_root: Path) -> Iterator[Path]:
    """工作区内的临时目录（沙箱环境下 pytest tmp_path 可能不可写）。"""
    base = backend_root / ".pytest-artifacts"
    base.mkdir(parents=True, exist_ok=True)
    directory = base / f"phase2-{uuid.uuid4().hex}"
    directory.mkdir()
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)
        with suppress(OSError):
            base.rmdir()


async def _store_probe_secret(
    provider: EncryptedDatabaseSecretProvider,
    tenant_id: uuid.UUID,
    raw_secret: str,
) -> tuple[str, str]:
    reference = await provider.store_secret(tenant_id=tenant_id, raw_secret=raw_secret)
    return reference.secret_uri, raw_secret


_MYSQL_COLUMNS_ROWS: list[tuple[Any, ...]] = [
    ("order_id", "bigint", "NO", 1, "PRI"),
    ("customer_phone", "varchar(20)", "YES", 2, ""),
    ("customer_email", "varchar(120)", "YES", 3, ""),
    ("full_name", "varchar(64)", "YES", 4, ""),
    ("id_card", "varchar(18)", "YES", 5, ""),
    ("bank_card", "varchar(19)", "YES", 6, ""),
    ("salary", "decimal(12,2)", "YES", 7, ""),
    ("password_hash", "varchar(128)", "NO", 8, ""),
    ("order_amount", "decimal(12,2)", "YES", 9, ""),
]
_MYSQL_SAMPLE_ROWS: list[tuple[Any, ...]] = [
    (
        1001,
        "13812345678",
        "alice@company.com",
        "张三丰",
        "110101199003071234",
        "4111111111111111",
        Decimal("12345.67"),
        "$2b$12$hashvalue",
        Decimal("99.50"),
    ),
    (
        1002,
        "13900001111",
        "bob@example.com",
        "李四",
        "11010119900307123X",
        "4111111111111111",
        Decimal("8000.00"),
        "$2b$12$otherhash",
        Decimal("20.00"),
    ),
]

_DIALECT_CASES: list[dict[str, Any]] = [
    {
        "case_id": "mysql",
        "ds_type": DataSourceTypeEnum.MYSQL,
        "database_name": "shop_oltp",
        "username": "etl_reader",
        "table_name": "orders",
        "schema": "shop_oltp",
        "table": "orders",
        "statements": [
            "SET SESSION TRANSACTION READ ONLY",
            "SET SESSION max_execution_time=5000",
        ],
        "columns_rows": [("order_id", "bigint", "NO", 1, "PRI")],
        "primary_key_rows": [],
        "size_rows": [(125000, 8388608)],
        "sample_rows": [(1001,)],
        "columns_marker": "information_schema.columns",
        "limit_fragment": "LIMIT 10",
        "expected_primary_keys": ["order_id"],
    },
    {
        "case_id": "doris",
        "ds_type": DataSourceTypeEnum.DORIS,
        "database_name": "doris_dw",
        "username": "doris_reader",
        "table_name": "orders",
        "schema": "doris_dw",
        "table": "orders",
        "statements": [
            "SET SESSION TRANSACTION READ ONLY",
            "SET SESSION max_execution_time=5000",
        ],
        "columns_rows": [("order_id", "bigint", "NO", 1, "PRI")],
        "primary_key_rows": [],
        "size_rows": [(88000, 4194304)],
        "sample_rows": [(1,)],
        "columns_marker": "information_schema.columns",
        "limit_fragment": "LIMIT 10",
        "expected_primary_keys": ["order_id"],
    },
    {
        "case_id": "postgresql",
        "ds_type": DataSourceTypeEnum.POSTGRESQL,
        "database_name": "dw_olap",
        "username": "dw_user",
        "table_name": "orders",
        "schema": "public",
        "table": "orders",
        "statements": [
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
            "SET statement_timeout = '5000ms'",
        ],
        "columns_rows": [("order_id", "bigint", "NO", 1, 1)],
        "primary_key_rows": [],
        "size_rows": [(4200, 1048576)],
        "sample_rows": [(1,)],
        "columns_marker": "information_schema.columns",
        "limit_fragment": "LIMIT 10",
        "expected_primary_keys": ["order_id"],
    },
    {
        "case_id": "clickhouse",
        "ds_type": DataSourceTypeEnum.CLICKHOUSE,
        "database_name": "analytics",
        "username": "default",
        "table_name": "events",
        "schema": "analytics",
        "table": "events",
        "statements": ["SET readonly = 1", "SET max_execution_time = 5"],
        "columns_rows": [("event_id", "UInt64", 1)],
        "primary_key_rows": [("event_id",)],
        "size_rows": [(900, 4096)],
        "sample_rows": [(1,)],
        "columns_marker": "system.columns",
        "limit_fragment": "LIMIT 10",
        "expected_primary_keys": ["event_id"],
    },
    {
        "case_id": "oracle",
        "ds_type": DataSourceTypeEnum.ORACLE,
        "database_name": "ORCL",
        "username": "SHOP",
        "table_name": "shop.orders",
        "schema": "SHOP",
        "table": "ORDERS",
        "statements": ["SET TRANSACTION READ ONLY"],
        "columns_rows": [("ORDER_ID", "NUMBER", "N", 1, 1)],
        "primary_key_rows": [],
        "size_rows": [(None, 65536)],
        "sample_rows": [(1,)],
        "columns_marker": "all_tab_columns",
        "limit_fragment": "FETCH FIRST 10 ROWS ONLY",
        "expected_primary_keys": ["ORDER_ID"],
    },
]


async def test_readonly_explorer_and_pii_masking(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    provider = EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
    )
    secret_uri, plaintext = await _store_probe_secret(
        provider, tenant_id, "explorer-db-password-9f"
    )

    session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=_MYSQL_COLUMNS_ROWS,
        size_rows=[(125000, 8388608)],
        sample_rows=_MYSQL_SAMPLE_ROWS,
    )
    captured: dict[str, Any] = {}
    explorer = ReadOnlyMetadataExplorer(
        masker=DataMasker(),
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_make_session_factory(session, captured),
    )
    datasource = _make_datasource(DataSourceTypeEnum.MYSQL)

    payload = await explorer.explore_table(
        datasource,
        secret_uri=secret_uri,
        tenant_id=tenant_id,
        table_name="orders",
    )

    # 1) 只读锁定必须是会话建立后的第一批指令，顺序与超时精确可控
    assert session.statements == [
        "SET SESSION TRANSACTION READ ONLY",
        "SET SESSION max_execution_time=5000",
    ]
    assert captured["password"] == plaintext
    assert captured["target"].database_name == "shop_oltp"
    assert captured["target"].dialect is SqlDialect.MYSQL
    assert captured["timeout"] == 5.0
    assert session.closed is True

    # 2) 元数据查询顺序：列 -> 统计信息 -> 样本；严禁 COUNT(*)
    assert len(session.queries) == 3
    assert "information_schema.columns" in session.queries[0]
    assert "table_rows" in session.queries[1]
    assert session.queries[2] == "SELECT * FROM `shop_oltp`.`orders` LIMIT 10"
    for query in session.queries:
        assert "count(" not in query.lower()

    # 3) 结构元数据与统计信息
    assert payload.table_name == "shop_oltp.orders"
    assert [column.name for column in payload.columns] == [
        column[0] for column in _MYSQL_COLUMNS_ROWS
    ]
    assert payload.primary_keys == ["order_id"]
    assert payload.approx_row_count == 125000
    assert payload.approx_bytes == 8388608
    assert payload.inferred_sensitivity is SensitivityLevelEnum.L4_RESTRICTED

    # 4) PII 双重识别结果
    pii = {column.column_name: column for column in payload.detected_pii_columns}
    assert pii["customer_phone"].pii_type == "PHONE"
    assert pii["customer_phone"].detection_method == "BOTH"
    assert pii["customer_phone"].sensitivity_level is SensitivityLevelEnum.L3_CONFIDENTIAL
    assert pii["customer_email"].pii_type == "EMAIL"
    assert pii["customer_email"].detection_method == "BOTH"
    assert pii["id_card"].pii_type == "ID_CARD"
    assert pii["id_card"].sensitivity_level is SensitivityLevelEnum.L4_RESTRICTED
    assert pii["bank_card"].pii_type == "BANK_CARD"
    assert pii["bank_card"].detection_method == "BOTH"
    assert pii["full_name"].pii_type == "PERSON_NAME"
    assert pii["full_name"].detection_method == "BOTH"
    assert pii["salary"].pii_type == "UNKNOWN"
    assert pii["salary"].sensitivity_level is SensitivityLevelEnum.L3_CONFIDENTIAL
    assert pii["password_hash"].pii_type == "CREDENTIAL"
    assert pii["password_hash"].sensitivity_level is SensitivityLevelEnum.L4_RESTRICTED
    assert "order_amount" not in pii
    assert "order_id" not in pii

    # 5) 样本已按规则脱敏
    assert len(payload.masked_samples) == 2
    first = payload.masked_samples[0]
    assert first["order_id"] == 1001
    assert first["customer_phone"] == "138****5678"
    assert first["customer_email"] == "a***e@company.com"
    assert first["full_name"] == "张*丰"
    assert first["id_card"] == "110101********1234"
    assert first["bank_card"] == "************1111"
    assert first["salary"] == MASKED_SECRET
    # 凭据列整列从样本中移除，连掩码值都不落库
    assert "password_hash" not in first
    assert first["order_amount"] == "99.50"

    # 6) 返回值中不存在任何 PII 原文
    serialized = payload.model_dump_json()
    for raw_value in (
        "13812345678",
        "13900001111",
        "alice@company.com",
        "bob@example.com",
        "张三丰",
        "110101199003071234",
        "4111111111111111",
        "$2b$12$hashvalue",
        plaintext,
    ):
        assert raw_value not in serialized


@pytest.mark.parametrize(
    "case",
    _DIALECT_CASES,
    ids=[case["case_id"] for case in _DIALECT_CASES],
)
async def test_readonly_explorer_and_pii_masking_dialect_contract(
    case: dict[str, Any],
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    target = DataSourceTarget(
        ds_type=case["ds_type"],
        database_name=case["database_name"],
        username=case["username"],
    )
    session = _ScriptedReadOnlySession(
        dialect=target.dialect,
        columns_rows=case["columns_rows"],
        primary_key_rows=case["primary_key_rows"],
        size_rows=case["size_rows"],
        sample_rows=case["sample_rows"],
    )
    captured: dict[str, Any] = {}
    provider = EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
    )
    secret_uri, _ = await _store_probe_secret(provider, tenant_id, "dialect-probe-secret")
    explorer = ReadOnlyMetadataExplorer(
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_make_session_factory(session, captured),
    )
    datasource = _make_datasource(
        case["ds_type"],
        database_name=case["database_name"],
        username=case["username"],
    )

    payload = await explorer.explore_table(
        datasource,
        secret_uri=secret_uri,
        tenant_id=tenant_id,
        table_name=case["table_name"],
    )

    assert session.statements == case["statements"]
    assert case["columns_marker"] in session.queries[0]
    assert case["limit_fragment"] in session.queries[-1]
    assert "count(" not in " ".join(session.queries).lower()
    assert payload.table_name == f"{case['schema']}.{case['table']}"
    assert payload.primary_keys == case["expected_primary_keys"]
    assert payload.approx_row_count == case["size_rows"][0][0]
    assert payload.approx_bytes == case["size_rows"][0][1]
    assert session.closed is True


async def test_readonly_explorer_and_pii_masking_full_database_scan(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    provider = EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
    )
    secret_uri, _ = await _store_probe_secret(provider, tenant_id, "explorer-db-password-9f")
    session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=[("id", "bigint", "NO", 1, "PRI")],
        size_rows=[(10, 1024)],
        sample_rows=[(1,)],
        table_rows=[("orders",), ("users",)],
    )
    explorer = ReadOnlyMetadataExplorer(
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_make_session_factory(session, {}),
    )

    payloads = await explorer.explore_datasource(
        _make_datasource(DataSourceTypeEnum.MYSQL),
        secret_uri=secret_uri,
        tenant_id=tenant_id,
    )

    assert [payload.table_name for payload in payloads] == [
        "shop_oltp.orders",
        "shop_oltp.users",
    ]
    assert session.queries[0].startswith("SELECT table_name FROM information_schema.tables")
    assert "BASE TABLE" in session.queries[0]
    assert session.statements == [
        "SET SESSION TRANSACTION READ ONLY",
        "SET SESSION max_execution_time=5000",
    ]


async def test_readonly_explorer_and_pii_masking_local_files(
    local_tmp_dir: Path,
    tenant_id: uuid.UUID,
) -> None:
    explorer = ReadOnlyMetadataExplorer(
        masker=DataMasker(),
        settings=_explorer_settings(),
    )

    csv_path = local_tmp_dir / "orders.csv"
    csv_path.write_text(
        "order_id,customer_phone,email,full_name,amount\n"
        "1,13812345678,alice@company.com,张三丰,10.5\n"
        "2,13900001111,bob@example.com,李四,20\n",
        encoding="utf-8",
    )
    csv_datasource = _make_datasource(
        DataSourceTypeEnum.CSV,
        host="",
        port=0,
        database_name="",
        username="",
        extra_params={"path": str(csv_path)},
    )
    csv_payload = await explorer.explore_table(csv_datasource)
    assert csv_payload.table_name == "orders.csv"
    assert csv_payload.approx_row_count == 2
    assert csv_payload.approx_bytes == csv_path.stat().st_size
    assert csv_payload.masked_samples[0]["customer_phone"] == "138****5678"
    assert csv_payload.masked_samples[0]["email"] == "a***e@company.com"
    assert csv_payload.masked_samples[0]["full_name"] == "张*丰"
    assert csv_payload.inferred_sensitivity is SensitivityLevelEnum.L3_CONFIDENTIAL
    csv_serialized = csv_payload.model_dump_json()
    assert "13812345678" not in csv_serialized
    assert "alice@company.com" not in csv_serialized

    probe = await explorer.probe_connection(csv_datasource)
    assert probe.reachable is True
    assert probe.readonly_enforced is True
    assert probe.server_version == "LOCAL_FILE:CSV"
    assert probe.error_message is None

    json_path = local_tmp_dir / "customers.json"
    json_path.write_text(
        json.dumps(
            [
                {
                    "order_id": 1,
                    "phone": "13812345678",
                    "id_card": "110101199003071234",
                    "address": "北京市朝阳区建国路88号",
                    "amount": 10.5,
                },
                {
                    "order_id": 2,
                    "phone": "13900001111",
                    "id_card": "11010119900307123X",
                    "address": "上海市浦东新区世纪大道1号",
                    "amount": 20,
                },
            ],
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    json_datasource = _make_datasource(
        DataSourceTypeEnum.CSV,
        host="",
        port=0,
        database_name="",
        username="",
        extra_params={"path": str(json_path), "format": "json"},
    )
    json_payload = await explorer.explore_table(json_datasource)
    assert json_payload.approx_row_count == 2
    assert json_payload.masked_samples[0]["phone"] == "138****5678"
    assert json_payload.masked_samples[0]["id_card"] == "110101********1234"
    assert json_payload.masked_samples[0]["address"] == "北京市朝阳区****"
    assert json_payload.inferred_sensitivity is SensitivityLevelEnum.L4_RESTRICTED
    json_serialized = json_payload.model_dump_json()
    assert "110101199003071234" not in json_serialized
    assert "北京市朝阳区建国路88号" not in json_serialized

    jsonl_path = local_tmp_dir / "events.jsonl"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps({"event_id": 1, "contact_email": "alice@company.com"}),
                json.dumps({"event_id": 2, "contact_email": "bob@example.com"}),
            ]
        ),
        encoding="utf-8",
    )
    jsonl_datasource = _make_datasource(
        DataSourceTypeEnum.CSV,
        host="",
        port=0,
        database_name="",
        username="",
        extra_params={"path": str(jsonl_path), "format": "jsonl"},
    )
    jsonl_payload = await explorer.explore_table(jsonl_datasource)
    assert jsonl_payload.approx_row_count == 2
    assert jsonl_payload.masked_samples[0]["contact_email"] == "a***e@company.com"

    missing = await explorer.probe_connection(
        _make_datasource(
            DataSourceTypeEnum.CSV,
            host="",
            port=0,
            database_name="",
            username="",
            extra_params={"path": str(local_tmp_dir / "missing.csv")},
        )
    )
    assert missing.reachable is False
    assert missing.readonly_enforced is False
    assert missing.error_message is not None
    assert "FILE_NOT_FOUND" in missing.error_message


async def test_readonly_explorer_and_pii_masking_probe_connection(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    plaintext = "probe-secret-should-not-leak"
    provider = EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
    )
    secret_uri, _ = await _store_probe_secret(provider, tenant_id, plaintext)
    datasource = _make_datasource(DataSourceTypeEnum.MYSQL)

    session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=[],
        size_rows=[],
        sample_rows=[],
        version_rows=[("8.0.36",)],
    )
    explorer = ReadOnlyMetadataExplorer(
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_make_session_factory(session, {}),
    )
    response = await explorer.probe_connection(
        datasource,
        secret_uri=secret_uri,
        tenant_id=tenant_id,
    )
    assert response.reachable is True
    assert response.readonly_enforced is True
    assert response.server_version == "8.0.36"
    assert response.latency_ms >= 0
    assert response.error_message is None
    assert session.statements == [
        "SET SESSION TRANSACTION READ ONLY",
        "SET SESSION max_execution_time=5000",
    ]

    failing_explorer = ReadOnlyMetadataExplorer(
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_FailingSessionFactory(),
    )
    failed = await failing_explorer.probe_connection(
        datasource,
        secret_uri=secret_uri,
        tenant_id=tenant_id,
    )
    assert failed.reachable is False
    assert failed.readonly_enforced is False
    assert failed.server_version == ""
    assert failed.latency_ms >= 0
    assert failed.error_message is not None
    assert plaintext not in failed.error_message
    assert MASKED_SECRET in failed.error_message
    assert "password=" in failed.error_message


async def test_readonly_explorer_and_pii_masking_rejects_unsafe_identifiers(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    provider = EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
    )
    secret_uri, _ = await _store_probe_secret(provider, tenant_id, "explorer-db-password-9f")
    opened: list[str] = []

    explorer = ReadOnlyMetadataExplorer(
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_ForbiddenSessionFactory(opened),
    )
    datasource = _make_datasource(DataSourceTypeEnum.MYSQL)

    for bad_table_name in (
        "orders; DROP TABLE users",
        "../etc/passwd",
        "orders--",
        "orders`;--",
        "a" * 200,
        "",
        None,
    ):
        with pytest.raises(ExplorerConfigurationError):
            await explorer.explore_table(
                datasource,
                secret_uri=secret_uri,
                tenant_id=tenant_id,
                table_name=bad_table_name,
            )
    assert opened == []

    # 缺少 SecretProvider / secret_uri / tenant_id 时必须在连库前失败
    without_provider = ReadOnlyMetadataExplorer(settings=_explorer_settings())
    with pytest.raises(ExplorerConfigurationError):
        await without_provider.explore_table(datasource, table_name="orders")
    with pytest.raises(ExplorerConfigurationError):
        await without_provider.explore_table(
            datasource,
            secret_uri=secret_uri,
            tenant_id=tenant_id,
            table_name="orders",
        )


async def test_readonly_explorer_and_pii_masking_missing_table(
    aes_gcm_envelope: AesGcmEnvelope,
    repository: InMemorySecretReferenceRepository,
    tenant_id: uuid.UUID,
) -> None:
    provider = EncryptedDatabaseSecretProvider(
        envelope=aes_gcm_envelope,
        repository=repository,
    )
    secret_uri, _ = await _store_probe_secret(provider, tenant_id, "explorer-db-password-9f")
    session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=[],
        size_rows=[],
        sample_rows=[],
    )
    explorer = ReadOnlyMetadataExplorer(
        settings=_explorer_settings(),
        secret_provider=provider,
        session_factory=_make_session_factory(session, {}),
    )

    with pytest.raises(ExplorerTableNotFoundError):
        await explorer.explore_table(
            _make_datasource(DataSourceTypeEnum.MYSQL),
            secret_uri=secret_uri,
            tenant_id=tenant_id,
            table_name="not_exists",
        )

    # 列查询失败后立即终止，不再请求统计信息与样本
    assert len(session.queries) == 1
    assert session.statements == [
        "SET SESSION TRANSACTION READ ONLY",
        "SET SESSION max_execution_time=5000",
    ]


async def test_readonly_explorer_and_pii_masking_rejects_invalid_target() -> None:
    with pytest.raises(ExplorerConfigurationError):
        async with open_read_only_session("not-a-target", "pw"):  # type: ignore[arg-type]
            raise AssertionError("不应进入会话体")

    target = DataSourceTarget(ds_type=DataSourceTypeEnum.CSV)
    with pytest.raises(ExplorerConfigurationError):
        async with open_read_only_session(target, "pw", timeout_seconds=0):
            raise AssertionError("不应进入会话体")


def test_readonly_explorer_and_pii_masking_masker_rules() -> None:
    masker = DataMasker()

    # 任务卡给定的四条硬性脱敏规则
    assert masker.mask_value("PHONE", "13812345678") == "138****5678"
    assert masker.mask_value("ID_CARD", "110101199003071234") == "110101********1234"
    assert masker.mask_value("EMAIL", "alice@company.com") == "a***e@company.com"
    assert masker.mask_value("PERSON_NAME", "张三丰") == "张*丰"

    # 其余 PII 类型
    assert mask_value_for_pii_type("BANK_CARD", "4111111111111111") == "************1111"
    assert mask_value_for_pii_type("CREDENTIAL", "any-secret-value") == MASKED_SECRET
    assert mask_value_for_pii_type("ADDRESS", "北京市朝阳区建国路88号") == "北京市朝阳区****"
    assert mask_value_for_pii_type("PHONE", None) is None
    assert mask_value_for_pii_type("PHONE", Decimal("13812345678")) == "138****5678"
    assert mask_value_for_pii_type("PERSON_NAME", "李四") == "李*"
    assert mask_value_for_pii_type("PHONE", "123") == "1*3"

    # 字段名语义识别
    assert detect_pii_type_from_column_name("user_phone") == "PHONE"
    assert detect_pii_type_from_column_name("mobile_number") == "PHONE"
    assert detect_pii_type_from_column_name("id_card_no") == "ID_CARD"
    assert detect_pii_type_from_column_name("customer_ssn") == "ID_CARD"
    assert detect_pii_type_from_column_name("bank_card") == "BANK_CARD"
    assert detect_pii_type_from_column_name("email_address") == "EMAIL"
    assert detect_pii_type_from_column_name("password_hash") == "CREDENTIAL"
    assert detect_pii_type_from_column_name("access_token") == "CREDENTIAL"
    assert detect_pii_type_from_column_name("full_name") == "PERSON_NAME"
    assert detect_pii_type_from_column_name("home_address") == "ADDRESS"
    assert detect_pii_type_from_column_name("salary") == "UNKNOWN"
    assert detect_pii_type_from_column_name("order_id") is None
    assert detect_pii_type_from_column_name("nickname") is None

    # 值正则识别（银行卡必须通过 Luhn）
    assert detect_pii_type_from_value("13812345678") == "PHONE"
    assert detect_pii_type_from_value("+86 138-1234-5678") == "PHONE"
    assert detect_pii_type_from_value("110101199003071234") == "ID_CARD"
    assert detect_pii_type_from_value("alice@company.com") == "EMAIL"
    assert detect_pii_type_from_value("4111111111111111") == "BANK_CARD"
    assert detect_pii_type_from_value("1234567890123456") is None
    assert detect_pii_type_from_value("hello world") is None
    assert detect_pii_type_from_value(None) is None

    # 语义 + 值双重检测；无 PII 的普通列不得误判
    columns = [
        ColumnMeta(name="mobile", data_type="varchar(20)"),
        ColumnMeta(name="nickname", data_type="varchar(20)"),
        ColumnMeta(name="comment", data_type="text"),
        ColumnMeta(name="order_id", data_type="bigint"),
    ]
    rows = [
        {
            "mobile": "13812345678",
            "nickname": "张三丰",
            "comment": "13812345678",
            "order_id": 1001,
        }
    ]
    detected = {item.column_name: item for item in masker.detect_pii_columns(columns, rows)}
    assert detected["mobile"].pii_type == "PHONE"
    assert detected["mobile"].detection_method == "BOTH"
    assert detected["comment"].pii_type == "PHONE"
    assert detected["comment"].detection_method == "VALUE_REGEX"
    assert "nickname" not in detected
    assert "order_id" not in detected

    # 整表分级
    id_card_pii = PiiColumnInfo(
        column_name="id_card",
        pii_type="ID_CARD",
        detection_method="BOTH",
        sensitivity_level=SensitivityLevelEnum.L4_RESTRICTED,
    )
    phone_pii = PiiColumnInfo(
        column_name="phone",
        pii_type="PHONE",
        detection_method="BOTH",
        sensitivity_level=SensitivityLevelEnum.L3_CONFIDENTIAL,
    )
    assert masker.infer_table_sensitivity([id_card_pii]) is SensitivityLevelEnum.L4_RESTRICTED
    assert masker.infer_table_sensitivity([phone_pii]) is SensitivityLevelEnum.L3_CONFIDENTIAL
    assert masker.infer_table_sensitivity([]) is SensitivityLevelEnum.L2_INTERNAL

    # mask_rows：不修改入参、JSON 安全、长度截断、嵌套深度限制
    source_row = {
        "phone": "13812345678",
        "order_id": 1001,
        "created_at": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        "amount": Decimal("12.30"),
        "blob": b"\x00\x01",
        "note": "x" * 300,
        "payload": {"a": {"b": {"c": {"d": 1}}}},
        "missing": None,
    }
    masked_rows = masker.mask_rows(
        [source_row],
        columns=[ColumnMeta(name="phone", data_type="varchar(20)")],
    )
    masked = masked_rows[0]
    assert source_row["phone"] == "13812345678"
    assert masked["phone"] == "138****5678"
    assert masked["order_id"] == 1001
    assert masked["created_at"].startswith("2026-01-02T03:04:05")
    assert masked["amount"] == "12.30"
    assert masked["blob"] == "<binary:2 bytes>"
    assert len(masked["note"]) <= 256
    assert masked["note"].endswith("...")
    assert masked["payload"] == {"a": {"b": {"c": "<nested>"}}}
    assert masked["missing"] is None

    # 凭据列：默认整列移除；显式关闭后也只保留掩码
    credential_columns = [ColumnMeta(name="password", data_type="varchar(64)")]
    credential_rows = [{"password": "p@ssw0rd", "order_id": 1}]
    credential_pii = masker.detect_pii_columns(credential_columns, credential_rows)
    assert credential_pii[0].pii_type == "CREDENTIAL"

    dropped = masker.mask_rows(
        credential_rows,
        columns=credential_columns,
        pii_columns=credential_pii,
    )
    assert "password" not in dropped[0]
    assert dropped[0]["order_id"] == 1

    masked_kept = masker.mask_rows(
        credential_rows,
        columns=credential_columns,
        pii_columns=credential_pii,
        drop_credential_columns=False,
    )
    assert masked_kept[0]["password"] == MASKED_SECRET
    assert "p@ssw0rd" not in json.dumps(masked_kept, ensure_ascii=False)


# ===========================================================================
# T2.3 数据源与元数据资产管理 API
# ===========================================================================
class InMemoryDataSourceRepository:
    """内存版数据源 / 元数据快照仓库（实现与生产实现一致的仓库端口）。"""

    def __init__(self) -> None:
        self._secret_store = InMemorySecretReferenceRepository()
        self.datasources: dict[uuid.UUID, DataSource] = {}
        self.profiles: dict[uuid.UUID, MetadataProfile] = {}
        self.commits = 0
        self.rollbacks = 0

    @property
    def secret_store(self) -> InMemorySecretReferenceRepository:
        return self._secret_store

    def _secret_uri_for(self, datasource: DataSource) -> str:
        for reference in self._secret_store.rows.values():
            if reference.id == datasource.secret_ref_id:
                return reference.secret_uri
        raise AssertionError("数据源关联的 secret_uri 不存在")

    async def create(self, datasource: DataSource) -> DataSource:
        now = datetime.now(UTC)
        if datasource.id is None:
            datasource.id = uuid.uuid4()
        datasource.created_at = now
        datasource.updated_at = now
        self.datasources[datasource.id] = datasource
        return datasource

    async def list_with_secret_uri(
        self,
        tenant_id: uuid.UUID,
    ) -> list[tuple[DataSource, str]]:
        result: list[tuple[DataSource, str]] = []
        for datasource in self.datasources.values():
            if datasource.tenant_id == tenant_id:
                result.append((datasource, self._secret_uri_for(datasource)))
        return sorted(result, key=lambda item: item[0].name)

    async def get_with_secret_uri(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
    ) -> tuple[DataSource, str] | None:
        datasource = self.datasources.get(datasource_id)
        if datasource is None or datasource.tenant_id != tenant_id:
            return None
        return datasource, self._secret_uri_for(datasource)

    async def list_profiles(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
    ) -> list[MetadataProfile]:
        datasource = self.datasources.get(datasource_id)
        if datasource is None or datasource.tenant_id != tenant_id:
            return []
        return sorted(
            (
                profile
                for profile in self.profiles.values()
                if profile.datasource_id == datasource_id
            ),
            key=lambda profile: profile.table_name,
        )

    async def upsert_profiles(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
        records: Sequence[dict[str, Any]],
    ) -> list[MetadataProfile]:
        datasource = self.datasources.get(datasource_id)
        if datasource is None or datasource.tenant_id != tenant_id:
            raise ValueError("DATASOURCE_NOT_FOUND")

        now = datetime.now(UTC)
        profiles: list[MetadataProfile] = []
        for record in records:
            table_name = str(record["table_name"])
            existing = next(
                (
                    profile
                    for profile in self.profiles.values()
                    if profile.datasource_id == datasource_id and profile.table_name == table_name
                ),
                None,
            )
            if existing is None:
                existing = MetadataProfile(
                    id=uuid.uuid4(),
                    datasource_id=datasource_id,
                    explored_at=now,
                    **record,
                )
                self.profiles[existing.id] = existing
            else:
                for field_name, value in record.items():
                    if field_name != "table_name":
                        setattr(existing, field_name, value)
                existing.explored_at = now
            profiles.append(existing)
        return profiles

    async def update_sensitivity(
        self,
        datasource: DataSource,
        sensitivity_level: SensitivityLevelEnum,
    ) -> None:
        datasource.sensitivity_level = sensitivity_level
        datasource.updated_at = datetime.now(UTC)

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1


class InMemoryOverviewRepository:
    """总览聚合仓库的进程内实现（仅替代 SQL 聚合 I/O）。"""

    def __init__(self, counts: OverviewCounts | None = None) -> None:
        self.counts = counts or OverviewCounts()
        self.tenant_ids: list[uuid.UUID] = []

    async def summarize(self, tenant_id: uuid.UUID) -> OverviewCounts:
        self.tenant_ids.append(tenant_id)
        return self.counts


def _api_user(
    role: RoleEnum,
    tenant_id: uuid.UUID,
    *,
    username: str | None = None,
) -> UserContext:
    return UserContext(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id,
        username=username or f"{role.value.lower()}_api_user",
        roles={role},
    )


def _auth_headers(settings: Settings, user: UserContext) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user, settings=settings)}"}


def _datasource_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "mysql_prod_shop",
        "ds_type": "MYSQL",
        "environment": "PROD",
        "host": "mysql-prod.internal",
        "port": 3306,
        "database_name": "shop_oltp",
        "username": "etl_reader",
        "raw_secret": "api-secret-9f2c",
        "sensitivity_level": "L2_INTERNAL",
    }
    payload.update(overrides)
    return payload


def _make_context(
    settings: Settings,
    repository: InMemoryDataSourceRepository,
    *,
    envelope: AesGcmEnvelope | None = None,
    session_factory: Any = None,
) -> DataSourceContext:
    resolved_envelope = envelope or AesGcmEnvelope(key=bytes(range(32)))
    provider = EncryptedDatabaseSecretProvider(
        envelope=resolved_envelope,
        repository=repository.secret_store,
    )
    explorer = ReadOnlyMetadataExplorer(
        settings=settings,
        secret_provider=provider,
        session_factory=session_factory,
    )
    return DataSourceContext(
        repository=repository,
        secret_provider=provider,
        explorer=explorer,
    )


def _api_client(
    settings: Settings,
    context: DataSourceContext,
    overview_repository: InMemoryOverviewRepository | None = None,
    *,
    raise_server_exceptions: bool = True,
) -> TestClient:
    application = create_app(settings=settings)
    application.dependency_overrides[get_settings] = lambda: settings
    application.dependency_overrides[get_datasource_context] = lambda: context
    application.dependency_overrides[get_overview_repository] = lambda: (
        overview_repository if overview_repository is not None else InMemoryOverviewRepository()
    )
    return TestClient(
        application,
        raise_server_exceptions=raise_server_exceptions,
    )


async def _resolve_stored_secret(
    provider: BaseSecretProvider,
    secret_uri: str,
    tenant_id: uuid.UUID,
) -> str:
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        return await provider.resolve_secret_for_worker_only(secret_uri, tenant_id)


def test_datasource_api_create_and_list_zero_leakage(
    settings: Settings,
    aes_gcm_envelope: AesGcmEnvelope,
    caplog: pytest.LogCaptureFixture,
) -> None:
    repository = InMemoryDataSourceRepository()
    context = _make_context(settings, repository, envelope=aes_gcm_envelope)
    tenant_id = uuid.uuid4()
    maker = _api_user(RoleEnum.MAKER, tenant_id)
    operator = _api_user(RoleEnum.OPERATOR, tenant_id)
    auditor = _api_user(RoleEnum.AUDITOR, tenant_id)
    plaintext = "api-secret-9f2c"

    with _api_client(settings, context) as client:
        caplog.set_level(logging.INFO, logger="etl_agent.audit")
        response = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(raw_secret=plaintext),
            headers=_auth_headers(settings, maker),
        )
        assert response.status_code == 201, response.text
        body = response.json()

        assert body["name"] == "mysql_prod_shop"
        assert body["ds_type"] == "MYSQL"
        assert body["environment"] == "PROD"
        assert body["status"] == "ACTIVE"
        assert body["sensitivity_level"] == "L2_INTERNAL"
        assert body["masked_credential_hint"] == "********"
        assert parse_secret_uri(body["secret_uri"])[0] == tenant_id
        assert plaintext not in response.text
        for forbidden in ("password", "raw_secret", "ciphertext_blob", "nonce"):
            assert forbidden not in response.text

        # 数据库只保存密文；Provider 能在受控上下文中解回明文
        stored = next(iter(repository.secret_store.rows.values()))
        assert stored.ciphertext_blob is not None
        assert stored.nonce is not None
        assert plaintext.encode("utf-8") not in stored.ciphertext_blob
        assert (
            asyncio.run(
                _resolve_stored_secret(
                    context.secret_provider,
                    stored.secret_uri,
                    tenant_id,
                )
            )
            == plaintext
        )

        # 列表查询不泄露任何凭据材料
        listed = client.get(
            "/api/v1/datasources",
            headers=_auth_headers(settings, auditor),
        )
        assert listed.status_code == 200
        listing = listed.json()
        assert listing["total"] == 1
        assert listing["items"][0]["id"] == body["id"]
        assert listing["items"][0]["secret_uri"] == body["secret_uri"]
        assert plaintext not in listed.text
        for forbidden in ("password", "ciphertext_blob", "nonce"):
            assert forbidden not in listed.text

        # RBAC：只有 MAKER 能创建；匿名请求 401
        assert (
            client.post(
                "/api/v1/datasources",
                json=_datasource_payload(),
                headers=_auth_headers(settings, operator),
            ).status_code
            == 403
        )
        assert client.post("/api/v1/datasources", json=_datasource_payload()).status_code == 401

        # 请求模型拒绝未知凭据字段与空明文
        assert (
            client.post(
                "/api/v1/datasources",
                json={**_datasource_payload(), "password": "leak"},
                headers=_auth_headers(settings, maker),
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/datasources",
                json=_datasource_payload(raw_secret=""),
                headers=_auth_headers(settings, maker),
            ).status_code
            == 422
        )

        # extra_params 任何层级都不允许混入凭据
        for extra_params in (
            {"password": "leak"},
            {"options": {"access_token": "leak"}},
            {"pool": [{"secret_key": "leak"}]},
        ):
            rejected = client.post(
                "/api/v1/datasources",
                json=_datasource_payload(extra_params=extra_params),
                headers=_auth_headers(settings, maker),
            )
            assert rejected.status_code == 422, rejected.text
            assert rejected.json()["detail"] == "EXTRA_PARAMS_CONTAINS_CREDENTIAL"
            assert "leak" not in rejected.text

        assert len(repository.datasources) == 1
        assert len(repository.secret_store.rows) == 1

    assert "DATASOURCE_CREATED" in caplog.text
    assert plaintext not in caplog.text
    assert repository.commits >= 1


def test_datasource_api_tenant_isolation_and_not_found(
    settings: Settings,
    aes_gcm_envelope: AesGcmEnvelope,
) -> None:
    repository = InMemoryDataSourceRepository()
    context = _make_context(settings, repository, envelope=aes_gcm_envelope)
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    maker_a = _api_user(RoleEnum.MAKER, tenant_a)
    maker_b = _api_user(RoleEnum.MAKER, tenant_b)
    auditor_b = _api_user(RoleEnum.AUDITOR, tenant_b)

    with _api_client(settings, context) as client:
        created = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(),
            headers=_auth_headers(settings, maker_a),
        )
        assert created.status_code == 201, created.text
        datasource_id = created.json()["id"]

        # 租户 B 看不到租户 A 的数据源
        listing = client.get(
            "/api/v1/datasources",
            headers=_auth_headers(settings, auditor_b),
        )
        assert listing.status_code == 200
        assert listing.json()["total"] == 0

        # 跨租户访问一律 404（不泄露资源是否存在）
        for suffix in ("test-connection", "explore"):
            response = client.post(
                f"/api/v1/datasources/{datasource_id}/{suffix}",
                json={},
                headers=_auth_headers(settings, maker_b),
            )
            assert response.status_code == 404, response.text
            assert response.json()["detail"] == "DATASOURCE_NOT_FOUND"

        profiles = client.get(
            f"/api/v1/datasources/{datasource_id}/profiles",
            headers=_auth_headers(settings, maker_b),
        )
        assert profiles.status_code == 404
        assert profiles.json()["detail"] == "DATASOURCE_NOT_FOUND"

        # 同租户的不存在 id 同样 404
        unknown = uuid.uuid4()
        assert (
            client.post(
                f"/api/v1/datasources/{unknown}/test-connection",
                headers=_auth_headers(settings, maker_a),
            ).status_code
            == 404
        )
        assert (
            client.get(
                f"/api/v1/datasources/{unknown}/profiles",
                headers=_auth_headers(settings, maker_a),
            ).status_code
            == 404
        )


def test_datasource_api_test_connection(
    settings: Settings,
    aes_gcm_envelope: AesGcmEnvelope,
    caplog: pytest.LogCaptureFixture,
) -> None:
    repository = InMemoryDataSourceRepository()
    session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=[],
        size_rows=[],
        sample_rows=[],
        version_rows=[("8.0.36",)],
    )
    context = _make_context(
        settings,
        repository,
        envelope=aes_gcm_envelope,
        session_factory=_make_session_factory(session, {}),
    )
    tenant_id = uuid.uuid4()
    maker = _api_user(RoleEnum.MAKER, tenant_id)
    operator = _api_user(RoleEnum.OPERATOR, tenant_id)
    auditor = _api_user(RoleEnum.AUDITOR, tenant_id)

    with _api_client(settings, context) as client:
        created = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(),
            headers=_auth_headers(settings, maker),
        )
        assert created.status_code == 201, created.text
        datasource_id = created.json()["id"]

        caplog.set_level(logging.INFO, logger="etl_agent.audit")
        response = client.post(
            f"/api/v1/datasources/{datasource_id}/test-connection",
            headers=_auth_headers(settings, operator),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["reachable"] is True
        assert body["readonly_enforced"] is True
        assert body["server_version"] == "8.0.36"
        assert body["latency_ms"] >= 0
        assert body["error_message"] is None
        assert session.statements == [
            "SET SESSION TRANSACTION READ ONLY",
            "SET SESSION max_execution_time=5000",
        ]

        # AUDITOR 无探测权限
        assert (
            client.post(
                f"/api/v1/datasources/{datasource_id}/test-connection",
                headers=_auth_headers(settings, auditor),
            ).status_code
            == 403
        )

    assert "DATASOURCE_CONNECTION_TESTED" in caplog.text
    assert "api-secret-9f2c" not in caplog.text


def test_datasource_api_test_connection_failure_sanitized(
    settings: Settings,
    aes_gcm_envelope: AesGcmEnvelope,
) -> None:
    repository = InMemoryDataSourceRepository()
    context = _make_context(
        settings,
        repository,
        envelope=aes_gcm_envelope,
        session_factory=_FailingSessionFactory(),
    )
    tenant_id = uuid.uuid4()
    maker = _api_user(RoleEnum.MAKER, tenant_id)
    plaintext = "api-secret-9f2c"

    with _api_client(settings, context) as client:
        created = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(raw_secret=plaintext),
            headers=_auth_headers(settings, maker),
        )
        assert created.status_code == 201, created.text
        datasource_id = created.json()["id"]

        response = client.post(
            f"/api/v1/datasources/{datasource_id}/test-connection",
            headers=_auth_headers(settings, maker),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["reachable"] is False
        assert body["readonly_enforced"] is False
        assert body["server_version"] == ""
        assert body["error_message"] is not None
        assert plaintext not in response.text
        assert MASKED_SECRET in body["error_message"]


def test_datasource_api_explore_and_profiles(
    settings: Settings,
    aes_gcm_envelope: AesGcmEnvelope,
    caplog: pytest.LogCaptureFixture,
) -> None:
    repository = InMemoryDataSourceRepository()
    session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=_MYSQL_COLUMNS_ROWS,
        size_rows=[(125000, 8388608)],
        sample_rows=_MYSQL_SAMPLE_ROWS,
        table_rows=[("orders",), ("users",)],
    )
    context = _make_context(
        settings,
        repository,
        envelope=aes_gcm_envelope,
        session_factory=_make_session_factory(session, {}),
    )
    tenant_id = uuid.uuid4()
    maker = _api_user(RoleEnum.MAKER, tenant_id)
    auditor = _api_user(RoleEnum.AUDITOR, tenant_id)
    plaintext = "api-secret-9f2c"

    with _api_client(settings, context) as client:
        created = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(raw_secret=plaintext),
            headers=_auth_headers(settings, maker),
        )
        assert created.status_code == 201, created.text
        datasource_id = created.json()["id"]

        caplog.set_level(logging.INFO, logger="etl_agent.audit")
        explored = client.post(
            f"/api/v1/datasources/{datasource_id}/explore",
            json={"table_name": "orders"},
            headers=_auth_headers(settings, maker),
        )
        assert explored.status_code == 200, explored.text
        profiles = explored.json()
        assert len(profiles) == 1
        profile = profiles[0]
        assert profile["table_name"] == "shop_oltp.orders"
        assert profile["approx_row_count"] == 125000
        assert profile["approx_bytes"] == 8388608
        assert profile["schema_snapshot"]["primary_keys"] == ["order_id"]
        assert profile["schema_snapshot"]["inferred_sensitivity"] == "L4_RESTRICTED"
        assert profile["masked_samples"][0]["customer_phone"] == "138****5678"
        assert profile["masked_samples"][0]["customer_email"] == "a***e@company.com"
        assert profile["masked_samples"][0]["id_card"] == "110101********1234"
        assert "password_hash" not in profile["masked_samples"][0]
        assert {item["column_name"] for item in profile["pii_columns"]} >= {
            "customer_phone",
            "customer_email",
            "id_card",
            "password_hash",
        }

        serialized = json.dumps(profiles, ensure_ascii=False)
        for raw_value in (
            "13812345678",
            "alice@company.com",
            "110101199003071234",
            plaintext,
            "$2b$12$hashvalue",
        ):
            assert raw_value not in serialized

        # 整表分级回写数据源
        assert (
            repository.datasources[uuid.UUID(datasource_id)].sensitivity_level
            is SensitivityLevelEnum.L4_RESTRICTED
        )

        # profiles 查询返回同一份脱敏快照
        listed = client.get(
            f"/api/v1/datasources/{datasource_id}/profiles",
            headers=_auth_headers(settings, auditor),
        )
        assert listed.status_code == 200, listed.text
        listed_profiles = listed.json()
        assert len(listed_profiles) == 1
        assert listed_profiles[0]["masked_samples"][0]["customer_phone"] == "138****5678"

        # 全库探查：orders 更新 + users 新增
        explored_all = client.post(
            f"/api/v1/datasources/{datasource_id}/explore",
            json={},
            headers=_auth_headers(settings, maker),
        )
        assert explored_all.status_code == 200, explored_all.text
        assert {item["table_name"] for item in explored_all.json()} == {
            "shop_oltp.orders",
            "shop_oltp.users",
        }
        refreshed = client.get(
            f"/api/v1/datasources/{datasource_id}/profiles",
            headers=_auth_headers(settings, auditor),
        )
        assert len(refreshed.json()) == 2

        # table_name 与 table_names 互斥
        assert (
            client.post(
                f"/api/v1/datasources/{datasource_id}/explore",
                json={"table_name": "orders", "table_names": ["users"]},
                headers=_auth_headers(settings, maker),
            ).status_code
            == 422
        )
        # 非法标识符在连库前被拒绝
        assert (
            client.post(
                f"/api/v1/datasources/{datasource_id}/explore",
                json={"table_name": "orders; DROP TABLE users"},
                headers=_auth_headers(settings, maker),
            ).status_code
            == 400
        )
        # 探查属于 MAKER 职责
        assert (
            client.post(
                f"/api/v1/datasources/{datasource_id}/explore",
                json={},
                headers=_auth_headers(settings, auditor),
            ).status_code
            == 403
        )

    assert "DATASOURCE_EXPLORED" in caplog.text
    assert plaintext not in caplog.text
    assert repository.commits >= 3


def test_datasource_api_explore_error_mapping(
    settings: Settings,
    aes_gcm_envelope: AesGcmEnvelope,
) -> None:
    repository = InMemoryDataSourceRepository()
    missing_table_session = _ScriptedReadOnlySession(
        dialect=SqlDialect.MYSQL,
        columns_rows=[],
        size_rows=[],
        sample_rows=[],
    )
    context = _make_context(
        settings,
        repository,
        envelope=aes_gcm_envelope,
        session_factory=_make_session_factory(missing_table_session, {}),
    )
    tenant_id = uuid.uuid4()
    maker = _api_user(RoleEnum.MAKER, tenant_id)
    plaintext = "api-secret-9f2c"

    with _api_client(settings, context) as client:
        created = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(raw_secret=plaintext),
            headers=_auth_headers(settings, maker),
        )
        datasource_id = created.json()["id"]

        missing = client.post(
            f"/api/v1/datasources/{datasource_id}/explore",
            json={"table_name": "ghost_table"},
            headers=_auth_headers(settings, maker),
        )
        assert missing.status_code == 404, missing.text
        assert missing.json()["detail"] == "METADATA_TABLE_NOT_FOUND"

        # 不支持的数据源类型 -> 400
        unsupported = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(
                name="s3_archive",
                ds_type="S3",
                host="s3.internal",
                port=9000,
            ),
            headers=_auth_headers(settings, maker),
        )
        assert unsupported.status_code == 201
        unsupported_explore = client.post(
            f"/api/v1/datasources/{unsupported.json()['id']}/explore",
            json={},
            headers=_auth_headers(settings, maker),
        )
        assert unsupported_explore.status_code == 400
        assert unsupported_explore.json()["detail"] == "EXPLORATION_REQUEST_INVALID"

    # 未预期异常：统一 500 且不泄露异常原文（含密码）
    failing_repository = InMemoryDataSourceRepository()
    failing_context = _make_context(
        settings,
        failing_repository,
        envelope=aes_gcm_envelope,
        session_factory=_FailingSessionFactory(),
    )
    with _api_client(
        settings,
        failing_context,
        raise_server_exceptions=False,
    ) as client:
        created = client.post(
            "/api/v1/datasources",
            json=_datasource_payload(raw_secret=plaintext),
            headers=_auth_headers(settings, maker),
        )
        datasource_id = created.json()["id"]
        crashed = client.post(
            f"/api/v1/datasources/{datasource_id}/explore",
            json={},
            headers=_auth_headers(settings, maker),
        )
        assert crashed.status_code == 500, crashed.text
        assert crashed.json() == {"detail": "INTERNAL_SERVER_ERROR"}
        assert plaintext not in crashed.text


def test_datasource_api_overview_summary(settings: Settings) -> None:
    tenant_id = uuid.uuid4()
    auditor = _api_user(RoleEnum.AUDITOR, tenant_id)
    context = _make_context(settings, InMemoryDataSourceRepository())

    counts = OverviewCounts(
        datasource_type_distribution={"MYSQL": 2, "POSTGRESQL": 1},
        datasource_environment_distribution={"PROD": 3},
        pipeline_total=2,
        pending_approval_total=1,
        execution_status_distribution={"SUCCEEDED": 3, "FAILED_ENGINE": 1},
        metadata_profile_total=4,
    )
    repository = InMemoryOverviewRepository(counts)

    with _api_client(settings, context, repository) as client:
        response = client.get(
            "/api/v1/overview/summary",
            headers=_auth_headers(settings, auditor),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["tenant_id"] == str(tenant_id)
        assert body["datasource_total"] == 3
        assert body["datasource_type_distribution"] == {"MYSQL": 2, "POSTGRESQL": 1}
        assert body["datasource_environment_distribution"] == {"PROD": 3}
        assert body["pipeline_total"] == 2
        assert body["pending_approval_total"] == 1
        assert body["execution_total"] == 4
        assert body["execution_status_distribution"] == {
            "SUCCEEDED": 3,
            "FAILED_ENGINE": 1,
        }
        assert body["execution_success_rate"] == 0.75
        assert body["metadata_profile_total"] == 4
        assert body["generated_at"]
        assert repository.tenant_ids == [tenant_id]

        assert client.get("/api/v1/overview/summary").status_code == 401

    empty_repository = InMemoryOverviewRepository(OverviewCounts())
    with _api_client(settings, context, empty_repository) as client:
        empty = client.get(
            "/api/v1/overview/summary",
            headers=_auth_headers(settings, auditor),
        )
        assert empty.status_code == 200
        assert empty.json()["execution_total"] == 0
        assert empty.json()["execution_success_rate"] == 0.0
        assert empty.json()["datasource_total"] == 0


def test_datasource_api_app_contract(settings: Settings) -> None:
    application = create_app(settings=settings)
    paths = application.openapi()["paths"]
    expected = {
        "/api/v1/datasources": {"get", "post"},
        "/api/v1/datasources/{datasource_id}/test-connection": {"post"},
        "/api/v1/datasources/{datasource_id}/explore": {"post"},
        "/api/v1/datasources/{datasource_id}/profiles": {"get"},
        "/api/v1/overview/summary": {"get"},
        "/healthz": {"get"},
    }
    for path, methods in expected.items():
        assert path in paths, f"缺少路由 {path}"
        assert methods <= set(paths[path]), f"{path} 方法缺失: {methods - set(paths[path])}"

    with TestClient(application) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/api/v1/datasources").status_code == 401
        assert client.get("/api/v1/overview/summary").status_code == 401
