"""数据源凭据加密（AES-256-GCM）、DataMasker 脱敏与只读元数据探查（含 T2-01）测试。"""

from __future__ import annotations

import logging
import sys
import types
import uuid
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.exceptions import InvalidTag

from app.core.config import Settings
from app.core.crypto_canonical import AesGcmEnvelope
from app.core.secret_provider import (
    MASKED_SECRET,
    SecretAccessDeniedError,
    SecretAccessPurpose,
    SecretRedactingFilter,
    SecretRedactionRegistry,
    SqlAlchemySecretReferenceRepository,
    create_secret_provider,
    secret_access_scope,
)
from app.core.security import get_demo_persona
from app.models.datasource import DataSource, SecretReference
from app.models.enums import DataSourceTypeEnum, EnvironmentEnum, SensitivityLevelEnum
from app.schemas.datasource import ColumnMeta
from app.services.metadata_explorer.explorer import (
    DataSourceTarget,
    ExplorerConfigurationError,
    ExplorerDependencyError,
    ExplorerSourceError,
    ReadOnlyMetadataExplorer,
)
from app.services.metadata_explorer.masker import DataMasker
from app.services.metadata_explorer.sql_adapters import SqlDialect
from conftest import auth_headers_for


class _FakeReadOnlySession:
    def __init__(
        self,
        dialect: SqlDialect,
        *,
        tables: list[str] | None = None,
        columns: list[tuple[Any, ...]] | None = None,
        size: tuple[int, int] = (100, 8192),
        samples: list[tuple[Any, ...]] | None = None,
    ) -> None:
        self.dialect = dialect
        self.executed: list[str] = []
        self._tables = tables or ["orders"]
        self._columns = columns or []
        self._size = size
        self._samples = samples or []
        self.closed = False

    async def execute(self, sql: str) -> None:
        self.executed.append(sql)

    async def fetch_all(self, sql: str) -> list[Sequence[Any]]:
        upper = sql.upper()
        if "SELECT VERSION()" in upper:
            return [("8.0.36-test",)]
        if "TABLE_TYPE = 'BASE TABLE'" in upper:
            return [(name,) for name in self._tables]
        if "INFORMATION_SCHEMA.COLUMNS" in upper:
            return list(self._columns)
        if "INFORMATION_SCHEMA.TABLES" in upper or "PG_CLASS" in upper:
            return [self._size]
        if "SELECT * FROM" in upper:
            return list(self._samples)
        return []

    async def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# AES-256-GCM & SecretProvider
# ---------------------------------------------------------------------------
def test_aes_gcm_roundtrip_and_tamper_detection(aes_gcm_envelope: AesGcmEnvelope) -> None:
    ct1, nonce1 = aes_gcm_envelope.encrypt_secret("SuperSecret#2026")
    ct2, nonce2 = aes_gcm_envelope.encrypt_secret("SuperSecret#2026")
    assert nonce1 != nonce2
    assert ct1 != ct2
    assert aes_gcm_envelope.decrypt_secret(ct1, nonce1) == "SuperSecret#2026"

    tampered = bytearray(ct1)
    tampered[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        aes_gcm_envelope.decrypt_secret(bytes(tampered), nonce1)


async def test_secret_provider_scope_tenant_isolation_and_rotation(
    sqlite_db: object,
    settings: Settings,
) -> None:
    repo = SqlAlchemySecretReferenceRepository(sqlite_db)  # type: ignore[arg-type]
    provider = create_secret_provider(settings, repo)
    tenant_a = uuid.UUID("00000000-0000-0000-0000-000000000001")
    tenant_b = uuid.uuid4()

    ref = await provider.store_secret(tenant_id=tenant_a, raw_secret="TopSecret#1")
    assert ref.ciphertext_blob is not None
    assert ref.nonce is not None
    assert b"TopSecret#1" not in ref.ciphertext_blob

    # 1) 脱离 secret_access_scope 禁止解析明文
    with pytest.raises(SecretAccessDeniedError):
        await provider.resolve_secret_for_worker_only(ref.secret_uri, tenant_a)

    # 2) 跨租户禁止解析明文
    with secret_access_scope(SecretAccessPurpose.WORKER_VERIFIED):
        with pytest.raises(SecretAccessDeniedError):
            await provider.resolve_secret_for_worker_only(ref.secret_uri, tenant_b)
        resolved = await provider.resolve_secret_for_worker_only(ref.secret_uri, tenant_a)
        assert resolved == "TopSecret#1"

    # 3) 轮换凭据
    rotated = await provider.rotate_secret(ref.secret_uri, tenant_a, "TopSecret#2", key_version=2)
    assert rotated.key_version == 2
    assert rotated.rotated_at is not None
    with secret_access_scope(SecretAccessPurpose.CONNECTIVITY_PROBE):
        resolved_rotated = await provider.resolve_secret_for_worker_only(
            ref.secret_uri, tenant_a
        )
        assert resolved_rotated == "TopSecret#2"


def test_secret_redaction_filter_masks_logs() -> None:
    registry = SecretRedactionRegistry()
    registry.register("MyUltraSecretValue!")
    log_filter = SecretRedactingFilter(registry)
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="failed connecting with password=%s",
        args=("MyUltraSecretValue!",),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    assert "MyUltraSecretValue!" not in record.getMessage()
    assert MASKED_SECRET in record.getMessage()


# ---------------------------------------------------------------------------
# DataMasker PII 识别与脱敏
# ---------------------------------------------------------------------------
def test_data_masker_pii_detection_masking_and_sensitivity() -> None:
    masker = DataMasker()
    columns = [
        ColumnMeta(name="id", data_type="BIGINT"),
        ColumnMeta(name="phone", data_type="VARCHAR(32)"),
        ColumnMeta(name="contact_mail", data_type="VARCHAR(64)"),
        ColumnMeta(name="citizen_no", data_type="VARCHAR(32)"),
        ColumnMeta(name="password_hash", data_type="VARCHAR(128)"),
        ColumnMeta(name="full_name", data_type="VARCHAR(64)"),
    ]
    rows = [
        {
            "id": 1,
            "phone": "13812345678",
            "contact_mail": "alice@example.com",
            "citizen_no": "110101199001011234",
            "password_hash": "raw_secret_should_be_dropped",
            "full_name": "张三",
        },
        {
            "id": 2,
            "phone": "13987654321",
            "contact_mail": "bob@example.com",
            "citizen_no": "110101199202024321",
            "password_hash": "another_secret",
            "full_name": "李四",
        },
    ]
    clean_cols, pii_cols, masked = masker.mask_profile_samples(columns, rows)
    assert len(clean_cols) == len(columns)
    pii_by_col = {col.column_name: col.pii_type for col in pii_cols}
    assert pii_by_col["phone"] == "PHONE"
    assert pii_by_col["contact_mail"] == "EMAIL"
    assert pii_by_col["citizen_no"] == "ID_CARD"
    assert pii_by_col["password_hash"] == "CREDENTIAL"
    assert pii_by_col["full_name"] == "PERSON_NAME"
    assert masker.infer_table_sensitivity(pii_cols) is SensitivityLevelEnum.L4_RESTRICTED

    for row in masked:
        assert "password_hash" not in row
        assert row["phone"] != "13812345678" and "****" in row["phone"]
        assert "alice@example.com" not in str(row["contact_mail"])
        assert "110101199001011234" not in str(row["citizen_no"])
        assert row["full_name"] not in {"张三", "李四"}


# ---------------------------------------------------------------------------
# 5 类数据源探查 + API 契约 + T2-01 路径沙箱
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("ds_type", "expected_dialect", "ro_keyword"),
    [
        (DataSourceTypeEnum.MYSQL, SqlDialect.MYSQL, "SET SESSION TRANSACTION READ ONLY"),
        (DataSourceTypeEnum.DORIS, SqlDialect.MYSQL, "SET SESSION TRANSACTION READ ONLY"),
        (
            DataSourceTypeEnum.POSTGRESQL,
            SqlDialect.POSTGRESQL,
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
        ),
    ],
)
async def test_sql_explorer_enforces_readonly_for_mysql_doris_postgres(
    ds_type: DataSourceTypeEnum,
    expected_dialect: SqlDialect,
    ro_keyword: str,
    sqlite_db: object,
    settings: Settings,
) -> None:
    repo = SqlAlchemySecretReferenceRepository(sqlite_db)  # type: ignore[arg-type]
    provider = create_secret_provider(settings, repo)
    tenant_id = uuid.UUID("00000000-0000-0000-0000-000000000001")
    ref = await provider.store_secret(tenant_id=tenant_id, raw_secret="db_pass")
    ds = DataSource(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name=f"ds-{ds_type.value}",
        ds_type=ds_type,
        environment=EnvironmentEnum.DEV,
        host="127.0.0.1",
        port=3306 if ds_type is not DataSourceTypeEnum.POSTGRESQL else 5432,
        database_name="shop_oltp",
        username="reader",
        secret_ref_id=ref.id,
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    fake_session = _FakeReadOnlySession(
        expected_dialect,
        columns=[
            ("id", "bigint", "NO", 1, "PRI" if expected_dialect is SqlDialect.MYSQL else 1),
            ("phone", "varchar(32)", "YES", 2, "" if expected_dialect is SqlDialect.MYSQL else 0),
        ],
        samples=[(1, "13800138000")],
    )

    @asynccontextmanager
    async def _factory(
        target: DataSourceTarget, password: str, *, timeout_seconds: float
    ) -> AsyncIterator[_FakeReadOnlySession]:
        assert password == "db_pass"
        assert timeout_seconds > 0
        assert target.dialect is expected_dialect
        yield fake_session

    explorer = ReadOnlyMetadataExplorer(
        masker=DataMasker(),
        settings=settings,
        secret_provider=provider,
        session_factory=_factory,
    )
    probe = await explorer.probe_connection(ds, secret_uri=ref.secret_uri, tenant_id=tenant_id)
    assert probe.reachable is True
    assert probe.readonly_enforced is True
    assert ro_keyword in fake_session.executed

    profile = await explorer.explore_table(
        ds, secret_uri=ref.secret_uri, tenant_id=tenant_id, table_name="orders"
    )
    assert profile.primary_keys == ["id"]
    assert profile.masked_samples[0]["phone"] == "138****8000"


async def test_file_explorer_csv_parquet_and_t2_01_path_traversal(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid.UUID("00000000-0000-0000-0000-000000000001")
    other_tenant = uuid.uuid4()
    allowed_root = Path(settings.metadata_file_allowed_root)
    tenant_dir = allowed_root / str(tenant_id)
    other_dir = allowed_root / str(other_tenant)
    tenant_dir.mkdir(parents=True, exist_ok=True)
    other_dir.mkdir(parents=True, exist_ok=True)

    csv_file = tenant_dir / "orders.csv"
    csv_file.write_text("order_id,phone\n1,13812345678\n", encoding="utf-8")
    (other_dir / "secret.csv").write_text("id,val\n1,secret\n", encoding="utf-8")

    explorer = ReadOnlyMetadataExplorer(masker=DataMasker(), settings=settings)

    # 1) CSV 合法探查 + 脱敏
    csv_ds = DataSource(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="csv-orders",
        ds_type=DataSourceTypeEnum.CSV,
        environment=EnvironmentEnum.DEV,
        host="local",
        port=1,
        database_name="orders.csv",
        username="file_reader",
        secret_ref_id=uuid.uuid4(),
        extra_params={"path": "orders.csv"},
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    csv_profile = await explorer.explore_table(csv_ds, tenant_id=tenant_id)
    assert csv_profile.approx_row_count == 1
    assert csv_profile.masked_samples[0]["phone"] == "138****5678"

    # 2) Parquet 探查（未安装 pyarrow 时先验证明确缺失异常，再注入轻量假模块验证探查与脱敏）
    pq_path = tenant_dir / "events.parquet"
    pq_ds = DataSource(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="pq-events",
        ds_type=DataSourceTypeEnum.PARQUET,
        environment=EnvironmentEnum.DEV,
        host="local",
        port=1,
        database_name="events.parquet",
        username="file_reader",
        secret_ref_id=uuid.uuid4(),
        extra_params={"path": "events.parquet"},
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
    )
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq

        pq.write_table(pa.table({"id": [1, 2], "email": ["a@b.com", "c@d.com"]}), pq_path)
    except ImportError:
        pq_path.write_bytes(b"PAR1stub")
        with pytest.raises(ExplorerDependencyError):
            await explorer.explore_table(pq_ds, tenant_id=tenant_id)

        class _FakeBatch:
            def to_pylist(self) -> list[dict[str, Any]]:
                return [{"id": 1, "email": "a@b.com"}, {"id": 2, "email": "c@d.com"}]

        class _FakeParquetFile:
            def __init__(self, _path: Path) -> None:
                self.schema_arrow = [
                    types.SimpleNamespace(name="id", type="int64", nullable=False),
                    types.SimpleNamespace(name="email", type="string", nullable=True),
                ]
                self.metadata = types.SimpleNamespace(num_rows=2)

            def iter_batches(self, batch_size: int = 10) -> list[_FakeBatch]:
                del batch_size
                return [_FakeBatch()]

        fake_pq = types.ModuleType("pyarrow.parquet")
        fake_pq.ParquetFile = _FakeParquetFile  # type: ignore[attr-defined]
        fake_pa = types.ModuleType("pyarrow")
        fake_pa.parquet = fake_pq  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pyarrow", fake_pa)
        monkeypatch.setitem(sys.modules, "pyarrow.parquet", fake_pq)

    pq_profile = await explorer.explore_table(pq_ds, tenant_id=tenant_id)
    assert pq_profile.approx_row_count == 2
    assert "a@b.com" not in str(pq_profile.masked_samples)

    # 3) T2-01 路径穿越 / 越权 / 空字节 / 超限拦截
    bad_paths = [
        "../secret.csv",
        f"../{other_tenant}/secret.csv",
        str(other_dir / "secret.csv"),
        "~/secret.csv",
        "file:///etc/passwd",
        "\\\\server\\share\\x.csv",
        "orders.csv\x00.txt",
        "/etc/passwd",
    ]
    for bad in bad_paths:
        bad_ds = DataSource(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            name="bad-csv",
            ds_type=DataSourceTypeEnum.CSV,
            environment=EnvironmentEnum.DEV,
            host="local",
            port=1,
            database_name="bad.csv",
            username="file_reader",
            secret_ref_id=uuid.uuid4(),
            extra_params={"path": bad},
            sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
        )
        with pytest.raises((ExplorerConfigurationError, ExplorerSourceError)):
            await explorer.explore_table(bad_ds, tenant_id=tenant_id)


async def test_datasources_api_encrypts_secret_and_blocks_traversal(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    assert dev is not None
    headers = auth_headers_for(dev.user, settings)

    # 1) 拒绝 extra_params 中夹带凭据
    bad_extra = await async_client.post(
        "/api/v1/datasources",
        headers=headers,
        json={
            "name": "bad-extra",
            "ds_type": "MYSQL",
            "environment": "DEV",
            "host": "127.0.0.1",
            "port": 3306,
            "database_name": "shop",
            "username": "reader",
            "raw_secret": "real_pass_123",
            "extra_params": {"nested": {"password": "leak"}},
        },
    )
    assert bad_extra.status_code == 422
    assert bad_extra.json()["detail"] == "EXTRA_PARAMS_CONTAINS_CREDENTIAL"

    # 2) T2-01 API 入口拦截 CSV 路径穿越
    traversal_resp = await async_client.post(
        "/api/v1/datasources",
        headers=headers,
        json={
            "name": "evil-csv",
            "ds_type": "CSV",
            "environment": "DEV",
            "host": "local",
            "port": 1,
            "database_name": "../../etc/passwd",
            "username": "file_reader",
            "raw_secret": "unused_token",
            "extra_params": {"path": "../../etc/passwd"},
        },
    )
    assert traversal_resp.status_code == 422

    # 3) 正常创建后响应无明文，库内 SecretReference 仅有密文
    ok_resp = await async_client.post(
        "/api/v1/datasources",
        headers=headers,
        json={
            "name": "clean-pg",
            "ds_type": "POSTGRESQL",
            "environment": "DEV",
            "host": "127.0.0.1",
            "port": 5433,
            "database_name": "dw_olap",
            "username": "dw_user",
            "raw_secret": "VerySecretPg#2026",
        },
    )
    assert ok_resp.status_code == 201
    payload = ok_resp.json()
    assert payload["masked_credential_hint"] == MASKED_SECRET
    assert payload["secret_uri"].startswith("secret://tenant/")
    assert "VerySecretPg#2026" not in ok_resp.text

    ds_row = await sqlite_db.get(DataSource, uuid.UUID(payload["id"]))  # type: ignore[attr-defined]
    assert ds_row is not None
    secret_row = await sqlite_db.get(SecretReference, ds_row.secret_ref_id)  # type: ignore[attr-defined]
    assert secret_row is not None
    assert secret_row.ciphertext_blob is not None
    assert b"VerySecretPg#2026" not in secret_row.ciphertext_blob
