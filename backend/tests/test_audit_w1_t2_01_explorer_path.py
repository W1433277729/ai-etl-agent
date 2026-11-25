"""Wave 1 (`T2-01`) 回归测试：本地文件探查路径沙箱、大小限制与首行/低阈值 PII 防护。"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api.v1.datasources import DataSourceContext, get_datasource_context
from app.core.config import Settings, get_settings
from app.core.crypto_canonical import AesGcmEnvelope
from app.core.secret_provider import EncryptedDatabaseSecretProvider
from app.core.security import UserContext, create_access_token
from app.main import create_app
from app.models.datasource import DataSource
from app.models.enums import (
    DataSourceStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.services.metadata_explorer.explorer import (
    ExplorerConfigurationError,
    ExplorerSourceError,
    ReadOnlyMetadataExplorer,
)
from app.services.metadata_explorer.masker import DataMasker
from test_phase2_metadata_masking import InMemoryDataSourceRepository


@pytest.fixture()
def sandbox_env(backend_root: Path) -> Iterator[tuple[Path, Settings]]:
    """在 backend/.pytest-artifacts 下创建隔离的受管根目录。"""
    base = backend_root / ".pytest-artifacts"
    base.mkdir(parents=True, exist_ok=True)
    allowed_root = base / f"t201-sandbox-{uuid.uuid4().hex}"
    allowed_root.mkdir()
    sandbox_settings = Settings(
        app_env="test",
        metadata_file_allowed_root=str(allowed_root),
        metadata_max_file_bytes=2048,
        metadata_sample_limit=10,
    )
    try:
        yield allowed_root, sandbox_settings
    finally:
        shutil.rmtree(allowed_root, ignore_errors=True)


def _file_datasource(
    *,
    tenant_id: uuid.UUID,
    ds_type: DataSourceTypeEnum = DataSourceTypeEnum.CSV,
    host: str = "",
    database_name: str = "",
    extra_params: dict[str, Any] | None = None,
) -> DataSource:
    now = datetime.now(UTC)
    ds = DataSource(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="file_ds",
        ds_type=ds_type,
        environment=EnvironmentEnum.DEV,
        host=host,
        port=1,
        database_name=database_name,
        username="file_reader",
        secret_ref_id=uuid.uuid4(),
        extra_params=extra_params if extra_params is not None else {},
        sensitivity_level=SensitivityLevelEnum.L2_INTERNAL,
        status=DataSourceStatusEnum.ACTIVE,
    )
    ds.created_at = now
    ds.updated_at = now
    return ds


def _make_api_client(
    sandbox_settings: Settings,
    repository: InMemoryDataSourceRepository,
) -> TestClient:
    provider = EncryptedDatabaseSecretProvider(
        envelope=AesGcmEnvelope(key=bytes(range(32))),
        repository=repository.secret_store,
    )
    explorer = ReadOnlyMetadataExplorer(
        masker=DataMasker(),
        settings=sandbox_settings,
        secret_provider=provider,
    )
    context = DataSourceContext(
        repository=repository,
        secret_provider=provider,
        explorer=explorer,
    )
    application = create_app(settings=sandbox_settings)
    application.dependency_overrides[get_settings] = lambda: sandbox_settings
    application.dependency_overrides[get_datasource_context] = lambda: context
    return TestClient(application)


def _auth_headers(
    settings: Settings,
    tenant_id: uuid.UUID,
    role: RoleEnum = RoleEnum.MAKER,
) -> dict[str, str]:
    user = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id,
        username="t201_maker",
        roles={role},
    )
    return {"Authorization": f"Bearer {create_access_token(user, settings=settings)}"}


async def test_explorer_rejects_traversal_external_paths_null_bytes_and_cross_tenant(
    sandbox_env: tuple[Path, Settings],
    backend_root: Path,
) -> None:
    allowed_root, sandbox_settings = sandbox_env
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    tenant_a_dir = allowed_root / str(tenant_a)
    tenant_b_dir = allowed_root / str(tenant_b)
    tenant_a_dir.mkdir(parents=True, exist_ok=True)
    tenant_b_dir.mkdir(parents=True, exist_ok=True)

    valid_csv = tenant_a_dir / "orders.csv"
    valid_csv.write_text("order_id,amount\n1,99.5\n", encoding="utf-8")

    tenant_b_csv = tenant_b_dir / "secret_b.csv"
    tenant_b_csv.write_text("id,secret_note\n1,tenant_b_only\n", encoding="utf-8")

    root_level_csv = allowed_root / "shared.csv"
    root_level_csv.write_text("id,val\n1,root_level\n", encoding="utf-8")

    env_file = backend_root / ".env"
    explorer = ReadOnlyMetadataExplorer(masker=DataMasker(), settings=sandbox_settings)

    # 1) 合法租户内相对路径与租户内绝对路径均放行
    rel_ds = _file_datasource(tenant_id=tenant_a, extra_params={"path": "orders.csv"})
    rel_payload = await explorer.explore_table(rel_ds, tenant_id=tenant_a)
    assert rel_payload.table_name == "orders.csv"
    assert rel_payload.approx_row_count == 1

    abs_ds = _file_datasource(tenant_id=tenant_a, extra_params={"path": str(valid_csv)})
    abs_list = await explorer.explore_datasource(abs_ds, tenant_id=tenant_a)
    assert len(abs_list) == 1
    assert abs_list[0].table_name == "orders.csv"

    # 2) 非法路径全部在读文件前被阻断
    unsafe_paths = [
        str(env_file),
        "../../.env",
        "../../../etc/passwd",
        "/etc/passwd",
        "\\etc\\passwd",
        "C:orders.csv",
        "\\\\127.0.0.1\\c$\\Windows\\win.ini",
        "~/.ssh/id_rsa",
        "file:///etc/passwd",
        "orders.csv\x00.txt",
        f"../{tenant_b}/secret_b.csv",
        str(tenant_b_csv),
        str(root_level_csv),
        ".",
    ]
    for bad_path in unsafe_paths:
        bad_ds = _file_datasource(tenant_id=tenant_a, extra_params={"path": bad_path})
        with pytest.raises(ExplorerConfigurationError):
            await explorer.explore_table(bad_ds, tenant_id=tenant_a)
        with pytest.raises(ExplorerConfigurationError):
            await explorer.explore_datasource(bad_ds, tenant_id=tenant_a)

        probe = await explorer.probe_connection(bad_ds, tenant_id=tenant_a)
        assert probe.reachable is False
        assert probe.readonly_enforced is False
        assert probe.error_message is not None
        assert "FILE_PATH_" in probe.error_message

    # 3) 通过 host / database_name 回退路径构造的穿越同样被拦截
    host_traversal_ds = _file_datasource(
        tenant_id=tenant_a,
        host="..",
        database_name=f"{tenant_b}/secret_b.csv",
        extra_params={},
    )
    with pytest.raises(ExplorerConfigurationError):
        await explorer.explore_table(host_traversal_ds, tenant_id=tenant_a)


async def test_explorer_rejects_symlink_or_junction_escape_outside_tenant_root(
    sandbox_env: tuple[Path, Settings],
) -> None:
    allowed_root, sandbox_settings = sandbox_env
    tenant_a = uuid.uuid4()
    tenant_a_dir = allowed_root / str(tenant_a)
    tenant_a_dir.mkdir(parents=True, exist_ok=True)

    outside_dir = allowed_root.parent / f"t201-outside-{uuid.uuid4().hex}"
    outside_dir.mkdir(parents=True, exist_ok=True)
    outside_secret = outside_dir / "outside.csv"
    outside_secret.write_text("id,token\n1,secret_outside_value\n", encoding="utf-8")

    try:
        explorer = ReadOnlyMetadataExplorer(masker=DataMasker(), settings=sandbox_settings)
        link_file = tenant_a_dir / "escape.csv"
        try:
            link_file.symlink_to(outside_secret)
            escape_rel = "escape.csv"
        except OSError:
            # Windows 未开启 Developer Mode 时使用无特权 NTFS Junction 测试目录逃逸
            import _winapi

            junction_dir = tenant_a_dir / "escape_dir"
            _winapi.CreateJunction(str(outside_dir), str(junction_dir))
            escape_rel = "escape_dir/outside.csv"

        escape_ds = _file_datasource(tenant_id=tenant_a, extra_params={"path": escape_rel})
        with pytest.raises(ExplorerConfigurationError) as exc_info:
            await explorer.explore_table(escape_ds, tenant_id=tenant_a)
        assert "FILE_PATH_OUTSIDE_ALLOWED_ROOT" in str(exc_info.value)

        probe = await explorer.probe_connection(escape_ds, tenant_id=tenant_a)
        assert probe.reachable is False
        assert probe.error_message == "FILE_PATH_OUTSIDE_ALLOWED_ROOT"
    finally:
        if os.name == "nt":
            junction = tenant_a_dir / "escape_dir"
            if junction.exists():
                junction.rmdir()
        shutil.rmtree(outside_dir, ignore_errors=True)


async def test_explorer_enforces_metadata_max_file_bytes(
    sandbox_env: tuple[Path, Settings],
) -> None:
    allowed_root, sandbox_settings = sandbox_env
    tenant_id = uuid.uuid4()
    tenant_dir = allowed_root / str(tenant_id)
    tenant_dir.mkdir(parents=True, exist_ok=True)

    oversized_csv = tenant_dir / "too_big.csv"
    oversized_csv.write_text("id,payload\n" + ("1," + "x" * 100 + "\n") * 30, encoding="utf-8")
    assert oversized_csv.stat().st_size > sandbox_settings.metadata_max_file_bytes

    oversized_json = tenant_dir / "too_big.json"
    oversized_json.write_text(
        json.dumps([{"id": index, "val": "y" * 120} for index in range(30)]),
        encoding="utf-8",
    )
    assert oversized_json.stat().st_size > sandbox_settings.metadata_max_file_bytes

    explorer = ReadOnlyMetadataExplorer(masker=DataMasker(), settings=sandbox_settings)

    for ds_type, filename in (
        (DataSourceTypeEnum.CSV, "too_big.csv"),
        (DataSourceTypeEnum.JSON, "too_big.json"),
    ):
        ds = _file_datasource(
            tenant_id=tenant_id,
            ds_type=ds_type,
            extra_params={"path": filename},
        )
        with pytest.raises(ExplorerSourceError) as exc_info:
            await explorer.explore_table(ds, tenant_id=tenant_id)
        assert "FILE_TOO_LARGE" in str(exc_info.value)

        probe = await explorer.probe_connection(ds, tenant_id=tenant_id)
        assert probe.reachable is False
        assert probe.error_message is not None
        assert "FILE_TOO_LARGE" in probe.error_message


async def test_explorer_masks_csv_headers_and_below_threshold_samples(
    sandbox_env: tuple[Path, Settings],
) -> None:
    allowed_root, sandbox_settings = sandbox_env
    tenant_id = uuid.uuid4()
    tenant_dir = allowed_root / str(tenant_id)
    tenant_dir.mkdir(parents=True, exist_ok=True)

    # 首行即包含明文 PII / 凭据，且数据行中某列仅 1/5 命中 PII（低于 60% 阈值）
    csv_file = tenant_dir / "leaked_header_and_mixed.csv"
    csv_file.write_text(
        "\n".join(
            [
                "13812345678,alice@company.com,110101199003071234,JWT_SECRET=super_secret_token_99,notes",
                "1,normal_a,normal_b,ok,13900001111",
                "2,normal_c,normal_d,ok,regular_note_1",
                "3,normal_e,normal_f,ok,contact bob@example.com",
                "4,normal_g,normal_h,ok,id=11010119900307123X",
                "5,normal_i,normal_j,ok,regular_note_2",
            ]
        ),
        encoding="utf-8",
    )

    explorer = ReadOnlyMetadataExplorer(masker=DataMasker(), settings=sandbox_settings)
    ds = _file_datasource(
        tenant_id=tenant_id,
        ds_type=DataSourceTypeEnum.CSV,
        extra_params={"path": "leaked_header_and_mixed.csv"},
    )
    payload = await explorer.explore_table(ds, tenant_id=tenant_id)
    serialized = payload.model_dump_json()

    for raw_sensitive in (
        "13812345678",
        "alice@company.com",
        "110101199003071234",
        "super_secret_token_99",
        "13900001111",
        "bob@example.com",
        "11010119900307123X",
    ):
        assert raw_sensitive not in serialized

    col_names = [col.name for col in payload.columns]
    assert "138****5678" in col_names
    assert "a***e@company.com" in col_names
    assert "110101********1234" in col_names
    assert "JWT_SECRET=********" in col_names
    assert payload.masked_samples[0]["notes"] == "139****1111"
    assert payload.masked_samples[2]["notes"] == "contact b***b@example.com"
    assert payload.masked_samples[3]["notes"] == "id=110101********123X"


def test_datasources_api_enforces_file_path_sandbox_across_create_update_probe_explore(
    sandbox_env: tuple[Path, Settings],
    backend_root: Path,
) -> None:
    allowed_root, sandbox_settings = sandbox_env
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    tenant_a_dir = allowed_root / str(tenant_a)
    tenant_b_dir = allowed_root / str(tenant_b)
    tenant_a_dir.mkdir(parents=True, exist_ok=True)
    tenant_b_dir.mkdir(parents=True, exist_ok=True)

    good_csv = tenant_a_dir / "customers.csv"
    good_csv.write_text(
        "id,phone,notes\n1,13812345678,normal\n2,13900001111,alice@company.com\n",
        encoding="utf-8",
    )
    other_csv = tenant_b_dir / "other.csv"
    other_csv.write_text("id,val\n1,secret\n", encoding="utf-8")

    repository = InMemoryDataSourceRepository()
    headers_a = _auth_headers(sandbox_settings, tenant_a)

    with _make_api_client(sandbox_settings, repository) as client:
        # 1) 创建接口拒绝穿越、外部路径、空字节与跨租户目录
        for bad_path in (
            str(backend_root / ".env"),
            "../../.env",
            "/etc/passwd",
            "customers.csv\x00.txt",
            str(other_csv),
            f"../{tenant_b}/other.csv",
        ):
            rejected = client.post(
                "/api/v1/datasources",
                json={
                    "name": "evil_csv",
                    "ds_type": "CSV",
                    "environment": "DEV",
                    "host": "local",
                    "port": 1,
                    "database_name": "customers.csv",
                    "username": "reader",
                    "raw_secret": "unused-file-token",
                    "extra_params": {"path": bad_path},
                },
                headers=headers_a,
            )
            assert rejected.status_code == 422, f"{bad_path} should be rejected: {rejected.text}"
        assert len(repository.datasources) == 0

        # 2) 创建合法租户内文件数据源成功
        created = client.post(
            "/api/v1/datasources",
            json={
                "name": "safe_csv",
                "ds_type": "CSV",
                "environment": "DEV",
                "host": "local",
                "port": 1,
                "database_name": "customers.csv",
                "username": "reader",
                "raw_secret": "unused-file-token",
                "extra_params": {"path": "customers.csv"},
            },
            headers=headers_a,
        )
        assert created.status_code == 201, created.text
        ds_id = created.json()["id"]

        # 3) PATCH 更新接口禁止把路径篡改为逃逸路径或跨租户路径，且保持原数据不被篡改
        for bad_path in ("../../.env", str(other_csv), "x\x00y"):
            patch_resp = client.patch(
                f"/api/v1/datasources/{ds_id}",
                json={"extra_params": {"path": bad_path}},
                headers=headers_a,
            )
            assert patch_resp.status_code == 422, patch_resp.text
        assert repository.datasources[uuid.UUID(ds_id)].extra_params == {"path": "customers.csv"}

        # 4) 合法数据源连通性探测与探查成功且无 PII 原文泄露
        probe_resp = client.post(
            f"/api/v1/datasources/{ds_id}/test-connection",
            headers=headers_a,
        )
        assert probe_resp.status_code == 200, probe_resp.text
        assert probe_resp.json()["reachable"] is True

        explore_resp = client.post(
            f"/api/v1/datasources/{ds_id}/explore",
            json={},
            headers=headers_a,
        )
        assert explore_resp.status_code == 200, explore_resp.text
        body_text = explore_resp.text
        assert "13812345678" not in body_text
        assert "13900001111" not in body_text
        assert "alice@company.com" not in body_text

        # 5) 即使库中存有历史遗留外部路径，explore 与 test-connection 也会在读取前拦住
        legacy_ds = _file_datasource(
            tenant_id=tenant_a,
            extra_params={"path": str(backend_root / ".env")},
        )
        repository.datasources[legacy_ds.id] = legacy_ds
        # 为测试替身补齐 secret_reference
        from app.models.datasource import SecretReference
        from app.models.enums import SecretProviderTypeEnum

        legacy_ref = SecretReference(
            id=legacy_ds.secret_ref_id,
            tenant_id=tenant_a,
            secret_uri=f"secret://tenant/{tenant_a}/ref/{legacy_ds.secret_ref_id}",
            provider_type=SecretProviderTypeEnum.LOCAL_AES_GCM,
            key_version=1,
        )
        repository.secret_store.rows[legacy_ref.secret_uri] = legacy_ref

        legacy_probe = client.post(
            f"/api/v1/datasources/{legacy_ds.id}/test-connection",
            headers=headers_a,
        )
        assert legacy_probe.status_code == 200
        assert legacy_probe.json()["reachable"] is False
        assert legacy_probe.json()["error_message"] == "FILE_PATH_OUTSIDE_ALLOWED_ROOT"

        legacy_explore = client.post(
            f"/api/v1/datasources/{legacy_ds.id}/explore",
            json={},
            headers=headers_a,
        )
        assert legacy_explore.status_code == 400
        assert legacy_explore.json()["detail"] == "EXPLORATION_REQUEST_INVALID"
