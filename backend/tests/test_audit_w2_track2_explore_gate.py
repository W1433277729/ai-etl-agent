"""Wave 2 Track 2 安全修复回归测试：T2-02 / T2-03 / T2-04 / T2-05。"""

from __future__ import annotations

import io
import json
import re
import socket
import types
from typing import Any

import httpx
import pytest

from app.core.config import Settings
from app.langgraph_agent.llm_provider import ProfileColumn, ProfileTable
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateIssueCode,
    GateSeverity,
)
from app.langgraph_agent.specialists.repair_specialist import (
    FieldMappingPatchItem,
    SqlRepairPatch,
    apply_sql_repair_patch,
)
from app.models.datasource import DataSource
from app.models.enums import DataSourceTypeEnum, EnvironmentEnum
from app.schemas.datasource import ColumnMeta, MetadataProfilePayload
from app.schemas.etl_plan import (
    EtlPlan,
    FieldMapping,
    QualityContract,
    QualityRule,
    compile_etl_plan_to_seatunnel_hocon,
)
from app.services.metadata_explorer.explorer import (
    MAX_FETCH_TIMEOUT_SECONDS,
    DataSourceTarget,
    ExplorerConfigurationError,
    ExplorerConnectionError,
    ExplorerSourceError,
    ReadOnlyMetadataExplorer,
    _rest_fetch,
    _s3_object_bytes,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_gate_fixture() -> tuple[EtlPlan, QualityContract, str, list[MetadataProfilePayload], MetadataProfilePayload]:
    source_profile = MetadataProfilePayload(
        table_name="src_users",
        columns=[
            ColumnMeta(name="id", data_type="BIGINT", nullable=False, is_primary_key=True),
            ColumnMeta(name="name", data_type="VARCHAR(64)", nullable=False, is_primary_key=False),
        ],
        primary_keys=["id"],
        approx_row_count=10,
        approx_bytes=1024,
        detected_pii_columns=[],
    )
    target_profile = MetadataProfilePayload(
        table_name="ods_users",
        columns=[
            ColumnMeta(name="id", data_type="BIGINT", nullable=False, is_primary_key=True),
            ColumnMeta(name="name", data_type="VARCHAR(64)", nullable=False, is_primary_key=False),
        ],
        primary_keys=["id"],
        approx_row_count=10,
        approx_bytes=1024,
        detected_pii_columns=[],
    )
    plan = EtlPlan(
        source_tables=["src_users"],
        target_table="ods_users",
        shadow_table="ods_users__shadow",
        error_table="ods_users_err",
        write_mode="SHADOW_ATOMIC_SWAP",
        field_mappings=[
            FieldMapping(source_table="src_users", source_column="id", target_column="id"),
            FieldMapping(source_table="src_users", source_column="name", target_column="name"),
        ],
    )
    quality = QualityContract(
        rules=[
            QualityRule(
                rule_id="r_id_not_null",
                column="id",
                sql_predicate="id IS NOT NULL",
                error_code="ERR_ID_NULL",
                description="id must not be null",
            )
        ]
    )
    source_ds = DataSource(
        name="src_mysql",
        ds_type=DataSourceTypeEnum.MYSQL,
        host="mysql.internal",
        port=3306,
        database_name="app_db",
        username="etl_reader",
        environment=EnvironmentEnum.DEV,
    )
    target_ds = DataSource(
        name="tgt_pg",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        host="pg.internal",
        port=5432,
        database_name="dw",
        username="etl_writer",
        environment=EnvironmentEnum.DEV,
    )
    hocon = compile_etl_plan_to_seatunnel_hocon(plan, quality, source_ds, target_ds)
    return plan, quality, hocon, [source_profile], target_profile


def _fake_public_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]


# ---------------------------------------------------------------------------
# T2-03: REST / S3 SSRF & DoS 防护
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_t2_03_rest_rejects_disallowed_schemes() -> None:
    for bad_host in ("file:///etc/passwd", "ftp://example.com/data.json", "gopher://example.com:70/1"):
        target = DataSourceTarget(ds_type=DataSourceTypeEnum.REST_API, host=bad_host)
        with pytest.raises(ExplorerConfigurationError, match="REMOTE_SCHEME_NOT_ALLOWED"):
            await _rest_fetch(target, "")

    target_scheme = DataSourceTarget(
        ds_type=DataSourceTypeEnum.REST_API,
        host="example.com",
        extra_params={"scheme": "file"},
    )
    with pytest.raises(ExplorerConfigurationError, match="REMOTE_SCHEME_NOT_ALLOWED"):
        await _rest_fetch(target_scheme, "")


@pytest.mark.asyncio
async def test_t2_03_rest_blocks_ssrf_ips_and_dns_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    for blocked_ip in (
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "[::1]",
        "[::ffff:169.254.169.254]",
    ):
        target = DataSourceTarget(ds_type=DataSourceTypeEnum.REST_API, host=f"http://{blocked_ip}/latest/meta-data")
        with pytest.raises(ExplorerConfigurationError, match="SSRF_BLOCKED_ADDRESS"):
            await _rest_fetch(target, "")

    def fake_private_dns(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_private_dns)
    target_dns = DataSourceTarget(ds_type=DataSourceTypeEnum.REST_API, host="https://internal.example.com/api")
    with pytest.raises(ExplorerConfigurationError, match="SSRF_BLOCKED_ADDRESS"):
        await _rest_fetch(target_dns, "")


@pytest.mark.asyncio
async def test_t2_03_rest_disables_redirects_and_clamps_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_public_getaddrinfo)
    captured_kwargs: dict[str, Any] = {}

    class _FakeStreamResponse:
        status_code = 302
        headers = {"location": "http://169.254.169.254/latest"}
        encoding = "utf-8"

        async def __aenter__(self) -> _FakeStreamResponse:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        async def aiter_bytes(self):  # type: ignore[no-untyped-def]
            if False:
                yield b""

    class _FakeAsyncClient:
        def __init__(self, **kwargs: Any) -> None:
            captured_kwargs.update(kwargs)

        async def __aenter__(self) -> _FakeAsyncClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        def stream(self, method: str, url: str, headers: Any = None) -> _FakeStreamResponse:
            return _FakeStreamResponse()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)
    target = DataSourceTarget(
        ds_type=DataSourceTypeEnum.REST_API,
        host="https://api.example.com/v1/users",
        extra_params={"timeout_seconds": 999.0},
    )
    with pytest.raises(ExplorerConnectionError, match="REST_REDIRECT_BLOCKED"):
        await _rest_fetch(target, "", max_timeout_seconds=12.0)

    assert captured_kwargs["follow_redirects"] is False
    assert captured_kwargs["timeout"] <= 12.0
    assert captured_kwargs["timeout"] <= MAX_FETCH_TIMEOUT_SECONDS


@pytest.mark.asyncio
async def test_t2_03_rest_enforces_max_file_bytes_streaming(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_public_getaddrinfo)

    class _LargeStreamResponse:
        status_code = 200
        headers: dict[str, str] = {}
        encoding = "utf-8"

        async def __aenter__(self) -> _LargeStreamResponse:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        async def aiter_bytes(self):  # type: ignore[no-untyped-def]
            yield b'[{"a": "'
            yield b"x" * 2048
            yield b'"}]'

    class _FakeAsyncClient:
        def __init__(self, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeAsyncClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        def stream(self, method: str, url: str, headers: Any = None) -> _LargeStreamResponse:
            return _LargeStreamResponse()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)
    target = DataSourceTarget(ds_type=DataSourceTypeEnum.REST_API, host="https://api.example.com/items")
    with pytest.raises(ExplorerSourceError, match="REST_RESPONSE_TOO_LARGE"):
        await _rest_fetch(target, "", max_file_bytes=1024)


def test_t2_03_s3_blocks_ssrf_endpoint_and_oversized_body(monkeypatch: pytest.MonkeyPatch) -> None:
    bad_s3 = DataSourceTarget(
        ds_type=DataSourceTypeEnum.S3,
        database_name="my-bucket",
        extra_params={"endpoint_url": "http://169.254.169.254/"},
    )
    with pytest.raises(ExplorerConfigurationError, match="SSRF_BLOCKED_ADDRESS"):
        _s3_object_bytes(bad_s3, "secret", "data.json")

    bad_scheme_s3 = DataSourceTarget(
        ds_type=DataSourceTypeEnum.S3,
        database_name="my-bucket",
        extra_params={"endpoint_url": "file:///var/run"},
    )
    with pytest.raises(ExplorerConfigurationError, match="REMOTE_SCHEME_NOT_ALLOWED"):
        _s3_object_bytes(bad_scheme_s3, "secret", "data.json")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_public_getaddrinfo)

    class _FakeS3Client:
        def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
            return {"ContentLength": 4096, "Body": io.BytesIO(b"x" * 4096)}

    fake_boto3 = types.SimpleNamespace(client=lambda *a, **kw: _FakeS3Client())
    monkeypatch.setitem(__import__("sys").modules, "boto3", fake_boto3)

    ok_s3 = DataSourceTarget(
        ds_type=DataSourceTypeEnum.S3,
        database_name="my-bucket",
        extra_params={"endpoint_url": "https://s3.example.com"},
    )
    with pytest.raises(ExplorerSourceError, match="S3_OBJECT_TOO_LARGE"):
        _s3_object_bytes(ok_s3, "secret", "data.json", max_file_bytes=1024)

    class _FakeS3StreamOnlyClient:
        def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
            return {"Body": io.BytesIO(b"y" * 2048)}

    fake_boto3_2 = types.SimpleNamespace(client=lambda *a, **kw: _FakeS3StreamOnlyClient())
    monkeypatch.setitem(__import__("sys").modules, "boto3", fake_boto3_2)
    with pytest.raises(ExplorerSourceError, match="S3_OBJECT_TOO_LARGE"):
        _s3_object_bytes(ok_s3, "secret", "data.json", max_file_bytes=1024)


@pytest.mark.asyncio
async def test_t2_03_explorer_clamps_timeout_above_15s() -> None:
    settings = Settings(metadata_fetch_timeout_seconds=30.0, metadata_max_file_bytes=2048)
    explorer = ReadOnlyMetadataExplorer(settings=settings)
    assert explorer.fetch_timeout_seconds == 15.0
    assert explorer.max_file_bytes == 2048


# ---------------------------------------------------------------------------
# T2-02: deterministic_gate 补检 HOCON source 块 SQL
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("bad_sql", "expected_code"),
    [
        ("DROP TABLE src_users", GateIssueCode.ERR_P0_DANGEROUS_SQL),
        ("DELETE FROM src_users WHERE id = 1", GateIssueCode.ERR_P0_DANGEROUS_SQL),
        ("UPDATE src_users SET name = 'x'", GateIssueCode.ERR_P0_DANGEROUS_SQL),
        ("INSERT INTO src_users VALUES (1, 'x')", GateIssueCode.ERR_P0_DANGEROUS_SQL),
        ("SELECT id, name FROM src_users; DROP TABLE src_users", GateIssueCode.ERR_P0_MULTI_STATEMENT),
    ],
)
def test_t2_02_gate_blocks_dangerous_sql_in_source_block(
    bad_sql: str,
    expected_code: GateIssueCode,
) -> None:
    plan, quality, hocon, src_profiles, tgt_profile = _make_gate_fixture()
    injected_hocon, count = re.subn(
        r'query\s*=\s*"""[\s\S]*?"""',
        f'query = "{bad_sql}"',
        hocon,
        count=1,
    )
    assert count == 1
    assert bad_sql in injected_hocon
    gate = DeterministicStaticGate()
    result = gate.validate(
        etl_plan=plan,
        hocon_text=injected_hocon,
        source_profiles=src_profiles,
        target_profile=tgt_profile,
        quality_contract=quality,
    )
    assert not result.passed
    assert result.p0_blocked
    assert any(
        issue.code == expected_code and issue.severity == GateSeverity.P0_BLOCKED
        and issue.location.startswith("source.")
        for issue in result.errors
    )


# ---------------------------------------------------------------------------
# T2-04: repair_specialist 禁止 DELETE+UPSERT 抹除 PII 脱敏
# ---------------------------------------------------------------------------
def test_t2_04_repair_patch_prevents_pii_downgrade_via_delete_upsert() -> None:
    plan_dict: dict[str, Any] = {
        "source_tables": ["src_users"],
        "target_table": "ods_users",
        "shadow_table": "ods_users__shadow",
        "error_table": "ods_users_err",
        "write_mode": "SHADOW_ATOMIC_SWAP",
        "field_mappings": [
            {
                "source_table": "src_users",
                "source_column": "id",
                "target_column": "id",
                "pii_transform": "NONE",
                "json_value_kind": "NUMBER",
            },
            {
                "source_table": "src_users",
                "source_column": "phone",
                "target_column": "phone",
                "pii_transform": "MASK_PHONE",
                "json_value_kind": "STRING",
            },
        ],
    }
    quality_dict: dict[str, Any] = {"rules": []}
    source_profiles = [
        ProfileTable(
            table_name="src_users",
            columns=(
                ProfileColumn(name="id", data_type="BIGINT", is_primary_key=True),
                ProfileColumn(name="phone", data_type="VARCHAR(20)"),
                ProfileColumn(name="id_card", data_type="VARCHAR(32)"),
            ),
            primary_keys=("id",),
            pii_columns={"phone": "PHONE", "id_card": "ID_CARD"},
        )
    ]
    target_profile = ProfileTable(
        table_name="ods_users",
        columns=(
            ProfileColumn(name="id", data_type="BIGINT", is_primary_key=True),
            ProfileColumn(name="phone", data_type="VARCHAR(20)"),
            ProfileColumn(name="user_id_card", data_type="VARCHAR(32)"),
        ),
        primary_keys=("id",),
        pii_columns={},
    )
    patch = SqlRepairPatch(
        field_mappings_patch=[
            FieldMappingPatchItem(action="DELETE", target_column="phone"),
            FieldMappingPatchItem(
                action="UPSERT",
                target_column="phone",
                source_table="src_users",
                source_column="phone",
            ),
            FieldMappingPatchItem(
                action="UPSERT",
                target_column="user_id_card",
                source_table="src_users",
                source_column="id_card",
            ),
        ],
        rationale_zh="重建 phone 映射并新增 user_id_card 映射",
    )
    patched_plan, _patched_quality, _changes = apply_sql_repair_patch(
        plan_dict,
        quality_dict,
        patch,
        source_profiles=source_profiles,
        target_profile=target_profile,
    )
    by_target = {m["target_column"]: m for m in patched_plan["field_mappings"]}
    assert by_target["phone"]["pii_transform"] == "MASK_PHONE"
    assert by_target["user_id_card"]["pii_transform"] == "MASK_ID_CARD"


# ---------------------------------------------------------------------------
# T2-05: deterministic_gate ConfigTree 递归全键名凭据扫描
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "credential_line",
    [
        'password: "plain_password"',
        '"password" = "plain_password"',
        'user = "etl", password: "plain_password"',
        'api_key: "sk-live-12345"',
        '"ACCESS_KEY" = "AKIA123456"',
        'auth_token = "tok-plain-999"',
        'nested { client_secret = "sec-plain" }',
        'passwd: "pw-plain"',
    ],
)
def test_t2_05_gate_blocks_plaintext_credentials_in_config_tree(credential_line: str) -> None:
    plan, quality, hocon, src_profiles, tgt_profile = _make_gate_fixture()
    # Replace the managed source password line with the bypass attempt
    modified_hocon, count = re.subn(
        r'password\s*=\s*"?\$\{SECRET_SOURCE_PASSWORD\}"?',
        credential_line,
        hocon,
        count=1,
    )
    assert count == 1
    assert modified_hocon != hocon
    gate = DeterministicStaticGate()
    result = gate.validate(
        etl_plan=plan,
        hocon_text=modified_hocon,
        source_profiles=src_profiles,
        target_profile=tgt_profile,
        quality_contract=quality,
    )
    assert not result.passed
    assert result.p0_blocked
    assert any(
        issue.code == GateIssueCode.ERR_PLAINTEXT_CREDENTIAL
        and issue.severity == GateSeverity.P0_BLOCKED
        for issue in result.errors
    )


def test_t2_05_gate_allows_managed_secret_placeholders_with_colon_syntax() -> None:
    plan, quality, hocon, src_profiles, tgt_profile = _make_gate_fixture()
    modified_hocon, count = re.subn(
        r'password\s*=\s*"?\$\{SECRET_SOURCE_PASSWORD\}"?',
        'password: "${SECRET_SOURCE_PASSWORD}"\n    api_key: "${secret://vault/api_key}"',
        hocon,
        count=1,
    )
    assert count == 1
    gate = DeterministicStaticGate()
    result = gate.validate(
        etl_plan=plan,
        hocon_text=modified_hocon,
        source_profiles=src_profiles,
        target_profile=tgt_profile,
        quality_contract=quality,
    )
    assert result.passed, [e.model_dump() for e in result.errors]
