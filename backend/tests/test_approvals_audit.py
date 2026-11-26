"""PDP 风险评级（含 T3-09）、轻量审批流（禁止自批 DB + 服务层双重校验）与只追加审计日志测试。"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings
from app.core.security import get_demo_persona
from app.harness.pdp import POLICY_DECISION_POINT
from app.models.datasource import DataSource, MetadataProfile, SecretReference
from app.models.enums import (
    ApprovalStatusEnum,
    DataSourceTypeEnum,
    EnvironmentEnum,
    GateStatusEnum,
    PipelineStatusEnum,
    RiskLevelEnum,
    SecretProviderTypeEnum,
    SensitivityLevelEnum,
)
from app.models.harness import PipelineApproval
from app.models.pipeline import Pipeline, PipelineVersion
from app.schemas.etl_plan import RuntimeSupervisionContract
from conftest import auth_headers_for


def _pdp_version(
    *,
    gate_status: GateStatusEnum = GateStatusEnum.PASSED,
    hocon: str = "env {}\nsource {}\ntransform {}\nsink {}",
    max_read_rows: int = 1000,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(),
        version_sha256="a" * 64,
        gate_status=gate_status,
        hocon_content=hocon,
        etl_plan_json={"source_tables": ["orders"], "field_mappings": []},
        supervision_contract_json={"max_read_rows": max_read_rows},
    )


def _pdp_ds(
    tenant_id: uuid.UUID,
    *,
    env: EnvironmentEnum = EnvironmentEnum.DEV,
    sensitivity: SensitivityLevelEnum = SensitivityLevelEnum.L2_INTERNAL,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        environment=env,
        sensitivity_level=sensitivity,
    )


# ---------------------------------------------------------------------------
# 1. PDP 风险评级矩阵（含 T3-09 未知行数禁止降为 P1_LOW）
# ---------------------------------------------------------------------------
def test_pdp_risk_matrix_and_t3_09_unknown_rows_guard() -> None:
    tenant_id = uuid.uuid4()
    other_tenant = uuid.uuid4()

    # 1) P0: 门禁未 PASSED / 破坏性 SQL / 跨租户
    ver_failed = _pdp_version(gate_status=GateStatusEnum.FAILED)
    d_failed = POLICY_DECISION_POINT.evaluate(
        ver_failed,
        _pdp_ds(tenant_id),
        _pdp_ds(tenant_id),
        [SimpleNamespace(table_name="orders", approx_row_count=10, pii_columns=[])],
        expected_tenant_id=tenant_id,
    )
    assert d_failed.blocked is True
    assert d_failed.risk_level is RiskLevelEnum.P0_BLOCKED

    ver_drop = _pdp_version(hocon="transform { Sql { query = \"DROP TABLE orders\" } }")
    d_drop = POLICY_DECISION_POINT.evaluate(
        ver_drop, _pdp_ds(tenant_id), _pdp_ds(tenant_id), expected_tenant_id=tenant_id
    )
    assert d_drop.blocked is True and d_drop.risk_level is RiskLevelEnum.P0_BLOCKED

    d_cross = POLICY_DECISION_POINT.evaluate(
        _pdp_version(),
        _pdp_ds(tenant_id),
        _pdp_ds(other_tenant),
        expected_tenant_id=tenant_id,
    )
    assert d_cross.blocked is True and d_cross.risk_level is RiskLevelEnum.P0_BLOCKED

    # 2) P3: PROD + L3/L4 或 > 100,000 行 -> 双人审批
    d_p3 = POLICY_DECISION_POINT.evaluate(
        _pdp_version(),
        _pdp_ds(
            tenant_id, env=EnvironmentEnum.PROD, sensitivity=SensitivityLevelEnum.L3_CONFIDENTIAL
        ),
        _pdp_ds(
            tenant_id, env=EnvironmentEnum.PROD, sensitivity=SensitivityLevelEnum.L3_CONFIDENTIAL
        ),
        [SimpleNamespace(table_name="orders", approx_row_count=500, pii_columns=[])],
        expected_tenant_id=tenant_id,
    )
    assert d_p3.blocked is False
    assert d_p3.risk_level is RiskLevelEnum.P3_HIGH
    assert d_p3.required_approvals == 2

    # 3) T3-09: DEV 环境但预估行数未知（approx_row_count=None 且无正数上限）-> 保守判 P2_MEDIUM
    ver_unknown_rows = _pdp_version(max_read_rows=0)
    d_t309 = POLICY_DECISION_POINT.evaluate(
        ver_unknown_rows,
        _pdp_ds(tenant_id, env=EnvironmentEnum.DEV, sensitivity=SensitivityLevelEnum.L1_PUBLIC),
        _pdp_ds(tenant_id, env=EnvironmentEnum.DEV, sensitivity=SensitivityLevelEnum.L1_PUBLIC),
        [SimpleNamespace(table_name="orders", approx_row_count=None, pii_columns=[])],
        expected_tenant_id=tenant_id,
    )
    assert d_t309.risk_level is RiskLevelEnum.P2_MEDIUM

    # 4) P1_LOW: 仅限 DEV + 无 PII + L1/L2 + 已知预估行数 < 10,000
    d_p1 = POLICY_DECISION_POINT.evaluate(
        _pdp_version(),
        _pdp_ds(tenant_id, env=EnvironmentEnum.DEV, sensitivity=SensitivityLevelEnum.L2_INTERNAL),
        _pdp_ds(tenant_id, env=EnvironmentEnum.DEV, sensitivity=SensitivityLevelEnum.L2_INTERNAL),
        [SimpleNamespace(table_name="orders", approx_row_count=200, pii_columns=[])],
        expected_tenant_id=tenant_id,
    )
    assert d_p1.risk_level is RiskLevelEnum.P1_LOW
    assert d_p1.required_approvals == 1


# ---------------------------------------------------------------------------
# 2. 审批流 + 禁止自批（服务层与 DB CheckConstraint 双重校验）+ audit_logs
# ---------------------------------------------------------------------------
async def _seed_version_for_approval(
    sqlite_db: object,
    *,
    env: EnvironmentEnum = EnvironmentEnum.PROD,
    sensitivity: SensitivityLevelEnum = SensitivityLevelEnum.L3_CONFIDENTIAL,
) -> tuple[PipelineVersion, Pipeline]:
    dev = get_demo_persona("dev_alice")
    assert dev is not None
    tenant_id = dev.user.tenant_id

    sec = SecretReference(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        secret_uri=f"secret://tenant/{tenant_id}/ref/{uuid.uuid4()}",
        provider_type=SecretProviderTypeEnum.LOCAL_AES_GCM,
        ciphertext_blob=b"ct",
        nonce=b"123456789012",
    )
    sqlite_db.add(sec)  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    src = DataSource(
        tenant_id=tenant_id,
        name=f"src-{uuid.uuid4().hex[:6]}",
        ds_type=DataSourceTypeEnum.MYSQL,
        environment=env,
        host="127.0.0.1",
        port=3306,
        database_name="shop",
        username="r",
        secret_ref_id=sec.id,
        sensitivity_level=sensitivity,
    )
    tgt = DataSource(
        tenant_id=tenant_id,
        name=f"tgt-{uuid.uuid4().hex[:6]}",
        ds_type=DataSourceTypeEnum.POSTGRESQL,
        environment=env,
        host="127.0.0.1",
        port=5433,
        database_name="dw",
        username="w",
        secret_ref_id=sec.id,
        sensitivity_level=sensitivity,
    )
    sqlite_db.add_all([src, tgt])  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    sqlite_db.add(  # type: ignore[attr-defined]
        MetadataProfile(
            datasource_id=src.id,
            table_name="orders",
            schema_snapshot={"columns": [{"name": "id", "data_type": "bigint"}]},
            approx_row_count=500,
            masked_samples=[],
            pii_columns=[],
        )
    )
    pipe = Pipeline(
        tenant_id=tenant_id,
        name="prod-orders-pipe",
        source_ds_id=src.id,
        target_ds_id=tgt.id,
        created_by=dev.user.user_id,
        status=PipelineStatusEnum.VERSION_FROZEN,
    )
    sqlite_db.add(pipe)  # type: ignore[attr-defined]
    await sqlite_db.flush()  # type: ignore[attr-defined]

    ver = PipelineVersion(
        pipeline_id=pipe.id,
        version_no=1,
        version_sha256=uuid.uuid4().hex * 2,
        etl_plan_json={"source_tables": ["orders"], "field_mappings": []},
        hocon_content='env { job.mode = "BATCH" }',
        quality_contract_json={"rules": []},
        supervision_contract_json=RuntimeSupervisionContract(
            max_read_rows=1000, max_write_bytes=1_000_000, max_execution_seconds=60
        ).model_dump(mode="json"),
        schema_mapping_json={},
        gate_status=GateStatusEnum.PASSED,
        gate_report_json={},
        created_by=dev.user.user_id,
    )
    sqlite_db.add(ver)  # type: ignore[attr-defined]
    await sqlite_db.commit()  # type: ignore[attr-defined]
    return ver, pipe


async def test_approvals_dual_approval_sod_and_audit_logs(
    async_client: httpx.AsyncClient,
    sqlite_db: object,
    settings: Settings,
) -> None:
    dev = get_demo_persona("dev_alice")
    bob = get_demo_persona("approver_bob")
    charlie = get_demo_persona("approver_charlie")
    admin = get_demo_persona("admin_dave")
    assert dev and bob and charlie and admin

    version, _pipe = await _seed_version_for_approval(
        sqlite_db, env=EnvironmentEnum.PROD, sensitivity=SensitivityLevelEnum.L3_CONFIDENTIAL
    )

    # 1) DEVELOPER 提交审批 -> P3_HIGH (required_approvals=2)
    submit_resp = await async_client.post(
        "/api/v1/approvals",
        headers=auth_headers_for(dev.user, settings),
        json={"pipeline_version_id": str(version.id), "comment": "发布生产订单同步"},
    )
    assert submit_resp.status_code == 201
    approval_body = submit_resp.json()
    approval_id = approval_body["id"]
    assert approval_body["risk_level"] == "P3_HIGH"
    assert approval_body["required_approvals"] == 2
    assert approval_body["status"] == "PENDING"

    # 重复提交挂起审批 -> 409
    dup_resp = await async_client.post(
        "/api/v1/approvals",
        headers=auth_headers_for(dev.user, settings),
        json={"pipeline_version_id": str(version.id)},
    )
    assert dup_resp.status_code == 409

    # 2) 服务层禁止自批与无权审批（若发起人持有 ADMIN 仍不得自批）
    assert (
        await async_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=auth_headers_for(dev.user, settings),
            json={"decision": "APPROVED"},
        )
    ).status_code == 403

    # 3) 第一位批准 -> PARTIALLY_APPROVED；同人二次批准 -> 403 SOD_VIOLATION_DUAL_SLOT...
    first_decide = await async_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=auth_headers_for(bob.user, settings),
        json={"decision": "APPROVED", "comment": "数据侧通过"},
    )
    assert first_decide.status_code == 200
    assert first_decide.json()["status"] == "PARTIALLY_APPROVED"

    same_person = await async_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=auth_headers_for(bob.user, settings),
        json={"decision": "APPROVED"},
    )
    assert same_person.status_code == 403
    assert same_person.json()["detail"] == "SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN"

    # 4) 第二位独立审批人批准 -> APPROVED
    second_decide = await async_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=auth_headers_for(charlie.user, settings),
        json={"decision": "APPROVED", "comment": "安全侧通过"},
    )
    assert second_decide.status_code == 200
    assert second_decide.json()["status"] == "APPROVED"

    # 已终态不可再决策 -> 409
    closed_resp = await async_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=auth_headers_for(admin.user, settings),
        json={"decision": "REJECTED"},
    )
    assert closed_resp.status_code == 409
    assert closed_resp.json()["detail"] == "APPROVAL_ALREADY_CLOSED"

    # 5) 审计日志记录完整
    logs_resp = await async_client.get(
        "/api/v1/audit-logs",
        headers=auth_headers_for(admin.user, settings),
    )
    assert logs_resp.status_code == 200
    actions = {item["action"] for item in logs_resp.json()["items"]}
    assert "APPROVAL_SUBMITTED" in actions
    assert "APPROVAL_PARTIALLY_APPROVED" in actions
    assert "APPROVAL_APPROVED" in actions


async def test_db_check_constraint_forbids_self_approval(sqlite_db: object) -> None:
    """数据库层 CHECK 约束强制禁止自批与双槽同人。"""
    dev = get_demo_persona("dev_alice")
    bob = get_demo_persona("approver_bob")
    assert dev and bob

    version, pipe = await _seed_version_for_approval(sqlite_db, env=EnvironmentEnum.DEV)

    # 1) approver_id == requester_id 被 DB CheckConstraint 拦截
    self_row = PipelineApproval(
        tenant_id=dev.user.tenant_id,
        project_id=pipe.project_id,
        pipeline_version_id=version.id,
        requester_id=dev.user.user_id,
        approver_id=dev.user.user_id,
        risk_level=RiskLevelEnum.P1_LOW,
        version_fingerprint="fp-" + uuid.uuid4().hex,
        required_approvals=1,
        status=ApprovalStatusEnum.APPROVED,
        expires_at=datetime.now(UTC) + timedelta(hours=24),
    )
    sqlite_db.add(self_row)  # type: ignore[attr-defined]
    with pytest.raises(IntegrityError):
        await sqlite_db.flush()  # type: ignore[attr-defined]
    await sqlite_db.rollback()  # type: ignore[attr-defined]

    # 2) second_approver_id == approver_id 被 DB CheckConstraint 拦截
    dup_slot_row = PipelineApproval(
        tenant_id=dev.user.tenant_id,
        project_id=pipe.project_id,
        pipeline_version_id=version.id,
        requester_id=dev.user.user_id,
        approver_id=bob.user.user_id,
        second_approver_id=bob.user.user_id,
        risk_level=RiskLevelEnum.P3_HIGH,
        version_fingerprint="fp-" + uuid.uuid4().hex,
        required_approvals=2,
        status=ApprovalStatusEnum.APPROVED,
        expires_at=datetime.now(UTC) + timedelta(hours=24),
    )
    sqlite_db.add(dup_slot_row)  # type: ignore[attr-defined]
    with pytest.raises(IntegrityError):
        await sqlite_db.flush()  # type: ignore[attr-defined]
    await sqlite_db.rollback()  # type: ignore[attr-defined]
