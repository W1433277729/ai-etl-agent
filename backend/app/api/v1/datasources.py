"""数据源与元数据资产管理 API。

端点（全部强制租户隔离与 RBAC）：

- ``POST   /api/v1/datasources``                          : 创建数据源并加密保存凭据（MAKER）
- ``GET    /api/v1/datasources``                          : 列表查询，不含任何明文凭据
- ``POST   /api/v1/datasources/{ds_id}/test-connection``  : 只读连通性探测（MAKER / OPERATOR）
- ``POST   /api/v1/datasources/{ds_id}/explore``          : 触发单表 / 多表 / 全库只读探查（MAKER）
- ``GET    /api/v1/datasources/{ds_id}/profiles``         : 查询已探查的脱敏元数据快照

安全约定（Agent.md 红线第 2 条）：

1. 请求侧只接收一次性 ``raw_secret``，响应侧永不出现密码 / 密文 / nonce；
2. 写库与凭据加密共享同一个 ``AsyncSession``，``commit`` 在路由层统一执行；
3. 探查返回的样本在 ``ReadOnlyMetadataExplorer`` 内部已完成 PII 脱敏；
4. 审计事件只记录租户、操作人、数据源 id 与表名，绝不记录凭据或明文样本。
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.projects import get_current_project_id
from app.core.secret_provider import (
    BaseSecretProvider,
    SecretProviderError,
    SqlAlchemySecretReferenceRepository,
    create_secret_provider,
)
from app.core.security import UserContext, get_current_user, require_roles
from app.models.datasource import DataSource, MetadataProfile, SecretReference
from app.models.enums import (
    DataSourceStatusEnum,
    RoleEnum,
    SensitivityLevelEnum,
)
from app.schemas.datasource import (
    ConnectionTestResponse,
    DataSourceCreateRequest,
    DataSourceListResponse,
    DataSourceResponse,
    DataSourceUpdateRequest,
    MetadataProfilePayload,
    MetadataProfileResponse,
)
from app.services.metadata_explorer.explorer import (
    DataSourceTarget,
    ExplorerConfigurationError,
    ExplorerConnectionError,
    ExplorerDependencyError,
    ExplorerSourceError,
    ExplorerTableNotFoundError,
    ExplorerUnsupportedSourceError,
    ReadOnlyMetadataExplorer,
    resolve_managed_file_path,
)
from app.services.metadata_explorer.masker import DataMasker

__all__ = [
    "DataSourceContext",
    "DataSourceExploreRequest",
    "DataSourceRepository",
    "SqlAlchemyDataSourceRepository",
    "get_datasource_context",
    "get_datasource_repository",
    "router",
]

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("etl_agent.audit")

router = APIRouter(prefix="/api/v1/datasources", tags=["datasources"])

_SENSITIVITY_ORDER: Final[dict[SensitivityLevelEnum, int]] = {
    SensitivityLevelEnum.L1_PUBLIC: 1,
    SensitivityLevelEnum.L2_INTERNAL: 2,
    SensitivityLevelEnum.L3_CONFIDENTIAL: 3,
    SensitivityLevelEnum.L4_RESTRICTED: 4,
}

#: ``extra_params`` 中禁止出现的凭据字段名（大小写不敏感，含嵌套结构）。
_FORBIDDEN_EXTRA_PARAM_KEYS: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "raw_secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "private_key",
        "secret_key",
        "ciphertext",
        "nonce",
    }
)


# ---------------------------------------------------------------------------
# 请求模型（仅本模块使用，避免污染通用 schemas）
# ---------------------------------------------------------------------------
class DataSourceExploreRequest(BaseModel):
    """探查请求：指定单表、指定多表或留空表示全库探查。"""

    model_config = ConfigDict(extra="forbid")

    table_name: str | None = Field(default=None, min_length=1, max_length=255)
    table_names: list[str] | None = Field(default=None, min_length=1, max_length=100)

    @model_validator(mode="after")
    def _reject_ambiguous_scope(self) -> DataSourceExploreRequest:
        if self.table_name and self.table_names:
            raise ValueError("table_name 与 table_names 只能提供其一")
        if self.table_names is not None:
            cleaned = [name.strip() for name in self.table_names]
            if any(not name for name in cleaned):
                raise ValueError("table_names 不得包含空字符串")
            if len(set(cleaned)) != len(cleaned):
                raise ValueError("table_names 不得重复")
        return self


# ---------------------------------------------------------------------------
# 数据访问端口：生产实现绑定 AsyncSession，测试可注入内存实现
# ---------------------------------------------------------------------------
class DataSourceRepository(Protocol):
    """数据源 / 元数据快照的读写端口。"""

    @property
    def secret_store(self) -> Any:
        """与当前工作单元共享事务的凭据仓库。"""
        ...

    async def create(self, datasource: DataSource) -> DataSource:
        """持久化新的数据源并补齐主键与时间戳。"""
        ...

    async def delete(self, datasource: DataSource) -> None:
        secret_ref_id = datasource.secret_ref_id
        await self._session.delete(datasource)
        await self._session.flush()
        if secret_ref_id is not None:
            reference = await self._session.get(SecretReference, secret_ref_id)
            if reference is not None:
                await self._session.delete(reference)

    async def list_with_secret_uri(
        self,
        tenant_id: uuid.UUID,
    ) -> list[tuple[DataSource, str]]:
        """列出本租户数据源及其 ``secret_uri``（绝不返回密文）。"""
        ...

    async def get_with_secret_uri(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
    ) -> tuple[DataSource, str] | None:
        """按租户查询单个数据源及其 ``secret_uri``。"""
        ...

    async def list_profiles(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
    ) -> list[MetadataProfile]:
        """列出某数据源已探查的元数据快照。"""
        ...

    async def upsert_profiles(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
        records: Sequence[dict[str, Any]],
    ) -> list[MetadataProfile]:
        """按 ``table_name`` 新增或更新元数据快照。"""
        ...

    async def update_sensitivity(
        self,
        datasource: DataSource,
        sensitivity_level: SensitivityLevelEnum,
    ) -> None:
        """回写数据源整表敏感分级。"""
        ...

    async def commit(self) -> None:
        """提交当前工作单元。"""
        ...

    async def rollback(self) -> None:
        """回滚当前工作单元。"""
        ...


class SqlAlchemyDataSourceRepository:
    """基于 ``AsyncSession`` 的生产实现；事务由路由层统一提交。"""

    def __init__(self, session: AsyncSession) -> None:
        if session is None:
            raise ValueError("DataSourceRepository 需要有效的 AsyncSession")
        self._session = session

    @property
    def secret_store(self) -> SqlAlchemySecretReferenceRepository:
        return SqlAlchemySecretReferenceRepository(self._session)

    async def create(self, datasource: DataSource) -> DataSource:
        now = datetime.now(UTC)
        if datasource.id is None:
            datasource.id = uuid.uuid4()
        datasource.created_at = now
        datasource.updated_at = now
        self._session.add(datasource)
        await self._session.flush()
        return datasource

    async def delete(self, datasource: DataSource) -> None:
        secret_ref_id = datasource.secret_ref_id
        await self._session.delete(datasource)
        await self._session.flush()
        if secret_ref_id is not None:
            reference = await self._session.get(SecretReference, secret_ref_id)
            if reference is not None:
                await self._session.delete(reference)

    async def list_with_secret_uri(
        self,
        tenant_id: uuid.UUID,
    ) -> list[tuple[DataSource, str]]:
        statement = (
            select(DataSource, SecretReference.secret_uri)
            .join(SecretReference, DataSource.secret_ref_id == SecretReference.id)
            .where(DataSource.tenant_id == tenant_id)
            .order_by(DataSource.created_at.desc(), DataSource.name.asc())
        )
        rows = (await self._session.execute(statement)).all()
        return [(row[0], row[1]) for row in rows]

    async def get_with_secret_uri(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
    ) -> tuple[DataSource, str] | None:
        statement = (
            select(DataSource, SecretReference.secret_uri)
            .join(SecretReference, DataSource.secret_ref_id == SecretReference.id)
            .where(
                DataSource.tenant_id == tenant_id,
                DataSource.id == datasource_id,
            )
        )
        row = (await self._session.execute(statement)).first()
        if row is None:
            return None
        return row[0], row[1]

    async def list_profiles(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
    ) -> list[MetadataProfile]:
        statement = (
            select(MetadataProfile)
            .join(DataSource, MetadataProfile.datasource_id == DataSource.id)
            .where(
                MetadataProfile.datasource_id == datasource_id,
                DataSource.tenant_id == tenant_id,
            )
            .order_by(MetadataProfile.table_name.asc())
        )
        return list((await self._session.execute(statement)).scalars().all())

    async def upsert_profiles(
        self,
        tenant_id: uuid.UUID,
        datasource_id: uuid.UUID,
        records: Sequence[dict[str, Any]],
    ) -> list[MetadataProfile]:
        existing = {
            profile.table_name: profile
            for profile in await self.list_profiles(tenant_id, datasource_id)
        }
        now = datetime.now(UTC)
        profiles: list[MetadataProfile] = []
        for record in records:
            table_name = str(record["table_name"])
            profile = existing.get(table_name)
            if profile is None:
                profile = MetadataProfile(
                    id=uuid.uuid4(),
                    datasource_id=datasource_id,
                    explored_at=now,
                    **record,
                )
                self._session.add(profile)
            else:
                for field_name, value in record.items():
                    if field_name != "table_name":
                        setattr(profile, field_name, value)
                profile.explored_at = now
            profiles.append(profile)
        await self._session.flush()
        return profiles

    async def update_sensitivity(
        self,
        datasource: DataSource,
        sensitivity_level: SensitivityLevelEnum,
    ) -> None:
        datasource.sensitivity_level = sensitivity_level
        datasource.updated_at = datetime.now(UTC)
        await self._session.flush()

    async def commit(self) -> None:
        await self._session.commit()

    async def rollback(self) -> None:
        await self._session.rollback()


def get_datasource_repository(
    db: AsyncSession = Depends(get_db),
) -> DataSourceRepository:
    """默认数据访问实现（每个请求一个 AsyncSession）。"""
    return SqlAlchemyDataSourceRepository(db)


# ---------------------------------------------------------------------------
# 请求级工作单元：数据源仓库 + 凭据 Provider + 探查器
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class DataSourceContext:
    """共享同一数据库事务的数据源服务上下文。"""

    repository: DataSourceRepository
    secret_provider: BaseSecretProvider
    explorer: ReadOnlyMetadataExplorer


async def get_datasource_context(
    repository: DataSourceRepository = Depends(get_datasource_repository),
    settings: Settings = Depends(get_settings),
) -> AsyncIterator[DataSourceContext]:
    """请求级上下文：退出时关闭可能持有 HTTP 连接池的凭据 Provider。"""
    provider = create_secret_provider(settings, repository.secret_store)
    try:
        explorer = ReadOnlyMetadataExplorer(
            masker=DataMasker(),
            settings=settings,
            secret_provider=provider,
        )
        yield DataSourceContext(
            repository=repository,
            secret_provider=provider,
            explorer=explorer,
        )
    finally:
        await provider.aclose()


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def _audit(event: str, user: UserContext, **fields: Any) -> None:
    """写入结构化操作审计日志（禁止凭据与样本原文）。"""
    payload = {
        "event": event,
        "tenant_id": str(user.tenant_id),
        "actor_id": str(user.user_id),
        "actor": user.username,
        "occurred_at": datetime.now(UTC).isoformat(),
        **fields,
    }
    audit_logger.info(
        "audit %s",
        json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str),
    )


def _datasource_not_found() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="DATASOURCE_NOT_FOUND",
    )


def _assert_project_scope(resource: Any, project_id: uuid.UUID | None) -> None:
    """项目隔离：有项目上下文时只允许访问同项目或历史未归属资源。"""

    if project_id is None:
        return
    resource_project = getattr(resource, "project_id", None)
    if resource_project not in (None, project_id):
        raise _datasource_not_found()


def _assert_no_credential_extra_params(params: Mapping[str, Any]) -> None:
    """拒绝把密码 / Token 混进 ``extra_params`` 的任何层级。"""
    pending: list[Mapping[str, Any]] = [params]
    while pending:
        current = pending.pop()
        for key, value in current.items():
            if str(key).strip().lower() in _FORBIDDEN_EXTRA_PARAM_KEYS:
                raise HTTPException(
                    # 直接使用 422 字面量，兼容新旧 Starlette 常量命名。
                    status_code=422,
                    detail="EXTRA_PARAMS_CONTAINS_CREDENTIAL",
                )
            if isinstance(value, Mapping):
                pending.append(value)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, Mapping):
                        pending.append(item)


def _assert_managed_file_path(
    target: DataSourceTarget,
    *,
    context: DataSourceContext,
    tenant_id: uuid.UUID,
) -> None:
    """文件型数据源入口校验：强制路径落在受管租户沙箱目录内。"""
    if not target.is_file_source:
        return
    settings = getattr(context.explorer, "settings", None) or get_settings()
    try:
        resolve_managed_file_path(
            target,
            settings=settings,
            tenant_id=tenant_id,
            require_exists=False,
        )
    except (ExplorerConfigurationError, ExplorerSourceError) as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc) or "FILE_PATH_OUTSIDE_ALLOWED_ROOT",
        ) from exc


def _profile_record(payload: MetadataProfilePayload) -> dict[str, Any]:
    """把探查结果转换为 ``metadata_profiles`` 的持久化字段。"""
    return {
        "table_name": payload.table_name,
        "schema_snapshot": {
            "columns": [column.model_dump(mode="json") for column in payload.columns],
            "primary_keys": list(payload.primary_keys),
            "inferred_sensitivity": payload.inferred_sensitivity.value,
        },
        "approx_row_count": payload.approx_row_count,
        "approx_bytes": payload.approx_bytes,
        "masked_samples": payload.masked_samples,
        "pii_columns": [column.model_dump(mode="json") for column in payload.detected_pii_columns],
    }


def _highest_sensitivity(
    payloads: Sequence[MetadataProfilePayload],
) -> SensitivityLevelEnum | None:
    if not payloads:
        return None
    return max(
        (payload.inferred_sensitivity for payload in payloads),
        key=lambda level: _SENSITIVITY_ORDER[level],
    )


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------
@router.post(
    "",
    response_model=DataSourceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="创建数据源并加密保存凭据",
)
async def create_datasource(
    payload: DataSourceCreateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> DataSourceResponse:
    _assert_no_credential_extra_params(payload.extra_params)
    _assert_managed_file_path(
        DataSourceTarget(
            ds_type=payload.ds_type,
            host=payload.host,
            port=payload.port,
            database_name=payload.database_name,
            username=payload.username,
            environment=payload.environment,
            extra_params=dict(payload.extra_params),
        ),
        context=context,
        tenant_id=user.tenant_id,
    )
    try:
        secret_reference = await context.secret_provider.store_secret(
            tenant_id=user.tenant_id,
            raw_secret=payload.raw_secret,
        )
    except SecretProviderError as exc:
        logger.error(
            "datasource_secret_store_failed tenant_id=%s code=%s",
            user.tenant_id,
            str(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="SECRET_STORAGE_FAILED",
        ) from None

    datasource = DataSource(
        tenant_id=user.tenant_id,
        project_id=project_id,
        name=payload.name,
        ds_type=payload.ds_type,
        environment=payload.environment,
        host=payload.host,
        port=payload.port,
        database_name=payload.database_name,
        username=payload.username,
        secret_ref_id=secret_reference.id,
        extra_params=dict(payload.extra_params),
        sensitivity_level=payload.sensitivity_level,
        status=DataSourceStatusEnum.ACTIVE,
    )

    try:
        created = await context.repository.create(datasource)
        await context.repository.commit()
    except Exception:
        await context.repository.rollback()
        raise

    _audit(
        "DATASOURCE_CREATED",
        user,
        datasource_id=str(created.id),
        ds_type=created.ds_type.value,
        environment=created.environment.value,
        sensitivity_level=created.sensitivity_level.value,
    )
    return DataSourceResponse.from_persisted(
        created,
        secret_uri=secret_reference.secret_uri,
    )


@router.patch(
    "/{datasource_id}",
    response_model=DataSourceResponse,
    summary="更新数据源连接信息或轮换凭据",
)
async def update_datasource(
    datasource_id: uuid.UUID,
    payload: DataSourceUpdateRequest,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> DataSourceResponse:
    pair = await context.repository.get_with_secret_uri(user.tenant_id, datasource_id)
    if pair is None:
        raise _datasource_not_found()
    datasource, secret_uri = pair
    _assert_project_scope(datasource, project_id)

    if payload.extra_params is not None:
        _assert_no_credential_extra_params(payload.extra_params)

    candidate_extra_params = (
        dict(payload.extra_params)
        if payload.extra_params is not None
        else dict(getattr(datasource, "extra_params", None) or {})
    )
    candidate_host = (
        payload.host
        if payload.host is not None
        else str(getattr(datasource, "host", "") or "")
    )
    candidate_target = DataSourceTarget(
        ds_type=datasource.ds_type,
        host=candidate_host,
        port=payload.port if payload.port is not None else getattr(datasource, "port", None),
        database_name=(
            payload.database_name
            if payload.database_name is not None
            else str(getattr(datasource, "database_name", "") or "")
        ),
        username=(
            payload.username
            if payload.username is not None
            else str(getattr(datasource, "username", "") or "")
        ),
        extra_params=candidate_extra_params,
    )
    _assert_managed_file_path(
        candidate_target,
        context=context,
        tenant_id=user.tenant_id,
    )

    if payload.extra_params is not None:
        datasource.extra_params = candidate_extra_params
    for field_name in ("name", "host", "port", "database_name", "username"):
        value = getattr(payload, field_name)
        if value is not None:
            setattr(datasource, field_name, value)
    if payload.sensitivity_level is not None:
        datasource.sensitivity_level = payload.sensitivity_level
    if payload.status is not None:
        datasource.status = payload.status

    if payload.raw_secret:
        try:
            await context.secret_provider.rotate_secret(
                secret_uri,
                user.tenant_id,
                payload.raw_secret,
            )
        except SecretProviderError as exc:
            logger.error(
                "datasource_secret_rotate_failed tenant_id=%s code=%s",
                user.tenant_id,
                str(exc),
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="SECRET_ROTATION_FAILED",
            ) from None
        _audit("DATASOURCE_SECRET_ROTATED", user, datasource_id=str(datasource_id))

    datasource.updated_at = datetime.now(UTC)
    await context.repository.commit()
    _audit("DATASOURCE_UPDATED", user, datasource_id=str(datasource_id))
    return DataSourceResponse.from_persisted(datasource, secret_uri=secret_uri)


@router.delete(
    "/{datasource_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="删除数据源及其脱敏元数据快照",
)
async def delete_datasource(
    datasource_id: uuid.UUID,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> None:
    pair = await context.repository.get_with_secret_uri(user.tenant_id, datasource_id)
    if pair is None:
        raise _datasource_not_found()
    datasource, _secret_uri = pair
    _assert_project_scope(datasource, project_id)
    await context.repository.delete(datasource)
    await context.repository.commit()
    _audit("DATASOURCE_DELETED", user, datasource_id=str(datasource_id))


@router.get(
    "",
    response_model=DataSourceListResponse,
    summary="查询租户数据源列表（无明文凭据）",
)
async def list_datasources(
    user: UserContext = Depends(get_current_user),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> DataSourceListResponse:
    rows = await context.repository.list_with_secret_uri(user.tenant_id)
    if project_id is not None:
        rows = [
            (datasource, secret_uri)
            for datasource, secret_uri in rows
            if getattr(datasource, "project_id", None) in (None, project_id)
        ]
    items = [
        DataSourceResponse.from_persisted(datasource, secret_uri=secret_uri)
        for datasource, secret_uri in rows
    ]
    return DataSourceListResponse(items=items, total=len(items))


@router.post(
    "/{datasource_id}/test-connection",
    response_model=ConnectionTestResponse,
    summary="只读连通性探测",
)
async def test_datasource_connection(
    datasource_id: uuid.UUID,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER, RoleEnum.OPERATOR)),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> ConnectionTestResponse:
    pair = await context.repository.get_with_secret_uri(user.tenant_id, datasource_id)
    if pair is None:
        raise _datasource_not_found()

    datasource, secret_uri = pair
    _assert_project_scope(datasource, project_id)
    response = await context.explorer.probe_connection(
        datasource,
        secret_uri=secret_uri,
        tenant_id=user.tenant_id,
    )
    _audit(
        "DATASOURCE_CONNECTION_TESTED",
        user,
        datasource_id=str(datasource_id),
        reachable=response.reachable,
        readonly_enforced=response.readonly_enforced,
    )
    return response


@router.post(
    "/{datasource_id}/explore",
    response_model=list[MetadataProfileResponse],
    summary="触发只读元数据探查并保存脱敏快照",
)
async def explore_datasource(
    datasource_id: uuid.UUID,
    payload: DataSourceExploreRequest | None = None,
    user: UserContext = Depends(require_roles(RoleEnum.MAKER)),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> list[MetadataProfileResponse]:
    pair = await context.repository.get_with_secret_uri(user.tenant_id, datasource_id)
    if pair is None:
        raise _datasource_not_found()

    datasource, secret_uri = pair
    _assert_project_scope(datasource, project_id)
    request = payload or DataSourceExploreRequest()
    try:
        if request.table_name:
            payloads = [
                await context.explorer.explore_table(
                    datasource,
                    secret_uri=secret_uri,
                    tenant_id=user.tenant_id,
                    table_name=request.table_name,
                )
            ]
        else:
            payloads = await context.explorer.explore_datasource(
                datasource,
                secret_uri=secret_uri,
                tenant_id=user.tenant_id,
                table_names=request.table_names,
            )
    except ExplorerTableNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="METADATA_TABLE_NOT_FOUND",
        ) from exc
    except (
        ExplorerConfigurationError,
        ExplorerUnsupportedSourceError,
        ExplorerSourceError,
    ) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="EXPLORATION_REQUEST_INVALID",
        ) from exc
    except ExplorerDependencyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="EXPLORER_DRIVER_UNAVAILABLE",
        ) from exc
    except ExplorerConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="DATASOURCE_UNREACHABLE",
        ) from exc
    except SecretProviderError as exc:
        logger.error(
            "datasource_secret_resolve_failed tenant_id=%s code=%s",
            user.tenant_id,
            str(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="SECRET_RESOLUTION_FAILED",
        ) from None

    records = [_profile_record(item) for item in payloads]
    try:
        profiles = await context.repository.upsert_profiles(
            user.tenant_id,
            datasource_id,
            records,
        )
        sensitivity = _highest_sensitivity(payloads)
        if sensitivity is not None:
            await context.repository.update_sensitivity(datasource, sensitivity)
        await context.repository.commit()
    except Exception:
        await context.repository.rollback()
        raise

    _audit(
        "DATASOURCE_EXPLORED",
        user,
        datasource_id=str(datasource_id),
        tables=[payload.table_name for payload in payloads],
        profile_total=len(profiles),
    )
    return [MetadataProfileResponse.model_validate(profile) for profile in profiles]


@router.get(
    "/{datasource_id}/profiles",
    response_model=list[MetadataProfileResponse],
    summary="查询已探查的脱敏元数据快照",
)
async def list_datasource_profiles(
    datasource_id: uuid.UUID,
    user: UserContext = Depends(get_current_user),
    context: DataSourceContext = Depends(get_datasource_context),
    project_id: uuid.UUID | None = Depends(get_current_project_id),
) -> list[MetadataProfileResponse]:
    pair = await context.repository.get_with_secret_uri(user.tenant_id, datasource_id)
    if pair is None:
        raise _datasource_not_found()

    _assert_project_scope(pair[0], project_id)
    profiles = await context.repository.list_profiles(user.tenant_id, datasource_id)
    _audit(
        "DATASOURCE_PROFILES_VIEWED",
        user,
        datasource_id=str(datasource_id),
        profile_total=len(profiles),
    )
    return [MetadataProfileResponse.model_validate(profile) for profile in profiles]
