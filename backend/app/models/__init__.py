"""SQLAlchemy 2.0 模型包：**必须**在这里导入全部模型模块。

为什么重要：SQLAlchemy 在 flush 时需要解析所有外键目标表。若某个进程只导入
``app.models.datasource`` 而没导入 ``app.models.tenant_user``，
``secret_references.tenant_id -> tenants.id`` 就会抛
``NoReferencedTableError``（真实故障：``POST /api/v1/benchmark/seed-demo-environment``）。

因此 API / Celery Worker / Alembic / 运维脚本统一通过
``import app.models``（或本包内任一符号）来保证 ``Base.metadata`` 完整。
"""

from __future__ import annotations

from app.models import (
    benchmark,
    datasource,
    execution,
    harness,
    pipeline,
    tenant_user,
)

__all__ = [
    "benchmark",
    "datasource",
    "execution",
    "harness",
    "pipeline",
    "tenant_user",
]
