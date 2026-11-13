-- ============================================================================
-- 2.8 生产级 ETL-Agent 数据集成平台
-- 01_control_db_init.sql —— 控制面 PostgreSQL 扩展与库级参数初始化
--
-- 执行时机：control-pg 容器首次初始化时，由官方 postgres 镜像的
--           /docker-entrypoint-initdb.d 入口以 POSTGRES_USER 身份执行。
-- 作用范围：仅做扩展、时区与防御性自检；18 张业务表由 Alembic 迁移
--           （backend/alembic/versions/0001_initial_full_schema.py）创建。
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. 必需扩展
--    uuid-ossp : 兼容旧版 uuid 生成函数（gen_random_uuid 的兜底）
--    pgcrypto  : gen_random_uuid() / digest() / crypt() 等密码学函数
-- ----------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ----------------------------------------------------------------------------
-- 2. 库级参数：统一 UTC，限制失控查询与悬挂事务
--    - timezone=UTC：与 Evidence Ledger 的 UTC ISO-8601 微秒时间戳对齐
--    - statement_timeout=30s：任何元数据/审批查询不允许无限执行
--    - idle_in_transaction_session_timeout=60s：防止连接池被悬挂事务占满
-- ----------------------------------------------------------------------------
DO
$$
BEGIN
    EXECUTE format('ALTER DATABASE %I SET timezone TO %L', current_database(), 'UTC');
    EXECUTE format('ALTER DATABASE %I SET statement_timeout TO %L', current_database(), '30s');
    EXECUTE format(
        'ALTER DATABASE %I SET idle_in_transaction_session_timeout TO %L',
        current_database(),
        '60s'
    );
END
$$;

-- ----------------------------------------------------------------------------
-- 3. 防御性自检：扩展缺失时立即失败，避免后续迁移在错误底座上继续执行
-- ----------------------------------------------------------------------------
DO
$$
DECLARE
    missing_extensions text := '';
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'uuid-ossp') THEN
        missing_extensions := missing_extensions || 'uuid-ossp ';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto') THEN
        missing_extensions := missing_extensions || 'pgcrypto ';
    END IF;

    IF length(missing_extensions) > 0 THEN
        RAISE EXCEPTION
            '控制面初始化失败：缺少扩展 [%]。请确认 POSTGRES_USER 具备超级用户权限。',
            missing_extensions;
    END IF;
END
$$;

-- ----------------------------------------------------------------------------
-- 4. 初始化完成标记（仅输出到容器日志，便于运维确认）
-- ----------------------------------------------------------------------------
DO
$$
BEGIN
    RAISE NOTICE
        'control_db 初始化完成：database=% timezone=UTC extensions=uuid-ossp,pgcrypto',
        current_database();
END
$$;
