-- ============================================================================
-- 2.8 生产级 ETL-Agent 数据集成平台
-- 03_target_dw_init.sql —— 目标端数仓（Doris 兼容仿真 / PostgreSQL 16）
--
-- 执行时机：target-dw-pg 容器首次初始化时，由官方 postgres 镜像的
--           /docker-entrypoint-initdb.d 入口以 POSTGRES_USER 身份执行。
--
-- 设计要点：
--   1. 正式表 / 影子表结构完全一致，保证原子 Swap（RENAME）零结构差异。
--   2. 错误分流表统一附加 5 个元数据字段：
--        err_id SERIAL PRIMARY KEY, error_code VARCHAR(64), rule_expr TEXT,
--        raw_record_json JSONB, captured_at TIMESTAMPTZ DEFAULT NOW()
--   3. 有效数据先写影子表，质量达标后再原子替换正式表；错误数据写错误表。
-- ============================================================================

-- 库级 UTC，与 Evidence Ledger / 运行指标时间戳对齐
DO
$$
BEGIN
    EXECUTE format('ALTER DATABASE %I SET timezone TO %L', current_database(), 'UTC');
END
$$;

CREATE SCHEMA IF NOT EXISTS dw;

-- ============================================================================
-- 场景 1：用户订单宽表（正式表 / 影子表 / 错误分流表）
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 正式表：对外提供查询的稳定表名，仅由原子 Swap 切换数据指针
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dw.user_orders_wide (
    order_id       BIGINT        NOT NULL,
    user_id        BIGINT        NOT NULL,
    user_name      VARCHAR(64)   NOT NULL,
    phone          VARCHAR(20),
    email          VARCHAR(128),
    order_amount   NUMERIC(18,2) NOT NULL,
    order_status   VARCHAR(32)   NOT NULL,
    order_source   VARCHAR(32),
    updated_at     TIMESTAMPTZ   NOT NULL,
    etl_loaded_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_user_orders_wide PRIMARY KEY (order_id)
);

-- ---------------------------------------------------------------------------
-- 影子表：结构与正式表 100% 一致，SeaTunnel 有效分支先写入此表
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dw.user_orders_wide__shadow (
    order_id       BIGINT        NOT NULL,
    user_id        BIGINT        NOT NULL,
    user_name      VARCHAR(64)   NOT NULL,
    phone          VARCHAR(20),
    email          VARCHAR(128),
    order_amount   NUMERIC(18,2) NOT NULL,
    order_status   VARCHAR(32)   NOT NULL,
    order_source   VARCHAR(32),
    updated_at     TIMESTAMPTZ   NOT NULL,
    etl_loaded_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_user_orders_wide__shadow PRIMARY KEY (order_id)
);

-- ---------------------------------------------------------------------------
-- 错误分流表（Dead-Letter Table）
--   - error_code       : 命中的质量规则编码，例如 ERR_NEGATIVE_AMOUNT
--   - rule_expr        : 命中的规则表达式原文，便于可解释诊断
--   - raw_record_json  : 被拒绝的原始记录（完整 JSONB，已脱敏敏感字段）
--   - captured_at      : 拒绝时刻（UTC）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dw.user_orders_wide_err (
    err_id          SERIAL       PRIMARY KEY,
    order_id        BIGINT,
    error_code      VARCHAR(64)  NOT NULL,
    rule_expr       TEXT,
    raw_record_json JSONB        NOT NULL,
    captured_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_orders_wide_user_id
    ON dw.user_orders_wide (user_id);
CREATE INDEX IF NOT EXISTS idx_user_orders_wide_updated_at
    ON dw.user_orders_wide (updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_orders_wide_shadow_user_id
    ON dw.user_orders_wide__shadow (user_id);
CREATE INDEX IF NOT EXISTS idx_user_orders_wide_err_error_code
    ON dw.user_orders_wide_err (error_code);
CREATE INDEX IF NOT EXISTS idx_user_orders_wide_err_order_id
    ON dw.user_orders_wide_err (order_id);
CREATE INDEX IF NOT EXISTS idx_user_orders_wide_err_captured_at
    ON dw.user_orders_wide_err (captured_at DESC);

-- ============================================================================
-- 场景 2：访问日志清洗表（正式表 / 影子表 / 错误分流表）
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 正式表：response_latency_ms 为 INT，非法字符串 "TIMEOUT_CORRUPTED"
--         无法写入，必须在质量契约中分流到错误表。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dw.clean_access_logs (
    log_id              BIGINT       NOT NULL,
    log_ts              TIMESTAMPTZ  NOT NULL,
    user_id             BIGINT,
    client_ip           VARCHAR(45),
    request_path        VARCHAR(255),
    http_status         INT,
    response_latency_ms INT          NOT NULL,
    bytes_sent          BIGINT,
    etl_loaded_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_clean_access_logs PRIMARY KEY (log_id)
);

CREATE TABLE IF NOT EXISTS dw.clean_access_logs__shadow (
    log_id              BIGINT       NOT NULL,
    log_ts              TIMESTAMPTZ  NOT NULL,
    user_id             BIGINT,
    client_ip           VARCHAR(45),
    request_path        VARCHAR(255),
    http_status         INT,
    response_latency_ms INT          NOT NULL,
    bytes_sent          BIGINT,
    etl_loaded_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_clean_access_logs__shadow PRIMARY KEY (log_id)
);

CREATE TABLE IF NOT EXISTS dw.clean_access_logs_err (
    err_id          SERIAL       PRIMARY KEY,
    log_id          BIGINT,
    error_code      VARCHAR(64)  NOT NULL,
    rule_expr       TEXT,
    raw_record_json JSONB        NOT NULL,
    captured_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_clean_access_logs_ts
    ON dw.clean_access_logs (log_ts DESC);
CREATE INDEX IF NOT EXISTS idx_clean_access_logs_user_id
    ON dw.clean_access_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_clean_access_logs_shadow_ts
    ON dw.clean_access_logs__shadow (log_ts DESC);
CREATE INDEX IF NOT EXISTS idx_clean_access_logs_err_error_code
    ON dw.clean_access_logs_err (error_code);
CREATE INDEX IF NOT EXISTS idx_clean_access_logs_err_log_id
    ON dw.clean_access_logs_err (log_id);
CREATE INDEX IF NOT EXISTS idx_clean_access_logs_err_captured_at
    ON dw.clean_access_logs_err (captured_at DESC);

-- ============================================================================
-- 文档注释（生产可运维性）
-- ============================================================================
COMMENT ON SCHEMA dw IS '目标端数仓 Schema（Doris 兼容仿真层）';
COMMENT ON TABLE dw.user_orders_wide IS '用户订单宽表（正式表），仅由原子 Swap 更新';
COMMENT ON TABLE dw.user_orders_wide__shadow IS '用户订单宽表影子表，承载本次同步的有效数据';
COMMENT ON TABLE dw.user_orders_wide_err IS '用户订单宽表错误分流表（Dead-Letter Table）';
COMMENT ON COLUMN dw.user_orders_wide_err.error_code IS '命中的质量规则编码';
COMMENT ON COLUMN dw.user_orders_wide_err.rule_expr IS '命中的质量规则表达式原文';
COMMENT ON COLUMN dw.user_orders_wide_err.raw_record_json IS '被拒绝记录的脱敏原始 JSON';
COMMENT ON TABLE dw.clean_access_logs IS '访问日志清洗表（正式表），仅由原子 Swap 更新';
COMMENT ON TABLE dw.clean_access_logs__shadow IS '访问日志清洗表影子表';
COMMENT ON TABLE dw.clean_access_logs_err IS '访问日志清洗表错误分流表（Dead-Letter Table）';

-- ============================================================================
-- 防御性自检：表与契约字段缺失立即失败，禁止带病启动
-- ============================================================================
DO
$$
DECLARE
    missing_tables   text := '';
    required_table   text;
    required_tables  text[] := ARRAY[
        'user_orders_wide',
        'user_orders_wide__shadow',
        'user_orders_wide_err',
        'clean_access_logs',
        'clean_access_logs__shadow',
        'clean_access_logs_err'
    ];
    err_table        text;
    err_columns      int;
    err_tables       text[] := ARRAY['user_orders_wide_err', 'clean_access_logs_err'];
BEGIN
    FOREACH required_table IN ARRAY required_tables LOOP
        IF to_regclass(format('dw.%I', required_table)) IS NULL THEN
            missing_tables := missing_tables || required_table || ' ';
        END IF;
    END LOOP;

    IF length(missing_tables) > 0 THEN
        RAISE EXCEPTION '目标数仓初始化失败：缺少表 [%]。', missing_tables;
    END IF;

    FOREACH err_table IN ARRAY err_tables LOOP
        SELECT COUNT(*)
          INTO err_columns
          FROM information_schema.columns
         WHERE table_schema = 'dw'
           AND table_name = err_table
           AND column_name IN (
               'err_id', 'error_code', 'rule_expr', 'raw_record_json', 'captured_at'
           );

        IF err_columns <> 5 THEN
            RAISE EXCEPTION
                '目标数仓初始化失败：表 dw.% 缺少错误分流契约字段，实际命中 % / 5。',
                err_table,
                err_columns;
        END IF;
    END LOOP;

    RAISE NOTICE
        '目标数仓初始化完成：schema=dw tables=6 error_contract_columns=5';
END
$$;

-- ---------------------------------------------------------------------------
-- 真实链路 E2E 专用目标表（backend/app/scripts/e2e_real.py）
-- MySQL orders -> SeaTunnel Zeta -> PostgreSQL dw.orders_real
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dw.orders_real (
    order_id     BIGINT PRIMARY KEY,
    user_id      BIGINT,
    order_amount NUMERIC(18, 2),
    updated_at   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS dw.orders_real__shadow (
    order_id     BIGINT PRIMARY KEY,
    user_id      BIGINT,
    order_amount NUMERIC(18, 2),
    updated_at   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS dw.orders_real_err (
    err_id        SERIAL PRIMARY KEY,
    order_id      BIGINT,
    error_code    VARCHAR(64),
    rule_expr     TEXT,
    raw_record_json JSONB,
    captured_at   TIMESTAMPTZ DEFAULT NOW()
);
