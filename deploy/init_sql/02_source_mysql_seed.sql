-- ============================================================================
-- 2.8 生产级 ETL-Agent 数据集成平台
-- 02_source_mysql_seed.sql —— 源端 MySQL 双场景种子数据
--
-- 执行时机：source-mysql 容器首次初始化时，由官方 mysql 镜像的
--           /docker-entrypoint-initdb.d 入口以 root 身份执行。
--
-- 场景 1（宽表去重同步 + 质量分流）：
--   shop_oltp.users  : 100 条用户，含手机号 / 身份证 / 邮箱 / 姓名等 PII
--                      其中 id=1 的手机号固定为 13812345678
--   shop_oltp.orders : 200 条订单
--                      - order_id=1 有 10 条重复更新记录（用于主键去重验证）
--                      - order_id=2..6 共 5 条 order_amount < 0（用于错误表分流）
--
-- 场景 2（脏数据洪峰硬中断）：
--   shop_oltp.raw_access_logs : 500 条日志
--                      其中 135 条 response_latency_ms = 'TIMEOUT_CORRUPTED'
--                      即 27% > 20% 阈值，用于触发 RuntimeSupervisor 硬中断
--
-- 所有数据由确定性序列生成，可重复复现，不依赖随机数。
-- ============================================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';
SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION';

CREATE DATABASE IF NOT EXISTS shop_oltp
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_unicode_ci;

USE shop_oltp;

-- ----------------------------------------------------------------------------
-- 幂等清理：按外键依赖逆序删除，支持在空库上重复执行
-- ----------------------------------------------------------------------------
DROP TABLE IF EXISTS raw_access_logs;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS seed_sequence;
DROP PROCEDURE IF EXISTS seed_fill_sequence;

-- ----------------------------------------------------------------------------
-- 确定性序列表（1..500），用于批量生成可复现的种子数据
-- ----------------------------------------------------------------------------
CREATE TABLE seed_sequence (
    n INT NOT NULL,
    PRIMARY KEY (n)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_unicode_ci;

DELIMITER $$
CREATE PROCEDURE seed_fill_sequence(IN max_n INT)
BEGIN
    DECLARE i INT DEFAULT 1;

    TRUNCATE TABLE seed_sequence;
    WHILE i <= max_n DO
        INSERT INTO seed_sequence (n) VALUES (i);
        SET i = i + 1;
    END WHILE;
END$$
DELIMITER ;

CALL seed_fill_sequence(500);
DROP PROCEDURE seed_fill_sequence;

-- ============================================================================
-- 场景 1：用户表（100 条，含 PII）
-- ============================================================================
CREATE TABLE users (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    username    VARCHAR(64)  NOT NULL,
    phone       VARCHAR(20)  NOT NULL,
    id_card     VARCHAR(18)  NOT NULL,
    email       VARCHAR(128) NOT NULL,
    full_name   VARCHAR(64)  NOT NULL,
    city        VARCHAR(64)  NOT NULL DEFAULT 'Shanghai',
    status      TINYINT      NOT NULL DEFAULT 1,
    created_at  DATETIME(6)  NOT NULL,
    updated_at  DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_users_username (username),
    KEY idx_users_phone (phone),
    KEY idx_users_email (email)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_unicode_ci;

INSERT INTO users (
    id, username, phone, id_card, email, full_name, city, status, created_at, updated_at
)
SELECT
    n,
    CONCAT('user_', LPAD(n, 3, '0')),
    CASE
        WHEN n = 1 THEN '13812345678'
        ELSE CONCAT('139', LPAD(10000000 + n * 137, 8, '0'))
    END,
    CONCAT('11010119900101', LPAD(n % 1000, 3, '0'), 'X'),
    CONCAT('user', n, '@example.com'),
    CONCAT('客户', LPAD(n, 3, '0')),
    CASE n % 4
        WHEN 0 THEN 'Beijing'
        WHEN 1 THEN 'Shanghai'
        WHEN 2 THEN 'Shenzhen'
        ELSE 'Hangzhou'
    END,
    1,
    DATE_ADD('2026-01-01 00:00:00', INTERVAL n MINUTE),
    DATE_ADD('2026-01-01 00:00:00', INTERVAL n MINUTE)
FROM seed_sequence
WHERE n <= 100;

-- ============================================================================
-- 场景 1：订单表（总计 200 条 = 10 条重复更新 + 190 条其他订单）
-- ============================================================================
CREATE TABLE orders (
    id            BIGINT        NOT NULL AUTO_INCREMENT,
    order_id      BIGINT        NOT NULL,
    user_id       BIGINT        NOT NULL,
    order_amount  DECIMAL(18,2) NOT NULL,
    order_status  VARCHAR(32)   NOT NULL,
    order_source  VARCHAR(32)   NOT NULL DEFAULT 'WEB',
    updated_at    DATETIME(6)   NOT NULL,
    PRIMARY KEY (id),
    KEY idx_orders_order_id (order_id),
    KEY idx_orders_user_id (user_id),
    KEY idx_orders_updated_at (updated_at),
    CONSTRAINT fk_orders_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON UPDATE RESTRICT
        ON DELETE RESTRICT
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_unicode_ci;

-- 10 条相同 order_id=1 的重复更新记录：最新一条 updated_at 最大、状态 PAID，
-- SeaTunnel 通过 ROW_NUMBER() OVER (PARTITION BY order_id ORDER BY updated_at DESC)=1 去重。
INSERT INTO orders (
    order_id, user_id, order_amount, order_status, order_source, updated_at
)
SELECT
    1,
    1,
    CAST(99.00 + (n * 10) AS DECIMAL(18,2)),
    CASE WHEN n = 10 THEN 'PAID' ELSE 'PENDING' END,
    'WEB',
    DATE_ADD('2026-01-01 00:00:00', INTERVAL n MINUTE)
FROM seed_sequence
WHERE n <= 10;

-- 另外 190 条订单：order_id=2..191。
-- order_id=2..6 的 5 条为负金额（质量契约违规，应分流到错误表）。
INSERT INTO orders (
    order_id, user_id, order_amount, order_status, order_source, updated_at
)
SELECT
    n,
    ((n - 1) % 100) + 1,
    CASE
        WHEN n BETWEEN 2 AND 6 THEN CAST(-1 * (10.00 * (n - 1)) AS DECIMAL(18,2))
        ELSE CAST(20.00 + (n * 3.75) AS DECIMAL(18,2))
    END,
    CASE WHEN n BETWEEN 2 AND 6 THEN 'REFUND_PENDING' ELSE 'PAID' END,
    CASE n % 3
        WHEN 0 THEN 'APP'
        WHEN 1 THEN 'WEB'
        ELSE 'MINI_PROGRAM'
    END,
    DATE_ADD('2026-01-02 00:00:00', INTERVAL n MINUTE)
FROM seed_sequence
WHERE n BETWEEN 2 AND 191;

-- ============================================================================
-- 场景 2：访问日志表（500 条，135 条 = 27% 延迟字段损坏）
-- ============================================================================
CREATE TABLE raw_access_logs (
    id                  BIGINT       NOT NULL AUTO_INCREMENT,
    log_ts              DATETIME(6)  NOT NULL,
    user_id             BIGINT       NULL,
    client_ip           VARCHAR(45)  NOT NULL,
    request_path        VARCHAR(255) NOT NULL,
    http_status         INT          NOT NULL,
    response_latency_ms VARCHAR(32)  NOT NULL,
    bytes_sent          BIGINT       NOT NULL,
    created_at          DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    KEY idx_raw_logs_ts (log_ts),
    KEY idx_raw_logs_user (user_id),
    KEY idx_raw_logs_path (request_path)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4
  COLLATE = utf8mb4_unicode_ci;

INSERT INTO raw_access_logs (
    log_ts,
    user_id,
    client_ip,
    request_path,
    http_status,
    response_latency_ms,
    bytes_sent,
    created_at
)
SELECT
    DATE_ADD('2026-02-01 00:00:00', INTERVAL n MINUTE),
    ((n - 1) % 100) + 1,
    CONCAT('10.20.', n % 200, '.', n % 250),
    CASE n % 5
        WHEN 0 THEN '/api/v1/orders'
        WHEN 1 THEN '/api/v1/users'
        WHEN 2 THEN '/api/v1/products'
        WHEN 3 THEN '/api/v1/cart'
        ELSE '/api/v1/checkout'
    END,
    CASE WHEN n <= 135 THEN 504 ELSE 200 END,
    CASE
        WHEN n <= 135 THEN 'TIMEOUT_CORRUPTED'
        ELSE CAST(20 + (n % 380) AS CHAR)
    END,
    512 + (n * 8),
    DATE_ADD('2026-02-01 00:00:00', INTERVAL n MINUTE)
FROM seed_sequence
WHERE n <= 500;

-- ============================================================================
-- 种子不变量自检：任何一条不满足立即 SIGNAL 失败，禁止带病启动
-- ============================================================================
DROP PROCEDURE IF EXISTS assert_seed_invariants;

DELIMITER $$
CREATE PROCEDURE assert_seed_invariants()
BEGIN
    DECLARE v_users INT DEFAULT 0;
    DECLARE v_orders INT DEFAULT 0;
    DECLARE v_dedup_versions INT DEFAULT 0;
    DECLARE v_negative_amounts INT DEFAULT 0;
    DECLARE v_logs INT DEFAULT 0;
    DECLARE v_corrupted_latency INT DEFAULT 0;

    SELECT COUNT(*) INTO v_users FROM users;
    SELECT COUNT(*) INTO v_orders FROM orders;
    SELECT COUNT(*) INTO v_dedup_versions FROM orders WHERE order_id = 1;
    SELECT COUNT(*) INTO v_negative_amounts FROM orders WHERE order_amount < 0;
    SELECT COUNT(*) INTO v_logs FROM raw_access_logs;
    SELECT COUNT(*) INTO v_corrupted_latency
      FROM raw_access_logs
     WHERE response_latency_ms = 'TIMEOUT_CORRUPTED';

    IF v_users <> 100 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'seed assertion failed: users must contain exactly 100 rows';
    END IF;
    IF v_orders <> 200 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'seed assertion failed: orders must contain exactly 200 rows';
    END IF;
    IF v_dedup_versions <> 10 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'seed assertion failed: order_id=1 must have exactly 10 dedup versions';
    END IF;
    IF v_negative_amounts <> 5 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'seed assertion failed: orders must contain exactly 5 negative amounts';
    END IF;
    IF v_logs <> 500 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'seed assertion failed: raw_access_logs must contain exactly 500 rows';
    END IF;
    IF v_corrupted_latency <> 135 THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'seed assertion failed: corrupted latency rows must be exactly 135 (27%)';
    END IF;
END$$
DELIMITER ;

CALL assert_seed_invariants();
DROP PROCEDURE assert_seed_invariants;

-- 清理临时序列，保持业务库 schema 干净
DROP TABLE IF EXISTS seed_sequence;
