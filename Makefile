# =============================================================================
# 2.8 生产级 ETL-Agent 数据集成平台 —— 常用一键命令
#
# 说明：
#   - 「控制面」= FastAPI + LangGraph + PostgreSQL（元数据/门禁/审批/令牌/监督）
#   - 「数据面」= SeaTunnel Zeta（或本地 Embedded Streaming Runner）
#   - 所有命令都不含明文凭据；基础设施变量走 deploy/.env（模板 deploy/.env.example），
#     应用运行变量走 backend/.env（模板 backend/.env.example），两者互不读取。
#
# 常用目标：
#   make up            启动本地靶场（control-pg / target-dw-pg / source-mysql / redis / seatunnel-zeta）
#   make down          停止并清理靶场
#   make migrate       执行 Alembic 迁移（18 张核心表 + 不可变触发器）
#   make seed          初始化控制面演示数据（租户 / 五类角色账号 / 数据源 / 元数据）
#   make seed-demo     一键重置并初始化两大演示业务场景（T6.1）
#   make test          后端全量回归（pytest backend/tests）
#   make benchmark     运行 L0/L1/L2 分层评测（T6.2/T6.3）
#   make lint          静态检查与格式校验
# =============================================================================

SHELL := /bin/bash
COMPOSE := docker compose -f deploy/docker-compose.yml
# Windows / POSIX 自动探测 backend/.venv；也可显式 `make ... PYTHON=...` 覆盖。
VENV_PY := $(firstword $(wildcard backend/.venv/Scripts/python.exe backend/.venv/bin/python))
PYTHON ?= $(if $(VENV_PY),$(VENV_PY),python)
BACKEND := backend
PYTEST := $(PYTHON) -m pytest
API_BASE ?= http://127.0.0.1:8000
OPERATOR_TOKEN ?= $(shell echo "$${OPERATOR_TOKEN}")
# /benchmark/run 与 /benchmark/policies/evolve 仅允许 SECURITY_APPROVER / AUDITOR，
# 必须使用安全审批人令牌（不能用 OPERATOR_TOKEN，否则会被 RBAC 403 拦截）。
SECURITY_APPROVER_TOKEN ?= $(shell echo "$${SECURITY_APPROVER_TOKEN}")

.DEFAULT_GOAL := help
.PHONY: help install up down logs ps migrate seed seed-demo e2e-real test test-phase5 test-phase6 benchmark benchmark-real lint fmt api worker worker-ai beat dev frontend-build clean

help: ## 显示所有可用命令
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------------------
# 依赖与靶场
# ---------------------------------------------------------------------------
install: ## 用 uv 创建 backend/.venv 并安装全部依赖（含 dev 工具）
	cd $(BACKEND) && uv sync --extra dev
	@echo "已就绪：$(BACKEND)/.venv"
	@echo "PowerShell 激活：.\\backend\\.venv\\Scripts\\Activate.ps1"
	@echo "或直接指定解释器：make api PYTHON=backend/.venv/Scripts/python.exe"

up: ## 启动本地 Docker 靶场（后台）
	$(COMPOSE) up -d
	@echo "控制面 API: $(API_BASE)  |  SeaTunnel Zeta REST: http://127.0.0.1:5801/overview"

down: ## 停止并删除靶场容器（保留数据卷）
	$(COMPOSE) down

logs: ## 查看靶场日志
	$(COMPOSE) logs -f --tail=200

ps: ## 查看靶场容器状态
	$(COMPOSE) ps

# ---------------------------------------------------------------------------
# 控制面
# ---------------------------------------------------------------------------
migrate: ## 执行 Alembic 迁移到最新版本（创建 18 张核心表 + 不可变触发器）
	cd $(BACKEND) && $(PYTHON) -m alembic upgrade head

seed: ## 写入演示租户 + 5 个独立角色账号 + 项目成员关系（幂等，需先 migrate）
	cd $(BACKEND) && $(PYTHON) -m app.scripts.seed_control_plane

e2e-real: ## 真实 MySQL -> SeaTunnel Zeta -> PostgreSQL 端到端验收（需先 make up / api / worker）
	cd $(BACKEND) && $(PYTHON) -m app.scripts.e2e_real

seed-demo: ## 通过 API 一键初始化两大演示业务场景（需 API 已启动 + 已 seed）
	@curl -fsS -X POST "$(API_BASE)/api/v1/benchmark/seed-demo-environment" \
		-H "Authorization: Bearer $(OPERATOR_TOKEN)" \
		-H "Content-Type: application/json" -d '{}' | $(PYTHON) -m json.tool

# ---------------------------------------------------------------------------
# 服务
# ---------------------------------------------------------------------------
api: ## 启动控制面 API（Windows 必需的 SelectorEventLoop 启动器）
	cd $(BACKEND) && $(PYTHON) -m app.serve

worker: ## 启动 Celery Worker（控制面 + 数据面 + 异步 AI 诊断队列）
	cd $(BACKEND) && $(PYTHON) -m celery -A app.worker.celery_app:celery_app worker \
		--loglevel=INFO --concurrency=2 -Q etl_agent,etl_agent_data_plane,etl_agent_ai

worker-ai: ## 启动独立低优先级 AI Worker（仅消费 etl_agent_ai 异步 RCA 队列）
	cd $(BACKEND) && $(PYTHON) -m celery -A app.worker.celery_app:celery_app worker \
		--loglevel=INFO --concurrency=1 -Q etl_agent_ai

beat: ## 启动 Celery Beat（Outbox Relay 每 5 秒投递）
	cd $(BACKEND) && $(PYTHON) -m celery -A app.worker.celery_app:celery_app beat --loglevel=INFO

dev: ## 本地一键启动 API + Worker + Beat（三进程托管，Ctrl+C 全部关闭）
	cd $(BACKEND) && $(PYTHON) -m app.scripts.dev_stack

frontend-build: ## 前端生产构建
	cd frontend && npm install && npm run build

# ---------------------------------------------------------------------------
# 质量门禁
# ---------------------------------------------------------------------------
test: ## 后端离线全量回归（不含需要 Docker 的 integration）
	cd $(BACKEND) && $(PYTEST) tests -m "not integration" -v

test-phase5: ## 数据面执行与运行时监督（T5.1 ~ T5.4）
	cd $(BACKEND) && $(PYTEST) tests/test_phase5_execution_supervision.py -v

test-phase6: ## 双场景端到端闭环 + 分层评测（T6.1 ~ T6.3）
	cd $(BACKEND) && $(PYTEST) tests/test_phase6_e2e_scenarios.py -v

benchmark: ## 运行 L0/L1/L2 分层评测（需要 SECURITY_APPROVER 或 AUDITOR 令牌）
	@curl -fsS -X POST "$(API_BASE)/api/v1/benchmark/run" \
		-H "Authorization: Bearer $(SECURITY_APPROVER_TOKEN)" \
		-H "Content-Type: application/json" -d '{}' | $(PYTHON) -m json.tool

benchmark-real: ## 真实 L2 Benchmark：MySQL -> SeaTunnel Zeta -> PostgreSQL（需 up/api/worker/beat）
	cd $(BACKEND) && BENCHMARK_ENV=real $(PYTEST) tests/test_phase7_real_benchmark.py -m integration -v

lint: ## 静态检查（ruff）
	cd $(BACKEND) && $(PYTHON) -m ruff check app tests

fmt: ## 自动格式化（ruff）
	cd $(BACKEND) && $(PYTHON) -m ruff format app tests

clean: ## 清理本地缓存与构建产物
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf $(BACKEND)/.pytest_cache $(BACKEND)/.ruff_cache $(BACKEND)/tests/.phase5_tmp $(BACKEND)/tests/.phase6_tmp
