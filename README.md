# ETL-Agent

**ETL-Agent is an AI-assisted data integration platform: describe an ETL job in natural language, and it drafts a reviewable pipeline plan, validates it with deterministic static gates, routes it through human approval, and executes it on Apache SeaTunnel — with credentials encrypted at rest and every step auditable.**

ETL-Agent 是一个 AI 辅助的数据集成（ETL）平台：用自然语言描述数据同步需求，系统生成可审查的管道计划，经确定性静态门禁校验和人工审批后，交由 Apache SeaTunnel 执行；凭据加密存储，全过程可审计。

> 本项目是数据中台 AI 工具链的一部分：ETL-Agent 负责数据接入与同步，配套项目包括 NL2SQL 问数与 RAG 检索优化。

## 核心功能

- **自然语言编排（Pipeline Studio）**：基于 LangGraph 的多节点流水线——意图召回 → 意图解析（缺参时中断澄清）→ 计划生成 → 确定性门禁 → 有限自动修复 → 人工确认。LLM 为可选组件，默认 `DETERMINISTIC` 模式可离线运行确定性引擎；配置 Provider 后可启用模型辅助。
- **确定性静态门禁**：计划编译为 SeaTunnel HOCON 前，用 pyhocon + sqlglot 做静态校验（SQL 安全、Schema、凭据明文、脱敏要求等），不依赖 LLM 判断；可修复问题走有界自动修复，红线问题挂起人工裁决。
- **数据源与元数据探查**：注册 MySQL / PostgreSQL 等数据源，只读探查表结构与少量样本，样本做 PII 识别与打码；数据源密码以 AES-256-GCM 加密存储，编排与日志中只出现受管引用，不出现明文。
- **审批与权限**：项目隔离 + 角色权限（ADMIN / DEVELOPER / APPROVER），管道版本冻结后经审批生效，审批与执行全程留痕。
- **数据面执行与监督**：Celery Worker 通过 SeaTunnel Zeta REST API 提交作业，影子表写入 + 原子切换发布，运行时监督发现异常可硬中断并触发根因诊断（RCA）。
- **前端控制台**：Vue 3 + Element Plus，包含总览大盘、数据源管理、Pipeline Studio 对话编排、运维审批中心、用户管理；DAG 拓扑用 Vue Flow 渲染，HOCON Diff 用 Monaco Editor 展示。

## 架构

```
┌─────────────┐   REST / SSE    ┌──────────────────────────────────────┐
│  Vue 3 前端  │ ──────────────▶ │  FastAPI 控制面                       │
│  控制台      │                 │  ├─ 认证 / RBAC / 项目隔离            │
└─────────────┘                 │  ├─ 数据源与元数据探查（PII 打码）     │
                                │  ├─ LangGraph 编排（意图→计划→门禁）  │
                                │  ├─ 审批 / 版本冻结 / 审计            │
                                │  └─ 执行调度与运行时监督              │
                                └──────┬───────────────┬───────────────┘
                          PostgreSQL   │               │  Celery + Redis
                        （控制面元数据） │               ▼
                                ┌──────┴───────────────────────────────┐
                                │  Celery Worker（etl_agent / etl_ai）  │
                                │  编译 HOCON → SeaTunnel Zeta REST     │
                                └──────┬───────────────────────────────┘
                                       ▼
                        源端 MySQL ──▶ SeaTunnel ──▶ 目标数仓 PostgreSQL
                                      （影子表 → 原子切换）
```

数据流：用户在 Studio 输入自然语言需求 → LangGraph 生成结构化 ETL 计划 → 编译为 SeaTunnel HOCON 并过静态门禁 → 人工确认与审批 → Worker 提交 SeaTunnel 作业，数据先写影子表，质量达标后原子切换到正式表 → 执行状态与诊断回写控制面，前端实时可见。

## 技术栈

| 层 | 技术 |
|---|---|
| 后端 | Python ≥3.11、FastAPI、SQLAlchemy（async）、Alembic、Pydantic |
| 编排 | LangGraph（PostgreSQL Checkpointer）、可选 LLM Provider |
| 数据面 | Apache SeaTunnel 3.1.0（Zeta REST API）、Celery + Redis |
| 存储 | PostgreSQL 16（控制面 / 目标数仓）、MySQL 8.0（源端示例） |
| 前端 | Vue 3、TypeScript、Vite、Element Plus、Vue Flow、Monaco Editor、ECharts |
| 质量 | pytest、ruff、eval/ 分层评测用例（L0 静态门禁 / L1 审批与监督 / L2 端到端场景） |

## 快速开始

前置条件：Docker、Python ≥3.11、[uv](https://docs.astral.sh/uv/)、Node.js（前端开发时需要）。

```bash
# 1. 配置环境变量（两个文件互不读取，分别复制后填入真实值）
cp deploy/.env.example  deploy/.env
cp backend/.env.example backend/.env

# 2. 安装后端依赖（uv 创建 backend/.venv）
make install

# 3. 启动本地基础设施（control-pg / target-dw-pg / source-mysql / redis / seatunnel-zeta）
make up

# 4. 数据库迁移 + 初始化演示数据（租户、ADMIN/DEVELOPER/APPROVER 角色账号、数据源）
make migrate
make seed

# 5. 启动控制面（API + Celery Worker + Beat，Ctrl+C 全部关闭）
make dev
# API: http://127.0.0.1:8000 ，接口文档: http://127.0.0.1:8000/docs

# 6. 启动前端控制台（另开终端）
cd frontend && npm install && npm run dev
# 前端: http://127.0.0.1:5173 （/api 自动代理到 127.0.0.1:8000）
```

其他常用命令：`make test`（后端离线回归）、`make lint`（ruff 静态检查）、`make e2e-real`（真实 MySQL → SeaTunnel → PostgreSQL 端到端验收，需先 `make up` 并启动 API/Worker）、`make down`（停止基础设施）、`make help`（全部命令）。

## 环境变量

根目录 `.env.example` 是索引说明；实际生效的是 `backend/.env`（应用变量）与 `deploy/.env`（基础设施变量）。关键项：

| 变量 | 所在文件 | 说明 |
|---|---|---|
| `CONTROL_DATABASE_URL` | backend/.env | 控制面 PostgreSQL 连接串 |
| `TARGET_DATABASE_URL` | backend/.env | 目标数仓 PostgreSQL 连接串 |
| `REDIS_URL` | backend/.env | Redis 连接串（Celery / 流式进度） |
| `AES_GCM_MASTER_KEY_B64` | backend/.env | 数据源凭据加密主密钥（32 字节 urlsafe-base64，生产必填） |
| `JWT_SECRET_KEY` | backend/.env | JWT 签名密钥（≥32 字符，生产必填） |
| `SEATUNNEL_REST_URL` | backend/.env | SeaTunnel Zeta REST 地址，默认 `http://127.0.0.1:5801` |
| `ETL_LLM_PROVIDER` | backend/.env | LLM Provider，默认 `DETERMINISTIC`（不调用模型） |
| `ETL_LLM_API_KEY` / `ETL_LLM_BASE_URL` / `ETL_LLM_MODEL` | backend/.env | 启用 LLM 时填写 |
| `CONTROL_PG_PASSWORD` 等 | deploy/.env | 各基础设施容器口令，模板中为 `CHANGE_ME_*`，启动前替换 |

请勿把任何真实 `.env` 提交到版本库；仓库 `.gitignore` 已默认忽略，仅放行 `.env.example` 模板。

## 项目结构

```
backend/    FastAPI 控制面（app/api、app/langgraph_agent 编排、app/worker 数据面、app/supervision 监督、tests）
frontend/   Vue 3 控制台（src/views 页面、src/components 组件、src/api 接口层）
deploy/     docker-compose 基础设施、初始化 SQL、SeaTunnel 配置
eval/       L0/L1/L2 分层评测用例与执行器
Makefile    常用一键命令（make help 查看）
```

## 测试与评测

- `make test`：后端离线全量回归（`backend/tests`，不含需要 Docker 的 integration 用例）。
- `make lint`：ruff 静态检查。
- `eval/`：分层仿真评测代码与版本化用例集，覆盖静态门禁拦截、审批/监督、端到端场景；评测入口的整合在 Roadmap 中。

## Roadmap

- 补齐 eval 评测的一键运行入口与结果报告
- 更多数据源连接器（文件、ClickHouse、Oracle 等已有可选依赖预留）
- 管道调度（定时触发）与运行历史趋势视图
- 英文文档与部署指南

## 贡献

欢迎 Issue 与 PR，流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## License

[MIT](LICENSE) © 2026 Wang Lei
