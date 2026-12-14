# Contributing

感谢你对 ETL-Agent 的兴趣。欢迎通过 Issue 报告问题、提出建议，或通过 Pull Request 贡献代码。

## 开发环境

按 README「快速开始」配置 `deploy/.env` 与 `backend/.env`，然后：

```bash
make install   # uv 安装后端依赖（含 dev 工具）
make up        # 启动本地基础设施
make migrate && make seed
make dev       # API + Worker + Beat
cd frontend && npm install && npm run dev
```

## 提交前检查

```bash
make test   # 后端离线回归
make lint   # ruff 静态检查
cd frontend && npm run typecheck
```

## 约定

- 不要提交真实密钥、`.env` 文件或包含真实数据的样本；测试中使用假凭据与脱敏数据。
- 涉及凭据处理、SQL 生成与门禁规则的改动，请在 PR 中说明安全影响，并补充对应测试。
- 提交信息建议使用 `feat:` / `fix:` / `docs:` / `test:` 前缀，一句话说清改动目的。

## 报告安全问题

如发现安全漏洞，请不要在公开 Issue 中披露细节，先通过仓库维护者的联系方式私下沟通。
