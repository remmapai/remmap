# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> 英文 [README.md](README.md) 与英文文档为官方权威参考版本。

**面向 AI 的 AI：不止于 MCP 的开源安全与优化 CLI。可检查智能体技能、指令文件、A2A 智能体卡片、提示词、LLM 网关、模型文件、CI 工作流和 MCP 服务器。**

零运行时依赖（Python 3.10+；内置 Python 3.10 TOML 解析器）。所有子命令原生支持 **SARIF 2.1.0**、**OCSF 1.3.0 Security Finding**（`class_uid: 2001`）以及 **OWASP Agentic Top 10（`ASI01`–`ASI10`）/ OWASP MCP Top 10（`MCP01`–`MCP10`）** 映射。

## 快速开始

```bash
# 从 PyPI 安装（或通过 uvx 直接运行）
pip install remmap
# 或
uvx remmap scan .

# 独立单文件二进制（macOS/Linux，无需 Python，带 SHA-256 校验）
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# 自动发现并离线审计本机与仓库中的 AI 智能体、MCP 配置与技能
remmap scan --agents

# 运行 AI 优化与确定性负载卸载扫描（OPT001-OPT019 + 0-100 卸载评分）
remmap optimize .

# 同步实时加密校验规则包（pulse-threats 与 ai-optimization）
remmap rules sync
```

## 30 秒仓库集成

```bash
pip install remmap
remmap init
```

`remmap init` 会检测仓库并生成固定版本的最小配置：

- **GitHub 仓库**：写入 `.github/workflows/remmap.yml`，将 RemMap GitHub Action 固定到完整发布 commit SHA，并上传 SARIF 到 GitHub Code Scanning。
- **GitLab 仓库**：向 `.gitlab-ci.yml` 追加固定版本的 RemMap GitLab CI/CD 组件引用，绝不覆盖现有配置。
- **pre-commit**：向 `.pre-commit-config.yaml` 添加 `remmap-scan` 条目。

先运行 `remmap init --dry-run` 可预览全部变更；添加 `--integrations` 可同时注册 Claude Code Hook 与 RemMap MCP 服务器。

## 核心能力（v0.28.4 · 11 个模块 · 942 条规则）

- **AI 安全扫描**：覆盖 MCP 服务器配置、智能体技能与指令（提示词注入、工具投毒、数据外泄）、A2A Agent Card、ML 模型/服务运行时、LLM 网关、护栏、依赖清单（npm、Python、Rust、Go）、CI 工作流、容器、IaC 与 Snowflake。
- **AI 优化（`remmap optimize`，`OPT001`–`OPT019`）**：检测 MCP 工具 Schema 膨胀、`CLAUDE.md`/`AGENTS.md`/`SKILL.md` 上下文冗余、缺失提示缓存、缺少 `max_tokens` 上限、无界智能体循环、简单任务滥用前沿大模型、串行 LLM 循环与 RAG 检索膨胀，并输出确定性 Token/成本节省估算。
- **确定性负载卸载（`OPT017`–`OPT019`）**：为执行纯确定性解析、校验、算术、排序或静态路由的 LLM 回合计算 **0–100 确定性卸载评分**，并给出三层路由建议（确定性代码 → 本地小模型 → 前沿 LLM）。
- **AST 校验自动修复（`remmap fix`）**：安全自动修复常见安全与优化问题（含 `OPT005`、`OPT009`、`OPT010`）。
- **模块化规则包与实时规则同步（`remmap rules`）**：支持 `remmap-pack.yaml` 自定义规则包（`init` / `validate` / `test`）、`.remmap.toml` `[rules]` 组合，以及通过 `remmap rules sync` 从 [remmap.com/rules](https://remmap.com/rules) 拉取 SHA-256 + SHA-512/SHA3-512 校验的 `pulse-threats` 与 `ai-optimization` 实时规则包（支持离线回退）。
- **运行时防护**：`remmap.embed` Python API（`allow` / `warn` / `deny`）、`remmap mcp-guard` 离线 stdio 代理与 `remmap hook pre-tool-use`（默认仅观察日志，在 `.remmap.toml` `[runtime]` 中设置 `mode = "enforce"` 启用拦截）。

## 相关链接

- 中文概览页：[remmap.com/languages/zh-CN](https://remmap.com/languages/zh-CN) · 中文网站检测器：[remmap.com/zh](https://remmap.com/zh)
- 实时规则源：[remmap.com/rules](https://remmap.com/rules) · 视频演示：[remmap.com/demos](https://remmap.com/demos) · 威胁动态：[remmap.com/pulse](https://remmap.com/pulse) · 全球就绪指数：[remmap.com/index](https://remmap.com/index)
- 完整英文文档：[README.md](README.md) · [安装指南](docs/INSTALL.md) · [规则包规范](docs/MODULAR-RULEPACKS-SPEC.md) · [嵌入指南](docs/EMBEDDING.md)
