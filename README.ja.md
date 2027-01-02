# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> 英語の [README.md](README.md) および英語ドキュメントが公式リファレンスです。

**AI のための AI：MCP の枠を超えたオープンソースのセキュリティ＆最適化 CLI です。エージェントスキル、指示ファイル、A2A エージェントカード、プロンプト、LLM ゲートウェイ、モデルファイル、CI ワークフロー、MCP サーバーをチェックできます。**

ランタイム依存ゼロ（Python 3.10+、Python 3.10 向け TOML パーサー同梱）。すべてのサブコマンドで **SARIF 2.1.0**、**OCSF 1.3.0 Security Finding**（`class_uid: 2001`）、**OWASP Agentic Top 10（`ASI01`–`ASI10`）/ OWASP MCP Top 10（`MCP01`–`MCP10`）** タグをネイティブ出力します。

## クイックスタート

```bash
# PyPI からインストール（または uvx で即時実行）
pip install remmap
# または
uvx remmap scan .

# スタンドアロン単一バイナリ（macOS/Linux、Python 不要、SHA-256 検証付き）
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# ローカル環境およびリポジトリ内の AI エージェント・MCP・スキル設定を自動検出してオフライン監査
remmap scan --agents

# AI 最適化と決定的ワークロードオフロード分析を実行（OPT001-OPT019 + 0-100 オフロードスコア）
remmap optimize .

# 暗号検証済みライブルールパック（pulse-threats / ai-optimization）を同期
remmap rules sync
```

## 30 秒でリポジトリ設定

```bash
pip install remmap
remmap init
```

`remmap init` はリポジトリを検査し、バージョン固定された最小構成を生成します：

- **GitHub リポジトリ**：完全なリリース commit SHA に固定した `.github/workflows/remmap.yml` を生成し、GitHub Code Scanning へ SARIF をアップロード。
- **GitLab リポジトリ**：既存の `.gitlab-ci.yml` を上書きせずに固定バージョンの RemMap CI/CD コンポーネント include を追加。
- **pre-commit**：`.pre-commit-config.yaml` に `remmap-scan` を追加。

`remmap init --dry-run` で事前プレビュー、`--integrations` で Claude Code フックと MCP サーバー登録も可能です。

## 主な機能（v0.28.4 · 11 モジュール · 942 ルール）

- **AI セキュリティスキャン**：MCP サーバー設定、エージェントのスキル・指示ファイル（プロンプトインジェクション、ツールポイズニング、データ流出）、A2A Agent Card、ML モデル・推論ランタイム、LLM ゲートウェイ、ガードレール、依存関係（npm、Python、Rust、Go）、CI ワークフロー、コンテナ、IaC、Snowflake。
- **AI 最適化（`remmap optimize`、`OPT001`–`OPT019`）**：MCP ツールスキーマ肥大化、`CLAUDE.md`/`AGENTS.md`/`SKILL.md` のコンテキスト冗長、プロンプトキャッシュ未設定、`max_tokens` 未設定、無制限エージェントループ、単純タスクへのフロンティアモデル過剰利用、逐次 LLM ループ、RAG 取得肥大化を検出し、トークン・コスト削減見込みを算出。
- **決定的ワークロードオフロード（`OPT017`–`OPT019`）**：検証・パース・算術・ソート・静的ルーティングなど LLM 不要なターンに対し **0–100 の決定的オフロードスコア** と 3 層ルーティング提案（決定的コード → 小型/ローカルモデル → フロンティア LLM）を提示。
- **AST 検証済み自動修正（`remmap fix`）**：セキュリティおよび最適化（`OPT005`、`OPT009`、`OPT010` を含む）の安全な自動修正を適用。
- **モジュラールールパック＆ライブ同期（`remmap rules`）**：`remmap-pack.yaml` による独自ルールパック作成・検証・テスト、`.remmap.toml` の `[rules]` 合成、[remmap.com/rules](https://remmap.com/rules) からの暗号検証済み `pulse-threats` / `ai-optimization` 同期（オフラインフォールバック対応）。
- **ランタイム保護**：`remmap.embed` Python API（`allow` / `warn` / `deny`）、`remmap mcp-guard` オフライン stdio プロキシ、`remmap hook pre-tool-use`（既定は監視のみ、`.remmap.toml` `[runtime]` の `mode = "enforce"` でブロック有効化）。

## リンク

- 日本語概要：[remmap.com/languages/ja](https://remmap.com/languages/ja) · 日本語サイト診断：[remmap.com/ja](https://remmap.com/ja)
- ライブルール：[remmap.com/rules](https://remmap.com/rules) · 動画デモ：[remmap.com/demos](https://remmap.com/demos) · 脅威動向：[remmap.com/pulse](https://remmap.com/pulse) · グローバル指数：[remmap.com/index](https://remmap.com/index)
- 公式英語ドキュメント：[README.md](README.md) · [インストール](docs/INSTALL.md) · [ルールパック仕様](docs/MODULAR-RULEPACKS-SPEC.md) · [組み込みガイド](docs/EMBEDDING.md)
