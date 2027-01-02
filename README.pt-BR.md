# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> O [README.md](README.md) e a documentação em inglês são a referência canônica.

**IA para IA: uma CLI open-source de segurança e otimização que vai além do MCP. Verifique habilidades de agentes, arquivos de instruções, cartões de agentes A2A, prompts, gateways de LLM, arquivos de modelos, fluxos de trabalho de CI e servidores MCP.**

Zero dependências em tempo de execução (Python 3.10+; inclui parser TOML embutido para Python 3.10). Suporte nativo a **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`) e marcação **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** em todos os subcomandos.

## Início rápido

```bash
# Instalar pelo PyPI (ou executar com uvx)
pip install remmap
# ou
uvx remmap scan .

# Binário único independente (macOS/Linux, sem Python, com verificação SHA-256)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# Descobrir e auditar offline agentes de IA, configurações MCP e skills
remmap scan --agents

# Executar auditoria de otimização de IA e descarga determinística (OPT001-OPT019 + nota 0-100)
remmap optimize .

# Sincronizar rulepacks ao vivo com verificação criptográfica (pulse-threats e ai-optimization)
remmap rules sync
```

## Configuração em 30 segundos

```bash
pip install remmap
remmap init
```

`remmap init` detecta o repositório e cria uma configuração mínima com versões fixadas:

- **Repositórios GitHub**: gera `.github/workflows/remmap.yml` fixado ao SHA completo do commit de release e envia SARIF para o GitHub Code Scanning.
- **Repositórios GitLab**: adiciona um `include` do componente CI/CD do RemMap fixado à versão publicada sem sobrescrever `.gitlab-ci.yml`.
- **pre-commit**: adiciona `remmap-scan` em `.pre-commit-config.yaml`.

Use `remmap init --dry-run` para visualizar cada alteração e `--integrations` para registrar o hook do Claude Code e o servidor MCP do RemMap.

## Principais recursos (v0.28.4 · 11 módulos · 942 regras)

- **Segurança de IA**: servidores MCP, skills e instruções de agentes (injeção de prompt, tool poisoning, exfiltração), A2A Agent Cards, modelos ML e runtimes de inferência, gateways LLM, guardrails, dependências (npm, Python, Rust, Go), CI, contêineres, IaC e Snowflake.
- **Otimização de IA (`remmap optimize`, `OPT001`–`OPT019`)**: detecta schemas MCP inflados, desperdício de contexto em `CLAUDE.md`/`AGENTS.md`/`SKILL.md`, falta de prompt caching, ausência de `max_tokens`, loops sem limite, uso excessivo de modelos frontier, loops LLM sequenciais e sobrecarga RAG com estimativas determinísticas de economia.
- **Descarga determinística de carga (`OPT017`–`OPT019`)**: calcula uma **pontuação determinística de 0 a 100** e recomenda roteamento em 3 camadas (código determinístico → modelo pequeno/local → LLM frontier) quando um turno LLM faz validação, parsing, aritmética, ordenação ou roteamento estático.
- **Correção automática validada por AST (`remmap fix`)**: remediações seguras de segurança e otimização (incluindo `OPT005`, `OPT009`, `OPT010`).
- **Rulepacks modulares e sincronização ao vivo (`remmap rules`)**: pacotes `remmap-pack.yaml` (`init` / `validate` / `test`), composição `[rules]` no `.remmap.toml` e sincronização verificada de [remmap.com/rules](https://remmap.com/rules) (`pulse-threats` e `ai-optimization`) com fallback offline.
- **Proteção em tempo de execução**: API Python `remmap.embed` (`allow` / `warn` / `deny`), proxy stdio offline `remmap mcp-guard` e `remmap hook pre-tool-use` (observação por padrão; bloqueio com `mode = "enforce"` em `[runtime]`).

## Links

- Visão geral em português: [remmap.com/languages/pt-BR](https://remmap.com/languages/pt-BR) · Verificador web: [remmap.com/pt](https://remmap.com/pt)
- Regras ao vivo: [remmap.com/rules](https://remmap.com/rules) · Demos: [remmap.com/demos](https://remmap.com/demos) · Pulse: [remmap.com/pulse](https://remmap.com/pulse) · Índice global: [remmap.com/index](https://remmap.com/index)
- Documentação completa em inglês: [README.md](README.md) · [Instalação](docs/INSTALL.md) · [Especificação de rulepacks](docs/MODULAR-RULEPACKS-SPEC.md) · [Guia de incorporação](docs/EMBEDDING.md)
