# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> El archivo [README.md](README.md) y la documentación en inglés son la referencia canónica.

**IA para IA: una CLI open-source de seguridad y optimización que va más allá de MCP. Compruebe habilidades de agentes, archivos de instrucciones, tarjetas de agentes A2A, prompts, pasarelas LLM, archivos de modelos, flujos de trabajo de CI y servidores MCP.**

Cero dependencias en tiempo de ejecución (Python 3.10+; incluye analizador TOML integrado para Python 3.10). Soporte nativo para **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`) y etiquetado **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** en todos los subcomandos.

## Inicio rápido

```bash
# Instalar desde PyPI (o ejecutar sin instalar con uvx)
pip install remmap
# o
uvx remmap scan .

# Binario independiente (macOS/Linux, sin Python, con verificación SHA-256)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# Descubrir y auditar offline agentes IA, configuraciones MCP y skills
remmap scan --agents

# Ejecutar auditoría de optimización IA y descarga determinista (OPT001-OPT019 + puntaje 0-100)
remmap optimize .

# Sincronizar paquetes de reglas en vivo con verificación criptográfica (pulse-threats y ai-optimization)
remmap rules sync
```

## Configuración en 30 segundos

```bash
pip install remmap
remmap init
```

`remmap init` inspecciona el repositorio y escribe una configuración mínima con versiones fijadas:

- **Repositorios de GitHub**: genera `.github/workflows/remmap.yml` fijado al SHA completo del commit de la versión y sube SARIF a GitHub Code Scanning.
- **Repositorios de GitLab**: añade un `include` del componente CI/CD de RemMap fijado a la versión publicada sin sobrescribir `.gitlab-ci.yml`.
- **pre-commit**: añade `remmap-scan` a `.pre-commit-config.yaml`.

Use `remmap init --dry-run` para previsualizar cada cambio y `--integrations` para registrar el hook de Claude Code y el servidor MCP de RemMap.

## Capacidades principales (v0.28.4 · 11 módulos · 942 reglas)

- **Seguridad IA**: auditoría de servidores MCP, skills e instrucciones de agentes (inyección de prompts, tool poisoning, exfiltración), A2A Agent Cards, modelos ML y runtimes de inferencia, gateways LLM, guardrails, dependencias (npm, Python, Rust, Go), CI, contenedores, IaC y Snowflake.
- **Optimización IA (`remmap optimize`, `OPT001`–`OPT019`)**: detecta esquemas MCP inflados, desperdicio de contexto en `CLAUDE.md`/`AGENTS.md`/`SKILL.md`, ausencia de prompt caching, falta de límites `max_tokens`, bucles sin cota, uso excesivo de modelos frontera, bucles LLM secuenciales y sobrecarga RAG con estimaciones deterministas de ahorro.
- **Descarga determinista de cargas (`OPT017`–`OPT019`)**: calcula un **puntaje determinista de 0 a 100** y recomienda enrutamiento en 3 niveles (código determinista → modelo pequeño/local → LLM frontera) cuando un turno LLM hace validación, parseo, aritmética, ordenación o enrutamiento estático.
- **Corrección automática verificada por AST (`remmap fix`)**: remediaciones seguras de seguridad y optimización (incluyendo `OPT005`, `OPT009`, `OPT010`).
- **Paquetes modulares y sincronización en vivo (`remmap rules`)**: paquetes `remmap-pack.yaml` (`init` / `validate` / `test`), composición `[rules]` en `.remmap.toml` y sincronización verificada desde [remmap.com/rules](https://remmap.com/rules) (`pulse-threats` y `ai-optimization`) con respaldo offline.
- **Protección en tiempo de ejecución**: API Python `remmap.embed` (`allow` / `warn` / `deny`), proxy stdio offline `remmap mcp-guard` y `remmap hook pre-tool-use` (solo observación por defecto; bloquee con `mode = "enforce"` en `[runtime]`).

## Enlaces

- Resumen en español: [remmap.com/languages/es](https://remmap.com/languages/es) · Verificador web: [remmap.com/es](https://remmap.com/es)
- Reglas en vivo: [remmap.com/rules](https://remmap.com/rules) · Demos: [remmap.com/demos](https://remmap.com/demos) · Pulse: [remmap.com/pulse](https://remmap.com/pulse) · Índice global: [remmap.com/index](https://remmap.com/index)
- Documentación completa en inglés: [README.md](README.md) · [Instalación](docs/INSTALL.md) · [Especificación de rulepacks](docs/MODULAR-RULEPACKS-SPEC.md) · [Guía de integración](docs/EMBEDDING.md)
