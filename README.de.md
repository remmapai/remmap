# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> Die englische [README.md](README.md) und die englische Dokumentation sind die maßgebliche Referenz.

**KI für KI: ein Open-Source-CLI für Sicherheit und Optimierung, das über MCP hinausgeht. Prüfen Sie Agenten-Skills, Anweisungsdateien, A2A-Agentenkarten, Prompts, LLM-Gateways, Modelldateien, CI-Workflows und MCP-Server.**

Keine Laufzeitabhängigkeiten (Python 3.10+; gebündelter TOML-Parser für Python 3.10). Native Ausgabe in **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`) sowie **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** in allen Unterbefehlen.

## Schnellstart

```bash
# Über PyPI installieren (oder direkt mit uvx ausführen)
pip install remmap
# oder
uvx remmap scan .

# Eigenständige Einzeldatei-Binary (macOS/Linux, ohne Python, SHA-256-geprüft)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# KI-Agenten-, MCP- und Skill-Konfigurationen automatisch erkennen und offline prüfen
remmap scan --agents

# KI-Optimierung & deterministisches Workload-Offloading prüfen (OPT001-OPT019 + Score 0-100)
remmap optimize .

# Kryptografisch geprüfte Live-Regelpakete synchronisieren (pulse-threats & ai-optimization)
remmap rules sync
```

## Einrichtung in 30 Sekunden

```bash
pip install remmap
remmap init
```

`remmap init` erkennt das Repository und erzeugt eine gepinnte Minimalkonfiguration:

- **GitHub-Repositories**: erstellt `.github/workflows/remmap.yml`, gepinnt auf den vollständigen Release-Commit-SHA, inkl. SARIF-Upload zu GitHub Code Scanning.
- **GitLab-Repositories**: ergänzt ein gepinntes `include` der RemMap-GitLab-CI/CD-Komponente, ohne eine bestehende `.gitlab-ci.yml` zu überschreiben.
- **pre-commit**: fügt `remmap-scan` zu `.pre-commit-config.yaml` hinzu.

Mit `remmap init --dry-run` prüfen Sie jede Änderung vorab; `--integrations` registriert zusätzlich den Claude-Code-Hook und den RemMap-MCP-Server.

## Kernfunktionen (v0.28.4 · 11 Module · 942 Regeln)

- **KI-Sicherheit**: Prüfung von MCP-Servern, Agenten-Skills und Instruktionen (Prompt-Injection, Tool-Poisoning, Datenexfiltration), A2A Agent Cards, ML-Modellen und Serving-Runtimes, LLM-Gateways, Guardrails, Abhängigkeiten (npm, Python, Rust, Go), CI, Containern, IaC und Snowflake.
- **KI-Optimierung (`remmap optimize`, `OPT001`–`OPT019`)**: erkennt aufgeblähte MCP-Tool-Schemas, Kontext-Ballast in `CLAUDE.md`/`AGENTS.md`/`SKILL.md`, fehlendes Prompt-Caching, fehlende `max_tokens`-Limits, unbegrenzte Agenten-Schleifen, unnötige Frontier-Modelle, sequenzielle LLM-Schleifen und RAG-Überladung samt deterministischer Token-/Kostenschätzung.
- **Deterministisches Workload-Offloading (`OPT017`–`OPT019`)**: berechnet einen **Offload-Score (0–100)** mit 3-Stufen-Routing-Empfehlung (deterministischer Code → kleines/lokales Modell → Frontier-LLM) für LLM-Aufrufe, die rein deterministisches Parsen, Validieren, Rechnen, Sortieren oder statisches Routing ausführen.
- **AST-geprüfte Auto-Fixer (`remmap fix`)**: sichere automatische Korrekturen für Sicherheit und Optimierung (u. a. `OPT005`, `OPT009`, `OPT010`).
- **Modulare Regelpakete & Live-Sync (`remmap rules`)**: `remmap-pack.yaml` (`init` / `validate` / `test`), `[rules]`-Komposition in `.remmap.toml` und kryptografisch geprüfte Synchronisation von [remmap.com/rules](https://remmap.com/rules) (`pulse-threats` und `ai-optimization`) mit Offline-Fallback.
- **Laufzeitschutz**: Python-API `remmap.embed` (`allow` / `warn` / `deny`), Offline-stdio-Proxy `remmap mcp-guard` und `remmap hook pre-tool-use` (standardmäßig nur Beobachtung; Blockieren über `mode = "enforce"` in `[runtime]`).

## Links

- Deutsche Übersicht: [remmap.com/languages/de](https://remmap.com/languages/de) · Website-Checker: [remmap.com/de](https://remmap.com/de)
- Live-Regeln: [remmap.com/rules](https://remmap.com/rules) · Demos: [remmap.com/demos](https://remmap.com/demos) · Pulse: [remmap.com/pulse](https://remmap.com/pulse) · Globaler Index: [remmap.com/index](https://remmap.com/index)
- Vollständige englische Dokumentation: [README.md](README.md) · [Installation](docs/INSTALL.md) · [Rulepack-Spezifikation](docs/MODULAR-RULEPACKS-SPEC.md) · [Integrationsleitfaden](docs/EMBEDDING.md)
