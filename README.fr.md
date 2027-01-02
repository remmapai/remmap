# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> Le fichier [README.md](README.md) et la documentation en anglais font référence.

**L’IA pour l’IA : une CLI open-source de sécurité et d’optimisation qui va au-delà de MCP. Vérifiez les compétences des agents, les fichiers d’instructions, les cartes d’agents A2A, les prompts, les passerelles LLM, les fichiers de modèles, les workflows CI et les serveurs MCP.**

Zéro dépendance à l'exécution (Python 3.10+ ; analyseur TOML intégré pour Python 3.10). Export natif **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`) et marquage **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** sur toutes les sous-commandes.

## Démarrage rapide

```bash
# Installer depuis PyPI (ou exécuter sans installation avec uvx)
pip install remmap
# ou
uvx remmap scan .

# Binaire autonome (macOS/Linux, sans Python, avec vérification SHA-256)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# Découvrir et auditer hors ligne les agents IA, configurations MCP et skills
remmap scan --agents

# Lancer l'audit d'optimisation IA et de déchargement déterministe (OPT001-OPT019 + score 0-100)
remmap optimize .

# Synchroniser les packs de règles en direct vérifiés cryptographiquement (pulse-threats et ai-optimization)
remmap rules sync
```

## Configuration en 30 secondes

```bash
pip install remmap
remmap init
```

`remmap init` inspecte votre dépôt et écrit une configuration minimale à versions épinglées :

- **Dépôts GitHub** : génère `.github/workflows/remmap.yml` épinglé au SHA complet du commit de version et téléverse le SARIF vers GitHub Code Scanning.
- **Dépôts GitLab** : ajoute un `include` du composant CI/CD RemMap épinglé à la version publiée sans écraser `.gitlab-ci.yml`.
- **pre-commit** : ajoute `remmap-scan` à `.pre-commit-config.yaml`.

Exécutez `remmap init --dry-run` pour prévisualiser chaque modification ; ajoutez `--integrations` pour enregistrer aussi le hook Claude Code et le serveur MCP RemMap.

## Fonctionnalités clés (v0.28.4 · 11 modules · 942 règles)

- **Sécurité IA** : serveurs MCP, skills et instructions d'agents (injection de prompt, tool poisoning, exfiltration), A2A Agent Cards, modèles ML et runtimes d'inférence, passerelles LLM, garde-fous, dépendances (npm, Python, Rust, Go), CI, conteneurs, IaC et Snowflake.
- **Optimisation IA (`remmap optimize`, `OPT001`–`OPT019`)** : détecte les schémas MCP surdimensionnés, le contexte superflu dans `CLAUDE.md`/`AGENTS.md`/`SKILL.md`, l'absence de prompt caching, l'absence de plafond `max_tokens`, les boucles sans borne, la surutilisation de modèles frontier, les boucles LLM séquentielles et le gonflement RAG, avec estimations déterministes d'économies.
- **Déchargement déterministe (`OPT017`–`OPT019`)** : calcule un **score de déchargement déterministe de 0 à 100** et recommande un routage à 3 niveaux (code déterministe → petit modèle local → LLM frontier) lorsqu'un appel LLM effectue de la validation, du parsing, de l'arithmétique, du tri ou du routage statique.
- **Correctifs automatiques vérifiés par AST (`remmap fix`)** : remédiations sûres pour la sécurité et l'optimisation (dont `OPT005`, `OPT009`, `OPT010`).
- **Packs modulaires et synchronisation en direct (`remmap rules`)** : packs `remmap-pack.yaml` (`init` / `validate` / `test`), composition `[rules]` dans `.remmap.toml` et synchronisation vérifiée depuis [remmap.com/rules](https://remmap.com/rules) (`pulse-threats` et `ai-optimization`) avec repli hors ligne.
- **Protection à l'exécution** : API Python `remmap.embed` (`allow` / `warn` / `deny`), proxy stdio hors ligne `remmap mcp-guard` et `remmap hook pre-tool-use` (mode observation par défaut ; blocage activé via `mode = "enforce"` dans `[runtime]`).

## Liens

- Aperçu en français : [remmap.com/languages/fr](https://remmap.com/languages/fr) · Vérificateur web : [remmap.com/fr](https://remmap.com/fr)
- Règles en direct : [remmap.com/rules](https://remmap.com/rules) · Démos : [remmap.com/demos](https://remmap.com/demos) · Pulse : [remmap.com/pulse](https://remmap.com/pulse) · Indice mondial : [remmap.com/index](https://remmap.com/index)
- Documentation anglaise complète : [README.md](README.md) · [Installation](docs/INSTALL.md) · [Spécification des packs](docs/MODULAR-RULEPACKS-SPEC.md) · [Guide d'intégration](docs/EMBEDDING.md)
