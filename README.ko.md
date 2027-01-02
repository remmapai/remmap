# RemMap

Languages: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md) · [Français](README.fr.md)

> 영어 [README.md](README.md) 및 영어 문서가 공식 기준 문서입니다.

**AI를 위한 AI: MCP를 넘어서는 오픈소스 보안 및 최적화 CLI입니다. 에이전트 스킬, 지침 파일, A2A 에이전트 카드, 프롬프트, LLM 게이트웨이, 모델 파일, CI 워크플로 및 MCP 서버를 확인하세요.**

런타임 의존성 0개(Python 3.10+, Python 3.10용 TOML 파서 내장). 모든 하위 명령에서 **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding**(`class_uid: 2001`), **OWASP Agentic Top 10(`ASI01`–`ASI10`) / OWASP MCP Top 10(`MCP01`–`MCP10`)** 태깅을 기본 지원합니다.

## 빠른 시작

```bash
# PyPI에서 설치 (또는 uvx로 바로 실행)
pip install remmap
# 또는
uvx remmap scan .

# 독립 실행 단일 바이너리 (macOS/Linux, Python 불필요, SHA-256 검증)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# 머신과 저장소의 AI 에이전트, MCP 설정 및 스킬 자동 탐지 후 오프라인 감사
remmap scan --agents

# AI 최적화 및 결정론적 워크로드 오프로드 스캔 (OPT001-OPT019 + 0-100 오프로드 점수)
remmap optimize .

# 암호화 검증된 라이브 룰팩(pulse-threats, ai-optimization) 동기화
remmap rules sync
```

## 30초 저장소 설정

```bash
pip install remmap
remmap init
```

`remmap init`은 저장소를 감지해 버전이 고정된 최소 구성을 생성합니다:

- **GitHub 저장소**: 전체 릴리스 commit SHA에 고정된 `.github/workflows/remmap.yml` 작성 및 GitHub Code Scanning SARIF 업로드.
- **GitLab 저장소**: 기존 `.gitlab-ci.yml`을 덮어쓰지 않고 고정 버전의 RemMap CI/CD 컴포넌트 include 추가.
- **pre-commit**: `.pre-commit-config.yaml`에 `remmap-scan` 항목 추가.

`remmap init --dry-run`으로 변경 사항을 미리 확인할 수 있으며, `--integrations`로 Claude Code 훅과 MCP 서버도 등록할 수 있습니다.

## 주요 기능 (v0.28.4 · 11개 모듈 · 942개 규칙)

- **AI 보안 스캐닝**: MCP 서버 구성, 에이전트 스킬·지침 파일(프롬프트 인젝션, 도구 포이즈닝, 데이터 유출), A2A Agent Card, ML 모델/서빙 런타임, LLM 게이트웨이, 가드레일, 패키지 매니페스트(npm, Python, Rust, Go), CI 워크플로, 컨테이너, IaC 및 Snowflake.
- **AI 최적화 (`remmap optimize`, `OPT001`–`OPT019`)**: MCP 도구 스키마 비대화, `CLAUDE.md`/`AGENTS.md`/`SKILL.md` 컨텍스트 낭비, 프롬프트 캐싱 누락, `max_tokens` 상한 누락, 무제한 루프, 단순 작업의 프런티어 모델 과다 사용, 순차 LLM 루프 및 RAG 검색 비대화를 탐지하고 결정론적 토큰/비용 절감 추정치를 제공합니다.
- **결정론적 워크로드 오프로드 (`OPT017`–`OPT019`)**: 검증·파싱·산술·정렬·정적 라우팅처럼 코드로 처리할 수 있는 LLM 턴에 **0–100 결정론적 오프로드 점수**와 3단계 라우팅 권장안(결정론적 코드 → 소형/로컬 모델 → 프런티어 LLM)을 제시합니다.
- **AST 검증 자동 수정 (`remmap fix`)**: 보안 및 최적화(`OPT005`, `OPT009`, `OPT010` 포함)의 안전한 자동 수정을 제공합니다.
- **모듈식 룰팩 및 라이브 동기화 (`remmap rules`)**: `remmap-pack.yaml` 커스텀 룰팩(`init` / `validate` / `test`), `.remmap.toml` `[rules]` 구성, [remmap.com/rules](https://remmap.com/rules)의 `pulse-threats` 및 `ai-optimization` 암호화 검증 동기화(오프라인 폴백 지원).
- **런타임 보호**: `remmap.embed` Python API(`allow` / `warn` / `deny`), `remmap mcp-guard` 오프라인 stdio 프록시, `remmap hook pre-tool-use`(기본 관찰 모드, `.remmap.toml` `[runtime]`의 `mode = "enforce"`로 차단 활성화).

## 링크

- 한국어 개요: [remmap.com/languages/ko](https://remmap.com/languages/ko) · 한국어 사이트 체커: [remmap.com/ko](https://remmap.com/ko)
- 라이브 룰: [remmap.com/rules](https://remmap.com/rules) · 비디오 데모: [remmap.com/demos](https://remmap.com/demos) · 위협 피드: [remmap.com/pulse](https://remmap.com/pulse) · 글로벌 지수: [remmap.com/index](https://remmap.com/index)
- 전체 영어 문서: [README.md](README.md) · [설치 가이드](docs/INSTALL.md) · [룰팩 사양](docs/MODULAR-RULEPACKS-SPEC.md) · [임베딩 가이드](docs/EMBEDDING.md)
