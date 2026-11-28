<div align="center">

<img src="app/web/agentic-soc-banner.svg" alt="Agentic SOC — ROOT, L1, L2, L3 investigation pipeline and evidence audit trail" width="100%" />

# Agentic SOC

**Evidence first. Investigations auditable. Responses human-controlled.**

보안 이벤트를 조사하는 **Docker 기반 Agentic SOC PoC**입니다.  
ROOT → L1 → L2 → L3 역할별 AI 분석, 읽기 전용 Harness 도구, 근거를 추적할 수 있는 Fact·Finding 원장을 하나의 웹 UI에서 시연합니다.

[Portfolio](https://harkjindev.github.io/Agentic-SOC/)

[![CI](https://img.shields.io/github/actions/workflow/status/HarkjinDev/Agentic-SOC/ci.yml?branch=main&label=checks&style=flat-square)](https://github.com/HarkjinDev/Agentic-SOC/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-v1.0.2-2563eb?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square)
![Scope](https://img.shields.io/badge/scope-synthetic%20PoC-64748b?style=flat-square)

[Overview](#overview) · [Quick start](#quick-start) · [Usage](#usage) · [Web UI](#web-ui--실제-화면-구성-v102) · [Architecture](#architecture) · [Cases](#cases) · [Verification](#verification) · [Safety](#safety--scope)

</div>

## Overview

기존 SOC의 규칙 기반 탐지 이후 단계에 **AI 기반 조사 및 증거 검증 과정**을 더하는 실험적 프로젝트입니다. 

목표는 AI 모델이 단독으로 침해를 확정하는 것이 아니라, **무슨 근거를 보고 어떤 판단을 내렸는지** 사람이 확인할 수 있도록 만드는 것입니다.

| 핵심 요소 | 구현 내용 |
| --- | --- |
| **Role-based investigation** | ROOT / L1 / L2 / L3 단계별 분석 및 역할별 모델 라우팅 |
| **Evidence-first reasoning** | 허용된 Evidence ID를 바탕으로 Fact·Finding과 변경 이력 관리 |
| **Read-only Harness** | 보안 이벤트를 조회·분석하는 제한된 도구 호출과 감사 기록 |
| **Reproducible cases** | 계정 탈취·내부 이동, 정보유출 의심, Password Spraying 합성 시나리오 3개 |
| **Multi-provider models** | Gemini, OpenRouter, OpenAI, Anthropic, 로컬·원격 Ollama |
| **Auditable reports** | Timeline, Tool/Skill 사용 내역, Markdown 보고서 내보내기 |

## Quick start

**요구사항:** Git, Docker Desktop 또는 Docker Engine + Compose v2, Python 3.12 이상 권장. 

Docker 이미지 다운로드를 위한 네트워크가 필요합니다. 아래 명령은 **macOS / Linux** 기준입니다.

```bash
git clone https://github.com/HarkjinDev/Agentic-SOC.git
cd Agentic-SOC

# 첫 설치: 관리자 토큰·암호화 키·독립 Docker 볼륨 생성
python3 scripts/init_env.py

# 웹 UI + Docker Agent 실행
docker compose --profile agent up -d --build

# 최초 빈 DB와 3개 시나리오 확인
python3 scripts/check_install.py --expect-empty
```

**웹 UI:** [http://127.0.0.1:8000](http://127.0.0.1:8000)

> [!TIP]
> `scripts/init_env.py`는 설치별로 고유한 `.env`와 Docker 프로젝트·볼륨 이름을 생성합니다. **기존 `.env`는 덮어쓰지 않습니다.** 새 설치를 재현하려면 이전 설치 폴더를 복사하지 말고 새로 clone하세요.

포트 `8000`이 이미 사용 중이라면 `.env`에서 `SOC_HTTP_PORT=8001`로 변경하세요. 이때 확인 명령도 다음처럼 지정합니다.

```bash
python3 scripts/check_install.py --url http://127.0.0.1:8001 --expect-empty
```

## Usage

웹 UI에서 다음 순서로 합성 사건 분석을 실행할 수 있습니다.

1. **환경 설정**에서 로컬 `.env`에 생성된 `SOC_ADMIN_TOKEN`을 입력합니다.
2. Gemini, OpenRouter 등 사용할 모델 제공자를 선택하고 **본인의 API 키**를 등록합니다.
3. ROOT / L1 / L2 / L3 역할별 모델 ID를 설정하고 연결을 확인합니다.
4. **케이스 분석**에서 제공된 시나리오를 선택한 뒤 Docker Agent 엔진으로 실행합니다.
5. 완료 후 **Timeline → Fact / Finding → Tools / Skills → Markdown 보고서**를 확인합니다.

API 키는 웹에서 등록할 수 있으며 저장된 원문은 화면에 다시 표시되지 않습니다. 

외부 모델 사용 시 **요금·호출 한도·제공자 정책**이 적용됩니다.

<details>
<summary><strong>외부 API 키 없이 기능 확인하기</strong></summary>

모델 추론 없이 합성 사건의 읽기 전용 Tool 분석을 확인할 수 있습니다.

```bash
python3 scripts/smoke_portfolio_cases.py
```

이 검사는 **유료 모델 호출 결과를 재현하는 검사가 아닙니다.** 실제 ROOT/L1/L2/L3 추론은 별도 모델 연결이 필요합니다.

</details>

<details>
<summary><strong>로컬 Ollama와 함께 실행하기</strong></summary>

Compose의 선택적 Ollama 프로필을 사용하려면 다음 명령으로 실행합니다.

```bash
docker compose --profile agent --profile ollama up -d --build
```

Ollama 모델 설치·실행 준비 및 역할별 모델 선택은 별도로 필요합니다. 기존 호스트 Ollama 또는 원격 Ollama API 연결도 웹 설정에서 구성할 수 있습니다.

</details>

## Web UI — 실제 화면 구성 (v1.0.2)

아래는 로컬에서 실행한 **Agentic SOC v1.0.2**의 화면을 기준으로 정리한 기능 구성입니다. 

| 화면 | 실제 UI 기능 및 구성 |
| --- | --- |
| **01 · 대시보드** | 전체 케이스 수, Skill 수(로컬 16·외부 818), L1/L2/L3 분석 단계, 실행 중 Agent 및 최근 활동 확인 |
| **02 · 케이스·이벤트** | 합성 시나리오 3개 또는 JSON 직접 입력, Docker Agent / Demo rules 엔진, Sequential / Coordinator 선택, 타임라인·Finding·Markdown 보고서 확인 |
| **03 · 모델 평가** | L1/L2/L3 레벨별 모델 실행 기록과 성능 비교, 케이스별 완료 분석 비교 |
| **04 · Skill 라이브러리** | 총 834개 Skill 검색·필터링, 로컬/Upstream 구분, Skill 내용 및 접근 정책 확인 |
| **05 · ATT&CK 라이브러리** | 오프라인 Enterprise ATT&CK 기법 검색, 전술 필터, 기법 ID·설명 확인 |
| **06 · 환경 설정** | Ollama, OpenAI, Anthropic, Gemini, OpenRouter 제공자 선택, ROOT/L1/L2/L3 모델 구성, API 키·연결 상태·읽기 전용 도구 확인 |

### 실제 웹 UI 스크린샷

<table>
  <tr>
    <td align="center" width="33%"><strong>01 · 대시보드</strong><br/><a href="app/web/screenshots/01-dashboard.jpg"><img src="app/web/screenshots/01-dashboard.jpg" alt="Agentic SOC 대시보드 — 운영 현황, 분석 흐름 및 실행 중 Agent" width="100%"/></a></td>
    <td align="center" width="33%"><strong>02 · 케이스 분석</strong><br/><a href="app/web/screenshots/02-case-analysis.jpg"><img src="app/web/screenshots/02-case-analysis.jpg" alt="Agentic SOC 케이스 분석 — 샘플 시나리오, 실행 엔진, 분석 타임라인" width="100%"/></a></td>
    <td align="center" width="33%"><strong>03 · 모델 평가</strong><br/><a href="app/web/screenshots/03-model-evaluation.jpg"><img src="app/web/screenshots/03-model-evaluation.jpg" alt="Agentic SOC 모델 평가 — 레벨별 성능 및 케이스별 비교" width="100%"/></a></td>
  </tr>
  <tr>
    <td align="center"><strong>04 · Skill 라이브러리</strong><br/><a href="app/web/screenshots/04-skill-library.jpg"><img src="app/web/screenshots/04-skill-library.jpg" alt="Agentic SOC Skill 라이브러리 — 스킬 검색 및 접근 정책" width="100%"/></a></td>
    <td align="center"><strong>05 · ATT&CK 라이브러리</strong><br/><a href="app/web/screenshots/05-attack-library.jpg"><img src="app/web/screenshots/05-attack-library.jpg" alt="Agentic SOC ATT&CK 라이브러리 — 오프라인 기법 검색" width="100%"/></a></td>
    <td align="center"><strong>06 · 환경 설정</strong><br/><a href="app/web/screenshots/06-model-settings.jpg"><img src="app/web/screenshots/06-model-settings.jpg" alt="Agentic SOC 환경 설정 — 모델 제공자, 역할별 모델 및 도구 상태" width="100%"/></a></td>
  </tr>
</table>

<sub>각 이미지를 클릭하면 원본 크기로 확인할 수 있습니다. 화면은 로컬 PoC의 캡처이며 운영 데이터나 실제 위협 탐지 실적을 뜻하지 않습니다.</sub>

**화면 구성 해석 시 주의:** 스크린샷의 '로컬 API 연결됨'은 웹 앱과 로컬 API 사이의 연결 상태이며, 외부 LLM API 요청이나 모든 Agent 분석의 성공을 뜻하지 않습니다. 실행 이력이 없는 초기 설치에서는 케이스 수 및 모델 평가 차트가 비어 있을 수 있습니다. 화면의 Skill 카탈로그 등록 수와 실제 자동 실행 허용 범위도 서로 다릅니다.

## Architecture

```mermaid
flowchart LR
    A["Synthetic SOC events<br/>CASE 1 · CASE 2 · CASE 3"] --> B["FastAPI / Web UI"]
    B --> C["ROOT<br/>Plan & coordinate"]
    C --> D["L1<br/>Triage"]
    D --> E["L2<br/>Investigate"]
    E --> F["L3<br/>Review"]
    E <--> G["Read-only Harness<br/>Tools · Skills"]
    G --> H[("Evidence / ATT&CK")]
    D --> I[("Fact · Finding<br/>Revision ledger")]
    E --> I
    F --> I
    I --> J["Timeline / Markdown report"]
```

<sub>구조를 이해하기 위한 개념도입니다. 실제 실행 경로는 Coordinator / Sequential 설정과 시나리오에 따라 달라질 수 있습니다.</sub>

| 구성 요소 | 역할 |
| --- | --- |
| **ROOT** | 사건 조사 계획과 단계별 수행을 조정 |
| **L1** | 입력 이벤트 정리 및 초기 트리아지 |
| **L2** | Tool·Skill 기반 추가 분석과 증거 상관관계 검토 |
| **L3** | 근거와 추론의 한계 검토, 최종 보고서 품질 점검 |
| **Harness** | 허용된 읽기 전용 도구, 호출 범위와 감사 기록 |
| **Fact / Finding** | 원시 근거와 분석적 판단을 구분하여 기록 |

이 구현은 **ROOT/L1/L2/L3 단계형 PoC**입니다. 

## Cases

| 시나리오 | 제공 파일 | 확인하려는 가설 |
| --- | --- | --- |
| **CASE-IDENTITY-001** | `samples/portfolio-identity-001.json` | VPN·MFA 로그인, Windows 인증, 원격 접속 및 프로세스 실행의 연관성 |
| **CASE-EXFIL-002** | `samples/portfolio-exfil-002.json` | 대용량 외부 업로드, 압축 도구, DLP 이벤트와 정상 업무 가능성 |
| **CASE-AUTH-003** | `samples/portfolio-auth-003.json` | 여러 계정의 인증 실패 후 성공과 Password Spraying 가능성 |

시나리오의 IP·계정·도메인과 이벤트는 **합성 테스트 데이터**입니다. 

단순한 시간적 인접성이나 같은 출발지 IP만으로 공격자의 동일성 또는 실제 침해를 확정하지 않습니다.

## Evidence & outputs

분석 결과는 최종 답변 한 줄이 아니라 **검증 가능한 조사 기록**으로 확인할 수 있도록 구성했습니다.

- **Timeline:** 역할별 수행 흐름과 호출 이력
- **Fact ledger:** 입력 증거로 확인된 사실과 Evidence ID
- **Finding ledger:** 분석 판단, 신뢰도 및 Revision
- **Tool / Skill trace:** 조사에 사용한 도구와 Skill
- **ATT&CK hypotheses:** 관측 행위에 대한 전술·기법 후보
- **Markdown export:** 사건별 보고서 저장

## Repository structure

```text
Agentic-SOC/
├── app/                     # FastAPI, Web UI, orchestration, Fact/Finding
├── agents/                  # Docker Agent configuration
├── samples/                 # 3 synthetic investigation cases
├── skills/
│   ├── local/               # 16 project-local Skills
│   └── upstream/            # 818 third-party Skills
├── attack-data/             # Offline MITRE ATT&CK data
├── scripts/                 # Init, install check, smoke tests
├── tests/                   # Regression and clean-install tests
├── app/web/                 # Web UI and README visual assets
├── .github/workflows/       # Continuous integration
├── compose.yaml
├── Dockerfile
└── README.md
```

## Verification

GitHub Actions는 외부 모델 API 비용을 발생시키지 않고 **테스트·새 설치 설정·Docker Compose·웹 API·빈 DB**를 검사합니다.

[![CI](https://img.shields.io/github/actions/workflow/status/HarkjinDev/Agentic-SOC/ci.yml?branch=main&label=Verify%20clean%20installation&style=flat-square)](https://github.com/HarkjinDev/Agentic-SOC/actions/workflows/ci.yml)

```bash
# Python 단위·회귀 테스트
python3 -m pip install -r requirements.txt 'pytest>=8,<10' 'pytest-asyncio>=0.24,<2'
python3 -m pytest -q

# 설치 설정 및 서비스 확인
python3 scripts/init_env.py
docker compose --profile agent config
docker compose --profile agent ps
python3 scripts/check_install.py --expect-empty
```

`--expect-empty`는 **케이스 생성 전 최초 설치 검증에만** 사용합니다. 분석 이력이 생긴 뒤에는 `python3 scripts/check_install.py`로 확인하세요.

<details>
<summary><strong>문제 해결 및 설치 상태 확인</strong></summary>

```bash
curl -fsS http://127.0.0.1:8000/api/health
docker compose --profile agent ps
docker compose --profile agent logs --tail=100 soc-web
docker compose --profile agent logs --tail=100 docker-agent
```

Gemini 또는 외부 모델 호출에 실패하면 **API 키, 모델 ID, 호출 한도, 게이트웨이 응답**을 확인하세요. 로그를 외부로 공유하기 전에 키·토큰·민감정보가 있는지 검토해야 합니다.

SQLite와 설치별 Docker 볼륨을 확인하려면 다음 명령을 사용합니다.

```bash
docker compose --profile agent config --volumes
docker compose --profile agent exec -T soc-web python -c "import sqlite3; c=sqlite3.connect('/srv/data/soc.db'); print('cases', c.execute('SELECT COUNT(*) FROM cases').fetchone()[0]); print('runs', c.execute('SELECT COUNT(*) FROM case_runs').fetchone()[0])"
```

</details>

## Safety & scope

| 구분 | 범위 |
| --- | --- |
| **데이터** | 제공된 합성 로그·시나리오 중심 |
| **탐지/조사** | AI 역할 분담과 읽기 전용 도구 기반 조사 |
| **LLM 검증** | 모델별 분석 결과는 추가 검토가 필요한 가설 |

**개인 API 키와 운영 로그를 공개 저장소에 업로드하지 마세요.** `.env`, SQLite, 암호화 키 및 실행 기록은 Git 추적 대상에서 제외해야 합니다.

컨테이너 중지는 `docker compose --profile agent down`으로 수행할 수 있습니다.

**기존 데이터 보존을 위해 `docker compose down -v`와 `docker volume prune`은 사용하지 마세요.**

## Third-party skills

기본 배포에는 **Local Skill 16개 + Upstream Skill 818개**가 포함됩니다. 

Upstream Skill은 외부 커뮤니티 자료이며 **스크립트 자동 실행을 기본적으로 허용하지 않습니다**. 

출처·라이선스는 `skills/upstream/UPSTREAM_LICENSE`, `source-lock.json` 및 각 Skill의 `LICENSE` 파일을 확인하세요.

스킬 출처: https://github.com/mukul975/anthropic-cybersecurity-skills

---

<div align="center">

**Designed for explainable security investigation — not autonomous enforcement.**

[Back to top](#agentic-soc) · [Source code](https://github.com/HarkjinDev/Agentic-SOC) · [CI checks](https://github.com/HarkjinDev/Agentic-SOC/actions/workflows/ci.yml)

</div>
