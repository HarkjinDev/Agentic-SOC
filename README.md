# Agentic SOC

**Security investigation with ROOT → L1 → L2 → L3 agents, evidence-linked Findings, and read-only Harness tools.**  
**Release:** v1.0.2 · GitHub-first / fresh-install candidate

Agentic SOC는 합성 보안 이벤트를 대상으로 사건 분류, 도구 기반 증거 검증, ATT&CK 가설 정리와 감사 가능한 Fact·Finding 원장을 시연하는 **실행 가능한 Docker 기반 포트폴리오 프로젝트**입니다. 모델의 분석 결과는 침해 사실을 확정하지 않으며, 실제 방화벽 차단·계정 정지 등 대응 명령을 실행하지 않습니다.

## 주요 기능

- 세 가지 재현용 시나리오: `CASE-IDENTITY-001`, `CASE-EXFIL-002`, `CASE-AUTH-003`
- Coordinator 또는 Sequential 모드 및 ROOT/L1/L2/L3 역할별 모델 라우팅
- Gemini, OpenRouter, OpenAI, Anthropic 및 로컬·원격 Ollama
- 웹에서 제공자 API 키 등록·검증(관리자 인증 필요), 케이스 조회·삭제·Markdown 내보내기
- 허용된 Evidence ID, 읽기 전용 Harness Tool, Fact·Finding Revision, MITRE ATT&CK 오프라인 조회
- 포함된 Skill 834개(프로젝트 Local 16개, Upstream 818개). Upstream의 스크립트는 자동 실행하지 않으며 기본 Skill 정책이 적용됩니다.

## 1. 완전 신규 설치: GitHub Clone → 빈 SQLite

**준비물:** Git, Docker Engine 또는 Docker Desktop + Compose v2, Docker 이미지 다운로드 가능한 네트워크, 사용하려는 외부 AI API 키(모델 추론 시에만). 초기 `.env` 생성에는 Python 3.12 이상을 권장합니다. Mac / Linux 터미널 기준입니다.

```bash
# OWNER/REPO는 실제 공개한 GitHub 저장소 주소로 변경
# 별도의 새 폴더에 clone하고 이전 .env/DB를 복사하지 마세요.
git clone https://github.com/OWNER/REPO.git
cd REPO

# .env가 없다면 새 토큰·Fernet 키·독립 Docker 프로젝트/볼륨을 생성
python3 scripts/init_env.py

# Compose 확인: 새 프로젝트 이름과 새 볼륨 3개가 보여야 함
docker compose --profile agent config

# 컨테이너 실행
docker compose --profile agent up -d --build
docker compose --profile agent ps

# 처음 생성된 DB, 3개 시나리오 및 /api/health 확인
python3 scripts/check_install.py --expect-empty
```

웹 접속: **http://127.0.0.1:8000**. 기존 프로그램이 이미 8000번 포트를 사용한다면 `.env`의 `SOC_HTTP_PORT=8001` 등으로 변경하고 `python3 scripts/check_install.py --url http://127.0.0.1:8001 --expect-empty`로 확인합니다.

- `init_env.py`는 새 설치마다 `SOC_COMPOSE_PROJECT`와 `SOC_*_VOLUME` 이름을 고유하게 생성합니다. 기존 볼륨을 자동으로 사용하는 기본값이 **없으므로**, 초기화하지 않고 Compose를 실행하면 안전하게 실패합니다.
- `.env`가 이미 존재하면 스크립트가 수정하지 않습니다. **완전히 독립된 신규 설치를 재현할 때는 새로운 clone 디렉터리에서 실행하세요.**
- `--expect-empty`는 최초 실행 **및 케이스를 만들기 전**에만 사용합니다. 실행 이후에는 옵션 없이 `python3 scripts/check_install.py`를 사용합니다.
- DB는 컨테이너의 `/srv/data/soc.db`에 새로 생성됩니다. 웹에서 읽어야 할 이전 분석 기록은 자동으로 포함되지 않습니다. 샘플 3개는 파일로 존재하며 사건 DB와 다릅니다.

### SQLite 및 Docker 세션을 직접 검증

```bash
# SQLite 케이스·실행 이력 0건 확인
docker compose --profile agent exec -T soc-web python -c "import sqlite3; c=sqlite3.connect('/srv/data/soc.db'); print('cases',c.execute('SELECT COUNT(*) FROM cases').fetchone()[0]); print('runs',c.execute('SELECT COUNT(*) FROM case_runs').fetchone()[0])"

# 최초 설치 볼륨/컨테이너 식별
docker compose --profile agent config
docker compose --profile agent ps
```

**기존 데이터 보호:** 구버전 프로젝트에서 사용하던 Docker 볼륨을 지우지 않습니다. `docker compose down -v` 또는 `docker volume prune`을 실행하지 마세요. 이전 컨테이너가 포트를 차지하면 종료하거나 신규 프로젝트의 `SOC_HTTP_PORT`를 변경하세요. Compose 프로젝트명이 각 설치마다 다르므로 기존 컨테이너를 자동으로 대체하지 않습니다.

## 2. 첫 모델 연결 및 실제 분석

1. 로컬 웹의 **환경 설정**에서 `.env`의 `SOC_ADMIN_TOKEN`을 입력합니다. 브라우저에는 공개 데모 관리자 토큰이 자동으로 들어가지 않습니다. 토큰은 비밀로 유지하세요.
2. Gemini 또는 OpenRouter 등을 선택하고 **본인의 API 키**를 웹에 등록한 뒤 역할별 모델 ID를 설정합니다.
3. **저장 및 전체 연결 검증**을 클릭합니다. 실제 API 호출과 비용이 발생할 수 있습니다.
4. **케이스 분석**에서 CASE 1·2·3 중 하나를 선택하고 `Docker Agent` / `Coordinator`로 실행합니다.
5. 완료 후 Timeline, Fact·Finding, Skills·Tools, Markdown 보고서를 확인합니다.

웹 키 원문은 저장 후 화면에 다시 표시되지 않습니다. `.env`에 API 키를 저장할 필요는 없습니다. 실기관 로그·민감정보를 외부 API에 전송하지 마세요.

**API 키가 없어도 가능한 검사:** 아래 명령은 합성 로그에 대한 Tool 분석만 실행하며 유료 모델 API를 호출하지 않습니다.

```bash
python3 scripts/smoke_portfolio_cases.py
```

### 연결 오류 진단

```bash
curl -fsS http://127.0.0.1:8000/api/health
# API 키나 개인정보가 출력될 수 있는 상세 원문 공유 전 반드시 검토
docker compose --profile agent logs --tail=100 docker-agent
docker compose --profile agent logs --tail=100 soc-web
```

Gemini가 `AgentRuntimeError`로 실패할 때 모델 ID·API 키 유효성·계정 한도·게이트웨이 응답 상태를 확인하세요. v1.0.1에서 Gemini 스트리밍 압축 응답 처리와 오류 분류를 보완했으며 이번 릴리스에서도 유지됩니다. 모델과 제공자 서비스 상태 및 정책은 변할 수 있습니다.

## 3. 설치·배포 검증

```bash
# Python 패키지 설치 후 오프라인 회귀 테스트
python3 -m pip install -r requirements.txt "pytest>=8,<10" "pytest-asyncio>=0.24,<2"
python3 -m pytest -q

# Docker가 설치된 환경
python3 scripts/init_env.py
docker compose --profile agent config
# 실제 컨테이너 사용 가능 환경에서:
docker compose --profile agent up -d --build
docker compose --profile agent ps
python3 scripts/check_install.py --expect-empty
```

`.github/workflows/ci.yml`은 새 설치용 `.env` 생성·테스트·Compose 설정 검사·`soc-web` 컨테이너 기동·빈 사건 DB 확인을 수행하도록 작성돼 있습니다. **외부 유료 모델 API 호출은 CI에서 하지 않습니다.** 실제 Docker Agent 서비스에 접속한 추론의 성공 여부는 사용자가 자신의 키로 별도 검증해야 합니다.

## 4. 구조

```text
app/                   FastAPI API · 오케스트레이터 · 웹 UI · Fact/Finding 원장
agents/                Docker Agent 설정
skills/local/           로컬 Skill 16개
skills/upstream/        제공된 upstream.zip을 압축 해제한 Skill 818개
samples/               합성 사건 JSON 3개
attack-data/           오프라인 ATT&CK 데이터
scripts/               init_env · check_install · smoke_portfolio_cases · sync_attack
tests/                 오프라인·릴리스 검증
.github/workflows/     GitHub Actions CI
compose.yaml           localhost 포트 및 설치별 독립 볼륨 설정
README.md              유일한 루트 Markdown 문서
```

외부 Skill은 비공식 커뮤니티 자료입니다. 라이선스·출처 정보는 `skills/upstream/UPSTREAM_LICENSE`, `source-lock.json` 및 개별 `LICENSE`를 참고하세요. 기본 정책은 업스트림 스크립트 직접 실행을 허용하지 않습니다.

## 5. 공개 및 포트폴리오 범위

- **이 저장소:** 직접 clone/설치하여 합성 시나리오를 분석하는 실행 소스.
- **향후 별도 정적 포트폴리오:** 기존 실제 9회 분석 결과를 사용하는 읽기 전용 HTML. API 키·실행/삭제 권한이 없어야 합니다. 본 저장소에는 사용자의 실제 실행 DB와 API 키를 넣지 않습니다.
- **아키텍처 구상안:** 설계 목표를 설명하는 별도 HTML. Triple-Graph/HITL/SOAR 등은 현재 PoC 구현 범위와 명확히 구분합니다.

`localhost`에 바인딩된 실습용 서비스입니다. 인터넷 공개를 위해 호스트 포트 바인딩을 바꾸는 것만으로 안전해지는 것은 아닙니다. 공개 서비스에는 인증·방문자 권한 격리·데이터 통제·HTTPS를 별도로 구현해야 합니다.

**참고:** README에 표기한 `OWNER/REPO`는 실제 GitHub 업로드 전 교체해야 합니다. 이 패키지는 공개 저장소에 게시할 수 있도록 준비한 소스이며, 원격 저장소에 푸시되었다는 의미는 아닙니다.
