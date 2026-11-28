# ARTEX AI SOC Demo

ARTEX의 Planner–Intent–Worker–Fact–Finding 구조를 위한 **프로젝트 준비 골격**입니다.
원본 요구사항은 [작업계획서](docs/project-plan.md)에 보관했습니다.

## 현재 준비된 범위

- Docker Compose: Core, Mock Docker Agent, Neo4j, 선택 실행 Event Creater
- FastAPI 이벤트 입력 및 Case 조회, 검증된 입력을 정적 Cypher로 저장하는 Graph Writer
- Intent / Fact / WorkerResult 계약, 기본 차단 Guard, SIEM/TI Mock 반환
- Office → CMD → Discovery 합성 이벤트 3건과 재생 CLI
- 단계별 백로그, 런타임 Skill 설계표, 테스트

**완성된 E2E SOC 데모는 아닙니다.** LLM 호출, Planner, Worker 자동 호출,
Fact 영속화, Snapshot, Sigma 생성/검증, 승인 처리, Dashboard는 후속 구현입니다.
Mock 결과는 실제 분석 근거로 사용할 수 없습니다.

## 실행

Docker Desktop을 실행한 후 프로젝트 루트에서:

```sh
# 현재 작업 폴더에는 무작위 비밀번호를 설정한 .env가 준비되어 있습니다.
# 새 환경에서만 .env.example을 .env로 복사하고 비밀번호를 변경하세요.
docker compose up --build -d
curl --fail http://localhost:8000/health
# Core가 준비된 것을 확인한 후 이벤트 재생
docker compose --profile replay run --rm event-creater
curl --fail http://localhost:8000/cases
```

- API 문서: http://localhost:8000/docs
- Neo4j Browser: http://localhost:7474 (사용자 neo4j, .env의 비밀번호)
- 종료: `docker compose down` (데이터 볼륨 유지)
- Worker는 내부 네트워크에서만 노출합니다. 외부 포트는 localhost에 바인딩합니다.
- 현재 `LLM_MODE=mock`만 지원합니다. API 키는 아직 사용하지 않습니다.
- 최초 실행은 이미지와 Python 패키지 다운로드가 필요합니다.

## 로컬 개발 및 검증

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/export_contracts.py
NEO4J_PASSWORD=config-validation-only docker compose config --quiet
```

직접 의존성 범위는 requirements.txt, 설치된 전체 버전은 requirements.lock.txt에 기록했습니다.
Docker 이미지 digest 고정과 Linux 컨테이너 검증은 남아 있습니다. 런타임 상태와 검사 결과는 [준비 결과](docs/preparation-status.md)를 참고하세요.

## 구성

| 경로 | 역할 |
|---|---|
| soc/ | 공통 계약, Guard, Graph Writer |
| services/core/ | 이벤트 수집, Case 조회 API |
| services/worker/ | 기존 Docker Agent 연동 전 Mock 대체 서비스 |
| services/event_creator/ | 합성 이벤트 재생 CLI |
| services/web/ | UI 구현 범위 안내 |
| contracts/ | 생성된 JSON Schema 출력 위치 |
| data/scenarios/ | 합성 입력 샘플 |
| skills/ | 제품 내부 분석 Skill 설계 |
| docs/ | 원본 계획, 아키텍처, 백로그, 준비 상태 |

후속 개발은 [백로그](docs/backlog.md) Phase 1부터 진행합니다.
