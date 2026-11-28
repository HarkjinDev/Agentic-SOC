# 단계별 개발 백로그

체크 표시는 이번 준비 작업에서 실제 생성한 항목만 의미합니다.

## Phase 1 — Core Framework
- [x] Compose 및 Python 서비스 골격
- [x] Neo4j 연결과 health/API 진입점
- [ ] Docker 환경에서 통합 기동 검증
- [x] Python 의존성 버전 lock
- [ ] Docker 이미지 digest 고정
- [ ] Frontier / Gemini 어댑터, 타임아웃/재시도/사용량 기록

## Phase 2 — Graph Schema
- [x] Event/Case/Host 최소 스키마와 Graph Writer
- [ ] 전체 Entity/Investigation/Detection/Agent 노드와 관계 정의
- [ ] Fact/Evidence 저장, 관계 allowlist, 스키마 마이그레이션
- [ ] Case Subgraph 조회 API

## Phase 3 — Agent Memory
- [ ] Raw Evidence 저장소와 무결성 해시
- [ ] Working Memory와 버전별 Snapshot
- [ ] Fact 20/Intent 5/Context 60%/단계 변경 기반 Compact
- [ ] Agent별 Context Retrieval 및 원본 근거 복원 검사

## Phase 4 — Event Creater
- [x] 합성 Office/Discovery 이벤트와 timestamp/host 재생
- [ ] Raw Data Import, Scenario Builder, 사용자/IP 치환
- [ ] PowerShell/C2/Credential/Web 시나리오 추가

## Phase 5 — AI Agent
- [ ] L1 분류·Entity·ATT&CK 매핑과 근거 검증
- [ ] Planner, Stop Condition, Re-Planning 실행 예산
- [ ] Endpoint/Network/TI 분석과 가설·Fact·Finding 분리
- [ ] 런타임 Skill 로더와 도구 allowlist

## Phase 6 — Docker Agent
- [x] Intent/WorkerResult 입력·출력 계약 및 Mock 어댑터
- [ ] 기존 Docker Agent 저장소/API 확인 후 어댑터 연결
- [ ] SIEM/TI 실제 조회 및 Evidence 정규화
- [ ] 실패/타임아웃/중복 Intent 테스트

## Phase 7 — Detection Engineering
- [x] Allow/Ask/Deny 정책 함수
- [ ] ATT&CK Coverage와 탐지공백 판단
- [ ] Sigma 생성과 양성·음성 fixture 검증
- [ ] 승인 요청/승인자/만료/재실행 방지와 Mock SOAR

## Phase 8 — UI 및 데모 수용검사
- [ ] Dashboard, Case, Intent/Worker/Evidence Timeline
- [ ] 3-Graph, Detection Gap/Sigma, Snapshot/Compact 화면
- [ ] 계획서 21절 E2E 흐름 자동 검사

## 다음 구현에 필요한 외부 정보

기존 Docker Agent 소스/인터페이스, 사용할 Frontier 모델 공급자,
SIEM/TI 테스트 인터페이스, 사용 가능한 비식별 원본 로그.
해당 정보 없이도 Mock 경로의 Planner/Memory 구현은 진행 가능합니다.
