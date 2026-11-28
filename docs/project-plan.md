# ARTEX 구조 기반 AI SOC 데모 작업 계획서

## 1. 작업 개요

### 1.1 목적
ARTEX의 **Planner–Intent–Worker–Fact–Finding**, **Skill/MCP**, **Graph Memory**, **Guard/Approval** 구조를 활용하여 보안 이벤트에 대한 AI 기반 자동 분석·상관분석·탐지공백 식별·Sigma 룰 생성까지 수행하는 **Agentic AI SOC 데모 환경**을 구축한다.

본 데모는 기존 구축 중인 **Docker Agent**를 실행 Worker로 활용하고, **Neo4j Graph DB**를 공용 Agent Memory 및 SOC Knowledge Graph로 사용한다.

### 1.2 구축 방향
- L0 전처리 영역은 제외
- 악성 Raw Data 기반 **Event Creater** 별도 구현
- Docker Agent를 ARTEX Worker 역할로 활용
- Neo4j를 Agent Shared Memory 및 3-Graph 저장소로 활용
- Frontier API는 Planner·최종 판단·Detection Engineering 중심
- Gemini Flash 계열은 L1 및 단순/보조 분석 중심
- Docker Compose 단일 프로젝트로 배포
- 실제 운영 대응은 제외하거나 Mock/승인 방식으로 구현

---

## 2. 목표 구조

```text
                   ┌───────────────────┐
                   │       Web UI      │
                   └─────────┬─────────┘
                             │
                             ▼
┌─────────────────────────────────────────────┐
│               AI SOC Core                  │
│                                             │
│  L1 Triage                                 │
│  Case Builder                              │
│  SOC Planner                               │
│  Memory Manager                            │
│  Compact Manager                           │
│  Skill Manager                             │
│  Graph Writer                              │
│  Guard / Approval                          │
└───────────────┬─────────────────────────────┘
                │ Intent
                ▼
        ┌──────────────────┐
        │   Docker Agent   │
        │                  │
        │ Tool Dispatcher  │
        │ Tool Executor    │
        │ Result Collector │
        └─────────┬────────┘
                  │
        ┌─────────┼─────────┐
        ▼         ▼         ▼
      SIEM       TI       Sigma
      Tool       Tool      Tool

                  │ Fact
                  ▼
        ┌──────────────────┐
        │      Neo4j       │
        │                  │
        │ Entity Graph     │
        │ Investigation    │
        │ Detection Graph  │
        │ Agent Memory     │
        └──────────────────┘

                  ▲
                  │
           ┌──────────────┐
           │ Event Creater│
           └──────┬───────┘
                  ▲
                  │
          Malicious Raw Data
```

---

## 3. 주요 구성요소

| 구분 | 구성 | 역할 |
|---|---|---|
| 입력 | Event Creater | 악성 Raw Data 기반 테스트 이벤트 생성 |
| L1 | AI Triage Agent | 이벤트 요약, 분류, Entity 추출, ATT&CK 1차 매핑 |
| Case | Case Builder | 이벤트를 사건 단위로 통합 |
| Control | SOC Planner | 현재 상태 분석 및 Intent 생성 |
| Worker | Docker Agent | Tool 실행 및 Structured Result 반환 |
| L2 | Investigation | Endpoint / Network / TI 심층 분석 |
| L3 | Detection Agent | 탐지공백 식별 및 Sigma 생성 |
| Memory | Neo4j | Agent Shared Memory 및 Graph 저장 |
| Context | Compact Manager | Case Context 압축 및 Snapshot 관리 |
| Knowledge | Skills | 분석 절차 및 Tool 활용 지식 제공 |
| Safety | Guard | Tool 사용 및 운영 반영 통제 |
| UI | Web Dashboard | Case / Intent / Fact / Finding / Graph 시각화 |

---

## 4. AI 모델 구성

### 4.1 Frontier API
적용 영역:
- SOC Planner
- 복합 사건 추론
- 상충 Evidence 분석
- 최종 Finding
- Detection Gap 판단
- Sigma 생성 및 개선

### 4.2 Gemini Flash 계열
적용 영역:
- L1 Event Triage
- Entity Extraction
- ATT&CK 1차 매핑
- TI 결과 요약
- Tool Result 정리
- 단순 분류 및 메타데이터 생성

### 4.3 기본 원칙
```text
Fast Model
= Perception / Extraction / Summary

Frontier Model
= Reasoning / Planning / Final Decision
```

---

## 5. Agent 구조

### 5.1 L1 Triage Agent
- 이벤트 요약
- Suspicious / Benign / Unknown 분류
- Severity / Confidence 생성
- Host / User / IP / Process / File / Domain 추출
- ATT&CK Technique 1차 매핑
- 초기 Fact 생성

### 5.2 SOC Planner
- Case Snapshot 확인
- 현재 확보 Fact 분석
- Open Question 관리
- 추가 조사 필요 여부 판단
- Worker / Skill 선택
- Intent 생성
- 신규 Fact 수집 후 Re-Planning
- Stop Condition 판단

### 5.3 L2 Investigation Agent
초기 Worker:
- Endpoint Worker
- Network Worker
- TI Worker

추후 확장:
- Web Worker
- Malware Worker
- Email Worker
- AD Worker

### 5.4 L3 Detection Agent
- ATT&CK Coverage 확인
- 기존 탐지 Rule 확인
- 탐지공백 식별
- Sigma Rule 생성
- 테스트 이벤트 기반 검증
- 승인 Workflow 연계

---

## 6. Docker Agent 활용

기존 Docker Agent를 ARTEX의 Worker 역할로 활용한다.

```text
SOC Planner
     │
     │ Intent
     ▼
Docker Agent
     │
     ├─ Tool 선택/호출
     ├─ 실행 결과 수집
     ├─ 결과 정규화
     └─ Structured Result 반환
             │
             ▼
           Fact
```

주요 구현 항목:
- Intent 입력 인터페이스
- Tool Dispatcher
- SIEM 조회 Tool
- TI 조회 Tool
- Sigma Tool
- 실행 결과 Normalizer
- Evidence Reference 반환
- Guard Policy 적용

---

## 7. Neo4j Graph DB 구성

Neo4j 하나에서 논리적으로 3개의 Graph를 관리한다.

### 7.1 Entity Graph
```text
User
 └─ Host
     └─ Process
         ├─ File
         ├─ IP
         ├─ Domain
         └─ URL
```

### 7.2 Investigation Graph
```text
Case
 ↓
Event
 ↓
Intent
 ↓
Fact
 ↓
Hypothesis
 ↓
Finding
```

### 7.3 Detection Graph
```text
ATT&CK Technique
 ↓
Sigma Rule
 ↓
SIEM Detection Rule
 ↓
Data Source
 ↓
Coverage
```

---

## 8. 주요 Node

### Entity
- Host
- User
- Process
- File
- IP
- Domain
- URL
- Service

### Investigation
- Event
- Case
- Intent
- Fact
- Hypothesis
- Finding
- Evidence
- Snapshot

### Detection
- Technique
- SigmaRule
- DetectionRule
- DataSource

### Agent
- Agent
- Skill
- Tool
- LLMRun

---

## 9. 주요 Relationship

```text
(User)-[:LOGGED_ON_TO]->(Host)
(Host)-[:EXECUTED]->(Process)
(Process)-[:SPAWNED]->(Process)
(Process)-[:CONNECTED_TO]->(IP)
(Process)-[:MAPS_TO]->(Technique)

(Case)-[:HAS_EVENT]->(Event)
(Case)-[:HAS_INTENT]->(Intent)
(Intent)-[:PRODUCED]->(Fact)
(Fact)-[:SUPPORTED_BY]->(Evidence)
(Fact)-[:SUPPORTS]->(Finding)
(Finding)-[:AFFECTS]->(Host)

(Technique)-[:DETECTED_BY]->(SigmaRule)
(SigmaRule)-[:DEPLOYED_AS]->(DetectionRule)
```

---

## 10. Graph Writer

LLM 또는 Agent가 Neo4j에 직접 Cypher를 실행하지 않도록 별도 Graph Writer를 둔다.

```text
Agent
 ↓
Structured Fact
 ↓
Schema Validation
 ↓
Graph Writer
 ↓
Neo4j
```

목적:
- Node/Relationship 명칭 통제
- 중복 Entity 방지
- Graph 구조 일관성 확보
- 잘못된 LLM 생성 데이터 차단

---

## 11. Agent Memory 구성

### 11.1 Raw Evidence
- Raw Event
- SIEM 결과
- TI 결과
- Tool 결과
- Sigma 검증 결과

### 11.2 Structured Fact
- 검증된 사실
- Entity 관계
- Evidence Reference
- Confidence

### 11.3 Case Working Memory
- Current Status
- Confirmed Facts
- Hypothesis
- Open Questions
- Active Intent
- Completed Intent

### 11.4 Long-term Memory
- Known False Positive
- 자산 정보
- 과거 Finding
- Detection Rule
- ATT&CK Coverage
- Skills

---

## 12. Compact Manager

Case가 장기화되더라도 전체 대화 이력을 LLM Context에 포함하지 않는다.

### Compact Trigger 예시
- Fact 20건 이상
- Intent 5건 이상
- Context 사용량 60% 이상
- Investigation 단계 변경

### Snapshot 예시
```yaml
status: likely_compromise

confirmed_facts:
  - WINWORD spawned cmd.exe
  - tasklist executed
  - malicious IP contacted

open_questions:
  - persistence
  - lateral_movement

completed_intents:
  - process_tree_check
  - reputation_check

next_priority:
  - persistence_check
```

Snapshot은 Neo4j의 `Snapshot` Node로 버전 관리한다.

---

## 13. Context 관리 원칙

- L1: 현재 이벤트 중심
- Endpoint Agent: Host / Process / File 중심
- Network Agent: IP / DNS / FW / Proxy 중심
- TI Agent: IOC / Reputation 중심
- Planner: 핵심 Fact / Finding / Open Question 중심
- L3: ATT&CK / Detection Coverage / Sigma 중심

주요 원칙:
- Raw Tool Output 전체 전달 금지
- Evidence Pointer 사용
- 최근 N개 대화 방식 미사용
- Case Subgraph 기반 Retrieval
- Fact / Hypothesis / Finding 분리

---

## 14. Skill 구성

```text
skills/
├─ event-triage/
├─ windows-process/
├─ ip-reputation/
├─ network-analysis/
├─ attack-mapping/
└─ sigma-engineering/
```

각 Skill은 다음을 정의한다.
- 분석 목적
- 필요 Fact
- 분석 순서
- 사용 가능 Tool
- Finding 생성 기준
- Stop Condition

---

## 15. Guard 정책

| 등급 | 작업 | 처리 |
|---|---|---|
| Allow | SIEM 조회, TI 조회, Graph 조회 | 자동 |
| Ask | Sigma 적용, IP 차단, Endpoint 격리 | 사용자 승인 |
| Deny | 임의 삭제, 서비스 중단, 비인가 외부 통신 | 차단 |

데모에서는 실제 대응보다 Mock SOAR 또는 승인 Workflow를 중심으로 구현한다.

---

## 16. Event Creater

### 목적
실제 공격을 실행하지 않고 악성 Raw Data를 SOC Event 형태로 재생한다.

### 주요 기능
- Raw Data Import
- Scenario 구성
- Host/User/IP 변경
- Timestamp 재생성
- 다수 보안장비 Event 생성
- Event Replay 속도 조정

### 초기 Scenario
1. Office → CMD → Discovery
2. PowerShell 실행
3. C2 Communication
4. Credential Attack
5. Web Attack

---

## 17. Docker Compose 구성

```text
ai-soc-demo/
│
├─ ai-soc-core
│   ├─ L1
│   ├─ Planner
│   ├─ Case Builder
│   ├─ Memory Manager
│   ├─ Compact Manager
│   └─ Graph Writer
│
├─ docker-agent
│   ├─ Tool Dispatcher
│   ├─ SIEM Tool
│   ├─ TI Tool
│   └─ Sigma Tool
│
├─ neo4j
│   ├─ Entity Graph
│   ├─ Investigation Graph
│   └─ Detection Graph
│
├─ web
│   └─ Dashboard
│
└─ event-creater
```

실행 방식:
```bash
docker compose up -d
```

---

## 18. UI 구성

### Dashboard
- 이벤트 수
- Active Case
- Severity
- Agent 상태

### Case
- Event Timeline
- Entity
- Fact
- Hypothesis
- Finding

### Investigation
- Intent
- Worker
- Tool 호출
- Evidence

### Graph
- Entity Graph
- Investigation Graph
- Detection Graph

### Detection
- ATT&CK Mapping
- Detection Gap
- Sigma Rule

### Agent Memory
- Current Snapshot
- Context Size
- Compact History

---

## 19. 구축 단계

### Phase 1. Core Framework
- Docker Compose 구조 구성
- AI SOC Core 구현
- Neo4j 연동
- Frontier / Gemini API 연결

### Phase 2. Graph Schema
- Node / Relationship 정의
- Graph Writer 구현
- Graph 조회 API 구현

### Phase 3. Agent Memory
- Fact Store
- Working Memory
- Snapshot
- Compact Manager
- Agent별 Context Retrieval 구현

### Phase 4. Event Creater
- Raw Data Import
- Scenario Builder
- Event Replay 구현

### Phase 5. AI Agent
- L1 Triage
- SOC Planner
- Endpoint / Network / TI Worker
- Re-Planning 구현

### Phase 6. Docker Agent
- Intent Interface
- Tool Dispatcher
- SIEM / TI / Sigma Tool 연동
- Structured Result 구현

### Phase 7. Detection Engineering
- ATT&CK Coverage
- Detection Gap
- Sigma 생성 및 검증
- Guard/Approval 구현

### Phase 8. UI
- Case Dashboard
- Investigation Timeline
- Neo4j Graph Visualization
- Detection Gap / Sigma 화면
- Memory Snapshot 화면

---

## 20. 데모 제약사항

### 처리 성능
- L0 실시간 전처리 미포함
- 대규모 EPS 처리 대상 아님
- 기능 및 Agent 구조 검증 목적

### AI
- 외부 Frontier / Gemini API 의존
- API 지연, Rate Limit, 장애 영향 존재
- 실제 SOC 데이터 사용 시 민감정보 마스킹 필요

### Agent
- Docker Agent는 VM 수준의 완전한 격리 제공하지 않음
- 초기 버전은 Read-only Tool 중심
- 실제 자동 대응은 제한

### Graph
- 초기 Graph Schema는 데모용으로 단순화
- 대규모 환경에서는 Index, Retention, Capacity 설계 필요

### Guard
- 데모는 Application-level Guard 중심
- 운영 시 Network ACL / IAM / SOAR 승인 체계 추가 필요

### Evidence
- 초기 버전은 Local Volume 사용 가능
- 운영 환경에서는 Object Storage 분리 필요

---

## 21. 완료 기준

```text
Malicious Raw Data
        ↓
Event Creater
        ↓
L1 AI Triage
        ↓
Case 생성
        ↓
Entity / Fact Graph 저장
        ↓
SOC Planner
        ↓
Intent 생성
        ↓
Docker Agent 실행
        ↓
추가 Fact 생성
        ↓
Neo4j Update
        ↓
Compact / Re-Planning
        ↓
Finding 생성
        ↓
Detection Gap 판단
        ↓
Sigma Rule 생성
        ↓
UI 표시
```

위 흐름이 End-to-End로 동작하면 데모 1차 완료로 판단한다.

---

## 22. 최종 목표

본 데모는 단순 이벤트 요약 시스템이 아니라,

**Graph 기반 Shared Memory를 중심으로 SOC Planner가 Investigation Intent를 생성하고, Docker Agent가 Tool을 실행하며, Fact와 Evidence를 축적해 사건을 재계획하고 탐지공백까지 자동 분석하는 Agentic AI SOC 구조를 검증하는 것**

을 목표로 한다.
