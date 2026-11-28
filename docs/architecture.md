# 아키텍처 및 초기 결정

## 요구사항 해석

첨부 계획서는 제품 요구사항으로 활용했습니다. 이번 작업 범위는 프로젝트 준비이며,
계획서의 전체 구현 또는 운영 시스템 접근을 실행한 것은 아닙니다.
기존 Docker Agent 소스가 현재 폴더에 없어 같은 역할의 Mock 어댑터를 준비했습니다.

## 기술 선택 (초기 제안)

Python 3.11 / FastAPI / Pydantic, Neo4j 5.26 Community, Docker Compose.
프런트엔드 프레임워크와 모델 공급자/정확한 모델 ID는 아직 정하지 않았습니다.
특정 Frontier 공급자로 결합하지 않고 fast/frontier 역할별 어댑터를 구현할 예정입니다.
API 키는 `.env`로 관리하며 지금은 외부 모델 호출 코드가 없습니다.

## 현재 데이터 경로

Event Creater → POST /events → Pydantic 검증 → Graph Writer → Neo4j.
Case는 scenario:host로 묶고 Event.id로 중복 저장을 방지합니다.
같은 시나리오/Host의 여러 재생은 같은 Case에 추가됩니다. 시간 창 상관분석은 미구현입니다.
현재는 합성 이벤트만 허용합니다. 원본 악성 파일을 실행하거나 내려받지 않습니다.

Worker의 POST /intents는 독립적으로 호출 가능합니다. Core의 Planner가 연결하는 단계는
아직 없습니다. siem.search / ti.lookup은 명시적으로 합성 결과를 반환합니다.
Fact evidence_refs는 응답의 evidence 맵을 참조하며 영구 저장은 하지 않습니다.

## 후속 연결 계약

- Intent: id, case_id, tool, parameters
- Fact: id, case_id, intent_id, statement, evidence_refs, confidence, synthetic
- WorkerResult: intent_id, status, facts, evidence
- Evidence: 후속 구현에서 원문/해시/출처/수집시각을 로컬 볼륨에 보관
- Finding: Fact와 별도 모델로 정의하고 근거 Fact ID 필수화
- Snapshot: 버전, confirmed facts, open questions, completed intents, next priority

Pydantic 원본은 soc/contracts.py입니다. scripts/export_contracts.py가 JSON Schema를 생성합니다.
임의 Cypher나 쉘 명령 실행 인터페이스는 제공하지 않습니다.
Guard의 Ask 결과는 실행 보류이며 승인 완료를 의미하지 않습니다. 승인 저장소와 재검증은 후속 구현입니다.

## 운영 전 해결할 사항

인증/권한, 요청 크기 제한, 재시도/멱등성, Worker 타임아웃, 큐, 실행 예산,
Evidence 보존, 민감정보 마스킹, Network ACL/IAM, 모델 실패 처리.
이 골격은 localhost 개발 전용이며 운영 배포를 위한 구성이 아닙니다.
