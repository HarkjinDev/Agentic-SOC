# Graph schema
시작 시 soc/graph.py가 Event, Case, Host의 고유 ID 제약을 생성합니다.
현재 저장 경로: (Case)-[:HAS_EVENT]->(Event)-[:OBSERVED_ON]->(Host).
나머지 Entity / Investigation / Detection / Agent 노드는 Phase 2에서 확장합니다.
Graph Writer 외부에 임의 Cypher 실행 API를 제공하지 않습니다.
