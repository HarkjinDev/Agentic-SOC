# SOC 런타임 Skill 설계 (구현 예정)
이 폴더는 제품 내부 에이전트의 분석 절차를 위한 자리이며 Codex용 작업 지시가 아닙니다.

| Skill | 필요 입력 | 도구 | 종료 기준 |
|---|---|---|---|
| event-triage | Event | 없음 | 분류·Entity·초기 Fact 확보 |
| windows-process | Process, Host | siem.search | 부모/자식 관계 검증 |
| ip-reputation | IP | ti.lookup | 출처와 조회 시각 확보 |
| network-analysis | IP, DNS, Proxy | siem.search | 통신 Fact 확보 |
| attack-mapping | 검증된 Fact | graph.query | Technique 근거 확보 |
| sigma-engineering | Gap, DataSource | sigma.validate | 양성/음성 이벤트 검증 |

공통 규약: Evidence 없는 Finding 금지, 가설과 사실 분리, 조회 실패 시 Unknown,
최대 실행 횟수와 타임아웃 적용. 각 Skill의 실행 명세와 로더는 Phase 5에서 구현합니다.
