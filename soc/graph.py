"""Only static, parameterized queries; agents cannot submit Cypher."""
from soc.contracts import Event

CONSTRAINTS = (
    "CREATE CONSTRAINT event_id IF NOT EXISTS FOR (n:Event) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT case_id IF NOT EXISTS FOR (n:Case) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT host_id IF NOT EXISTS FOR (n:Host) REQUIRE n.id IS UNIQUE",
)

class GraphWriter:
    def __init__(self, driver):
        self.driver = driver

    def initialize(self):
        for query in CONSTRAINTS:
            self.driver.execute_query(query)

    def ingest(self, event: Event):
        # Initial deterministic grouping; time-window correlation is Phase 5.
        case_id = f"{event.scenario}:{event.host}"
        self.driver.execute_query(
            "MERGE (e:Event {id: $id}) SET e += $event "
            "MERGE (c:Case {id: $case_id}) ON CREATE SET c.status = 'new' "
            "MERGE (h:Host {id: $host}) "
            "MERGE (c)-[:HAS_EVENT]->(e) MERGE (e)-[:OBSERVED_ON]->(h)",
            id=event.id, event=event.model_dump(mode="json"),
            case_id=case_id, host=event.host,
        )
        return case_id

    def cases(self):
        records, _, _ = self.driver.execute_query(
            "MATCH (c:Case)-[:HAS_EVENT]->(e:Event) "
            "RETURN c.id AS id, c.status AS status, count(e) AS event_count ORDER BY id"
        )
        return [dict(record) for record in records]
