from fastapi import FastAPI
from soc.contracts import Fact, Intent, WorkerResult
from soc.guard import Decision, evaluate

app = FastAPI(title="Docker Agent mock adapter")

@app.get("/health")
def health():
    return {"status": "ok", "mode": "mock"}

@app.post("/intents", response_model=WorkerResult)
def execute(intent: Intent):
    decision = evaluate(intent.tool)
    if decision != Decision.ALLOW:
        return WorkerResult(intent_id=intent.id, status=(
            "approval_required" if decision == Decision.ASK else "denied"))
    if intent.tool not in {"siem.search", "ti.lookup"}:
        return WorkerResult(intent_id=intent.id, status="unsupported")
    reference = f"mock://{intent.id}/result"
    statement = f"Synthetic fixture returned by {intent.tool}; no external lookup performed."
    return WorkerResult(
        intent_id=intent.id, status="completed",
        facts=[Fact(case_id=intent.case_id, intent_id=intent.id,
                    statement=statement, evidence_refs=[reference], confidence=1.0)],
        evidence={reference: statement},
    )
