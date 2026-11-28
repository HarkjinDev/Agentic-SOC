import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from neo4j import GraphDatabase
from soc.contracts import Event
from soc.graph import GraphWriter

@asynccontextmanager
async def lifespan(app):
    if os.getenv("LLM_MODE", "mock") != "mock":
        raise RuntimeError("Only mock mode is implemented; live model adapters are pending")
    driver = GraphDatabase.driver(
        os.getenv("NEO4J_URI", "bolt://localhost:7687"),
        auth=(os.getenv("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )
    try:
        driver.verify_connectivity()
        app.state.graph = GraphWriter(driver)
        app.state.graph.initialize()
        yield
    finally:
        driver.close()

app = FastAPI(title="ARTEX AI SOC — preparation scaffold", lifespan=lifespan)

@app.get("/health")
def health():
    return {"status": "ok", "mode": "mock", "stage": "scaffold"}

@app.post("/events", status_code=201)
def ingest(event: Event):
    return {"event_id": event.id, "case_id": app.state.graph.ingest(event)}

@app.get("/cases")
def cases():
    return app.state.graph.cases()
