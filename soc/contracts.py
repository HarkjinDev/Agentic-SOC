from datetime import datetime
from typing import Literal
from uuid import uuid4
from pydantic import BaseModel, ConfigDict, Field, AwareDatetime

class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")

class Event(Contract):
    id: str = Field(min_length=1, max_length=200)
    scenario: str
    timestamp: AwareDatetime
    host: str = Field(min_length=1, max_length=200)
    user: str
    source: str
    summary: str
    synthetic: Literal[True] = True

class Intent(Contract):
    id: str = Field(default_factory=lambda: str(uuid4()))
    case_id: str = Field(min_length=1)
    tool: str
    parameters: dict[str, str] = Field(default_factory=dict)

class Fact(Contract):
    id: str = Field(default_factory=lambda: str(uuid4()))
    case_id: str
    intent_id: str
    statement: str
    evidence_refs: list[str] = Field(min_length=1)
    confidence: float = Field(ge=0, le=1)
    synthetic: Literal[True] = True

class WorkerResult(Contract):
    intent_id: str
    status: Literal["completed", "approval_required", "denied", "unsupported"]
    facts: list[Fact] = Field(default_factory=list)
    evidence: dict[str, str] = Field(default_factory=dict)
