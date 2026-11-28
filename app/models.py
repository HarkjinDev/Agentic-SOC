from typing import Literal
import re
from pydantic import BaseModel, Field, ConfigDict, field_validator

Level = Literal['L1', 'L2', 'L3']
AgentRole = Literal['ROOT', 'L1', 'L2', 'L3']


class CaseCreate(BaseModel):
    payload: dict


class RunCreate(BaseModel):
    engine: Literal['demo', 'docker-agent'] = 'demo'
    run_mode: Literal['sequential', 'coordinator', 'manual', 'adaptive'] = 'sequential'
    level: Level | None = None
    model: str | None = Field(default=None, max_length=120)
    @field_validator('model')
    @classmethod
    def valid_optional_run_model(cls, value):
        if value is not None and not re.fullmatch(r'(?:ollama|openai|anthropic|gemini|google|openrouter)/[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}', value):
            raise ValueError('Optional model override must use a supported provider/model ID')
        return value

    enable_ioc_lookup: bool = False
    escalate_l3: bool = False  # explicit per-run analyst override; only adaptive mode
    tool_mode: Literal['preflight', 'agent_request', 'hybrid'] = 'hybrid'
    adaptive_policy: Literal['conservative', 'risk_aware'] = 'conservative'
    # Explicit operator consent: a fallback is another potentially billed call.
    allow_model_fallback: bool = False
    fallback_model: str | None = Field(default=None, max_length=120)
    max_model_calls: int = Field(default=10, ge=1, le=10)

    @field_validator('fallback_model')
    @classmethod
    def valid_fallback_model(cls, value):
        if value is not None and not re.fullmatch(r'(?:ollama|openai|anthropic|gemini|google|openrouter)/[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}', value):
            raise ValueError('Fallback model must be a supported provider/model ID')
        return value


class SkillPolicyChange(BaseModel):
    enabled: bool
    allowed_levels: list[Level]


class ModelSettings(BaseModel):
    provider: Literal['ollama', 'openai', 'anthropic', 'gemini', 'openrouter']
    model: str = Field(min_length=1, max_length=120)
    agent_models: dict[AgentRole, str] = Field(default_factory=dict)
    ollama_base_url: str | None = None

    @field_validator('ollama_base_url')
    @classmethod
    def valid_ollama_base_url(cls, value):
        from .core.ollama_gateway import normalize_ollama_base_url
        return normalize_ollama_base_url(value)

    @field_validator('model')
    @classmethod
    def valid_model(cls, value):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}', value):
            raise ValueError('Invalid model identifier')
        return value

    @field_validator('agent_models')
    @classmethod
    def valid_agent_models(cls, value):
        for model in value.values():
            if not re.fullmatch(r'(?:ollama|openai|anthropic|gemini|google|openrouter)/[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}', model):
                raise ValueError('Each override must be provider/model, using an allowed provider')
        return value


class ProviderKeyInput(BaseModel):
    # Validate in vault.set(), so 422 errors cannot echo the entered secret.
    model_config = ConfigDict(extra='ignore')
    api_key: str


class ModelProbe(BaseModel):
    provider: Literal['ollama', 'openai', 'anthropic', 'gemini', 'openrouter']
    model: str = Field(min_length=1, max_length=120, pattern=r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$')


class ToolProposal(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=240)


class FindingDraft(BaseModel):
    model_config = ConfigDict(extra='forbid')
    title: str = Field(min_length=5, max_length=180)
    severity: Literal['informational', 'low', 'medium', 'high', 'critical']
    confidence: Literal['low', 'medium', 'high']
    evidence_refs: list[str] = Field(min_length=1, max_length=12)
    attack_techniques: list[str] = Field(default_factory=list, max_length=8)
    rationale: str = Field(min_length=10, max_length=1600)

    @field_validator('evidence_refs')
    @classmethod
    def valid_evidence(cls, value):
        if any(not isinstance(x, str) or not x or len(x) > 110 for x in value):
            raise ValueError('Invalid evidence reference')
        return value

    @field_validator('attack_techniques')
    @classmethod
    def valid_techniques(cls, value):
        if any(not re.fullmatch(r'T\d{4}(?:\.\d{3})?', x) for x in value):
            raise ValueError('Invalid ATT&CK technique ID')
        return value


class HypothesisCheck(BaseModel):
    model_config = ConfigDict(extra='forbid')
    statement: str = Field(min_length=5, max_length=600)
    state: Literal['supported', 'unverified', 'refuted'] = 'unverified'
    evidence_refs: list[str] = Field(default_factory=list, max_length=12)
    reason: str = Field(min_length=5, max_length=1000)


class AgentEvaluationReview(BaseModel):
    model_config = ConfigDict(extra='forbid')
    grounding: int = Field(ge=1, le=5)
    usefulness: int = Field(ge=1, le=5)
    calibration: int = Field(ge=1, le=5)
    notes: str = Field(default='', max_length=800)


class ExpectedCandidate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    family: str = Field(min_length=3, max_length=140, pattern=r'^[a-z0-9_ ]+$')
    evidence_refs: list[str] = Field(min_length=1, max_length=12)
    explanation: str = Field(default='', max_length=300)

    @field_validator('evidence_refs')
    @classmethod
    def evidence_ids(cls, values):
        if len(set(values)) != len(values) or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,109}', v) for v in values):
            raise ValueError('Evidence IDs must be unique simple identifiers')
        return values


class CandidateLabels(BaseModel):
    model_config = ConfigDict(extra='forbid')
    complete: bool
    expected_candidates: list[ExpectedCandidate] = Field(max_length=12)
    notes: str = Field(min_length=10, max_length=800)


class FindingReview(BaseModel):
    status: Literal['reviewed', 'rejected']


class IncidentReport(BaseModel):
    """Evidence-based L3 draft. Not a finding confirmation or response action."""
    model_config = ConfigDict(extra='forbid')
    executive_summary: str = Field(min_length=10, max_length=2000)
    investigation_summary: str = Field(min_length=10, max_length=3500)
    evidence_refs: list[str] = Field(default_factory=list, max_length=15)
    detection_improvements: list[str] = Field(default_factory=list, max_length=10)
    follow_up: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=10)

    @field_validator('evidence_refs')
    @classmethod
    def valid_report_evidence(cls, values):
        if any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,109}', x) for x in values):
            raise ValueError('Invalid incident report evidence reference')
        return values


class AnalysisResult(BaseModel):
    model_config = ConfigDict(extra='ignore')
    agent: Level
    status: Literal['completed', 'failed'] = 'completed'
    observations: list[dict] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    hypothesis_checks: list[HypothesisCheck] = Field(default_factory=list, max_length=8)
    missing_evidence: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    findings: list[FindingDraft] = Field(default_factory=list, max_length=5)
    confidence_note: str = 'Limited to supplied evidence'
    tool_requests: list[ToolProposal] = Field(default_factory=list, max_length=2)
    incident_report: IncidentReport | None = None
