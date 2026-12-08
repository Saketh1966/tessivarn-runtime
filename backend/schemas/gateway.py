"""Pydantic schemas for gateway evaluation and execution."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from backend.schemas.common import DataClassification, Decision, RiskCategory, TrustLevel


class ProvenanceRecord(BaseModel):
    """Provenance metadata describing where an instruction or argument originated."""

    source_id: str = Field(..., min_length=1, max_length=128)
    trust_level: TrustLevel
    origin: str = Field(..., min_length=1, max_length=256)
    summary: str | None = Field(default=None, max_length=500)
    influenced_fields: list[str] = Field(default_factory=list)


class ToolCallRequest(BaseModel):
    """Incoming proposed tool execution request intercepted by the gateway."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    session_id: str = Field(..., min_length=1, max_length=64)
    tool_name: str = Field(..., min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    task_scope: str = Field(..., min_length=1, max_length=64)
    auth_token: str | None = Field(default=None, max_length=256)
    data_classification: DataClassification | None = None
    provenance: list[ProvenanceRecord] = Field(default_factory=list)
    estimated_cost_usd: float = Field(default=0.05, ge=0.0, le=100.0)
    approval_token: str | None = Field(default=None, max_length=128)
    trace_id: str | None = Field(default=None, max_length=64)


class ProvenanceSummary(BaseModel):
    """Summary of trust levels and untrusted taint detected in request provenance."""

    highest_untrusted_level: TrustLevel | None = None
    has_untrusted_input: bool = False
    untrusted_influenced_fields: list[str] = Field(default_factory=list)
    injection_signals: list[str] = Field(default_factory=list)
    trust_breakdown: dict[str, int] = Field(default_factory=dict)


class GatewayEvaluateResponse(BaseModel):
    """Structured authorization and risk assessment response."""

    trace_id: str
    decision: Decision
    risk_score: float = Field(..., ge=0.0, le=1.0)
    risk_category: RiskCategory
    anomaly_score: float = Field(..., ge=0.0, le=1.0)
    is_anomaly: bool
    calibrated_probability_available: bool = False
    score_interpretation: str = (
        "Heuristic composite risk score [0,1] combining deterministic policy signals and "
        "Isolation Forest anomaly rank; not a calibrated posterior probability."
    )
    reason_codes: list[str] = Field(default_factory=list)
    anomaly_indicators: list[str] = Field(default_factory=list)
    policy_id: str
    policy_version: str
    provenance_summary: ProvenanceSummary
    latency_ms: float = Field(..., ge=0.0)
    requires_approval: bool = False
    approval_token: str | None = None
    evaluated_at: datetime


class GatewayExecuteResponse(BaseModel):
    """Gateway evaluation plus mock tool execution and audit metadata."""

    evaluation: GatewayEvaluateResponse
    executed: bool
    tool_output: dict[str, Any] | None = None
    audit_event_id: str
    record_hash: str
    execution_latency_ms: float = Field(..., ge=0.0)
