"""Audit logging and integrity verification schemas."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from backend.schemas.common import Decision, RiskCategory


class AuditEventResponse(BaseModel):
    """Structured redacted audit event record."""

    id: str
    sequence_num: int
    timestamp: datetime
    trace_id: str
    agent_id: str
    session_id: str
    tool_name: str
    decision: Decision
    reason_codes: list[str]
    risk_score: float
    risk_category: RiskCategory
    anomaly_score: float
    execution_latency_ms: float
    policy_id: str
    policy_version: str
    redacted_arguments: dict[str, Any]
    provenance_flags: list[str] = Field(default_factory=list)
    prev_hash: str
    record_hash: str
    hmac_signature: str


class AuditVerifyResponse(BaseModel):
    """Hash-chain and HMAC verification report."""

    valid: bool
    total_records: int
    verified_records: int
    first_tampered_sequence: int | None = None
    first_tampered_id: str | None = None
    failure_reasons: list[str] = Field(default_factory=list)
    disclaimer: str = (
        "Hash chaining and HMAC detect post-hoc record modification within the stored chain, "
        "but do not guarantee absolute immutability without external write-once storage."
    )
