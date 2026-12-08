"""Structured, redacted, hash-chained audit event logger."""

import asyncio
import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.db import AuditEventORM
from backend.schemas.common import Decision, RiskCategory
from backend.security.redactor import redact_payload

GENESIS_HASH = "0" * 64


def canonical_audit_payload(
    *,
    event_id: str,
    sequence_num: int,
    timestamp_iso: str,
    trace_id: str,
    agent_id: str,
    session_id: str,
    tool_name: str,
    decision: str,
    reason_codes: list[str],
    risk_score: float,
    risk_category: str,
    anomaly_score: float,
    execution_latency_ms: float,
    policy_id: str,
    policy_version: str,
    redacted_arguments: dict[str, Any],
    provenance_flags: list[str],
) -> str:
    """Create canonical deterministic JSON string for hash chaining."""
    payload = {
        "id": event_id,
        "sequence_num": sequence_num,
        "timestamp": timestamp_iso,
        "trace_id": trace_id,
        "agent_id": agent_id,
        "session_id": session_id,
        "tool_name": tool_name,
        "decision": decision,
        "reason_codes": reason_codes,
        "risk_score": round(float(risk_score), 6),
        "risk_category": risk_category,
        "anomaly_score": round(float(anomaly_score), 6),
        "execution_latency_ms": round(float(execution_latency_ms), 4),
        "policy_id": policy_id,
        "policy_version": policy_version,
        "redacted_arguments": redacted_arguments,
        "provenance_flags": provenance_flags,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_record_hash(prev_hash: str, canonical_payload: str) -> str:
    """Compute SHA-256 hash linking previous record hash and canonical payload."""
    material = f"{prev_hash}|{canonical_payload}".encode()
    return hashlib.sha256(material).hexdigest()


def compute_record_hmac(record_hash: str, hmac_key: str | None = None) -> str:
    """Compute HMAC-SHA256 signature over record_hash."""
    key = (hmac_key or settings.audit_hmac_key).encode("utf-8")
    return hmac.new(key, record_hash.encode("utf-8"), hashlib.sha256).hexdigest()


class AuditLogger:
    """Persists redacted, hash-chained audit events into SQLite."""

    def __init__(self, hmac_key: str | None = None) -> None:
        self._lock = asyncio.Lock()
        self._hmac_key = hmac_key or settings.audit_hmac_key

    async def log_event(
        self,
        db: AsyncSession,
        *,
        trace_id: str,
        agent_id: str,
        session_id: str,
        tool_name: str,
        decision: Decision,
        reason_codes: list[str],
        risk_score: float,
        risk_category: RiskCategory,
        anomaly_score: float,
        execution_latency_ms: float,
        policy_id: str,
        policy_version: str,
        raw_arguments: dict[str, Any],
        provenance_flags: list[str] | None = None,
    ) -> AuditEventORM:
        """Redact sensitive arguments, append hash-chained record, and commit."""
        redacted_args = redact_payload(raw_arguments)
        flags = list(provenance_flags or [])

        async with self._lock:
            last_res = await db.execute(
                select(AuditEventORM).order_by(desc(AuditEventORM.sequence_num)).limit(1)
            )
            last_event = last_res.scalar_one_or_none()
            seq_num = 1 if last_event is None else last_event.sequence_num + 1
            prev_hash = GENESIS_HASH if last_event is None else last_event.record_hash

            event_id = f"aud-{uuid.uuid4().hex[:16]}"
            ts = datetime.now(UTC).replace(microsecond=0)
            ts_iso = ts.isoformat()

            canonical = canonical_audit_payload(
                event_id=event_id,
                sequence_num=seq_num,
                timestamp_iso=ts_iso,
                trace_id=trace_id,
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                decision=decision.value,
                reason_codes=reason_codes,
                risk_score=risk_score,
                risk_category=risk_category.value,
                anomaly_score=anomaly_score,
                execution_latency_ms=execution_latency_ms,
                policy_id=policy_id,
                policy_version=policy_version,
                redacted_arguments=redacted_args,
                provenance_flags=flags,
            )
            record_hash = compute_record_hash(prev_hash, canonical)
            signature = compute_record_hmac(record_hash, self._hmac_key)

            row = AuditEventORM(
                id=event_id,
                sequence_num=seq_num,
                timestamp=ts,
                trace_id=trace_id,
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                decision=decision.value,
                reason_codes=reason_codes,
                risk_score=round(float(risk_score), 6),
                risk_category=risk_category.value,
                anomaly_score=round(float(anomaly_score), 6),
                execution_latency_ms=round(float(execution_latency_ms), 4),
                policy_id=policy_id,
                policy_version=policy_version,
                redacted_arguments=redacted_args,
                provenance_flags=flags,
                prev_hash=prev_hash,
                record_hash=record_hash,
                hmac_signature=signature,
            )
            db.add(row)
            await db.commit()
            await db.refresh(row)
            return row
