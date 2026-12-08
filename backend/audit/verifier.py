"""Hash-chain and HMAC integrity verification utility for audit logs."""

import hmac
from datetime import UTC

from sqlalchemy import asc, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.audit.logger import (
    GENESIS_HASH,
    canonical_audit_payload,
    compute_record_hash,
    compute_record_hmac,
)
from backend.config import settings
from backend.db import AuditEventORM
from backend.schemas.audit import AuditVerifyResponse


async def verify_audit_chain(db: AsyncSession, hmac_key: str | None = None) -> AuditVerifyResponse:
    """Verify monotonic sequence numbers, SHA-256 hash links, and HMAC signatures."""
    key = hmac_key or settings.audit_hmac_key
    result = await db.execute(select(AuditEventORM).order_by(asc(AuditEventORM.sequence_num)))
    events = list(result.scalars().all())

    if not events:
        return AuditVerifyResponse(
            valid=True,
            total_records=0,
            verified_records=0,
        )

    expected_prev_hash = GENESIS_HASH
    expected_seq = 1
    verified_count = 0
    first_bad_seq: int | None = None
    first_bad_id: str | None = None
    failures: list[str] = []

    for ev in events:
        row_ok = True
        if ev.sequence_num != expected_seq:
            row_ok = False
            failures.append(
                f"Sequence gap at id={ev.id}: expected {expected_seq}, got {ev.sequence_num}"
            )
        if ev.prev_hash != expected_prev_hash:
            row_ok = False
            failures.append(
                f"Chain link mismatch at seq={ev.sequence_num} ({ev.id}): prev_hash mismatch"
            )

        ts = ev.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        canonical = canonical_audit_payload(
            event_id=ev.id,
            sequence_num=ev.sequence_num,
            timestamp_iso=ts.replace(microsecond=0).isoformat(),
            trace_id=ev.trace_id,
            agent_id=ev.agent_id,
            session_id=ev.session_id,
            tool_name=ev.tool_name,
            decision=ev.decision,
            reason_codes=ev.reason_codes,
            risk_score=ev.risk_score,
            risk_category=ev.risk_category,
            anomaly_score=ev.anomaly_score,
            execution_latency_ms=ev.execution_latency_ms,
            policy_id=ev.policy_id,
            policy_version=ev.policy_version,
            redacted_arguments=ev.redacted_arguments,
            provenance_flags=ev.provenance_flags,
        )
        recomputed_hash = compute_record_hash(ev.prev_hash, canonical)
        if not hmac.compare_digest(recomputed_hash, ev.record_hash):
            row_ok = False
            failures.append(
                f"Payload digest mismatch at seq={ev.sequence_num} ({ev.id}): modified"
            )

        recomputed_hmac = compute_record_hmac(ev.record_hash, key)
        if not hmac.compare_digest(recomputed_hmac, ev.hmac_signature):
            row_ok = False
            failures.append(
                f"HMAC signature mismatch at seq={ev.sequence_num} ({ev.id}): signature invalid"
            )

        if row_ok:
            verified_count += 1
        elif first_bad_seq is None:
            first_bad_seq = ev.sequence_num
            first_bad_id = ev.id

        expected_prev_hash = ev.record_hash
        expected_seq = ev.sequence_num + 1

    return AuditVerifyResponse(
        valid=len(failures) == 0,
        total_records=len(events),
        verified_records=verified_count,
        first_tampered_sequence=first_bad_seq,
        first_tampered_id=first_bad_id,
        failure_reasons=failures,
    )
