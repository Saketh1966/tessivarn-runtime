"""Tests for hash-chained audit logging and tamper detection."""

from backend.audit.logger import AuditLogger
from backend.audit.verifier import verify_audit_chain
from backend.db import AuditEventORM
from backend.schemas.common import Decision, RiskCategory
from sqlalchemy import select


async def test_audit_hash_chain_and_tamper_detection(isolated_env):
    session_factory = isolated_env["session_factory"]
    logger = AuditLogger(hmac_key="unit-test-hmac-key")

    async with session_factory() as db:
        await logger.log_event(
            db,
            trace_id="trc-1",
            agent_id="agent-1",
            session_id="sess-1",
            tool_name="retrieve_document",
            decision=Decision.ALLOW,
            reason_codes=["POLICY_ALLOW"],
            risk_score=0.08,
            risk_category=RiskCategory.LOW,
            anomaly_score=0.12,
            execution_latency_ms=4.5,
            policy_id="customer_support_v1",
            policy_version="1.2.0",
            raw_arguments={"resource_id": "kb/refund-policy", "api_key": "sk-secret1234567890"},
        )
        ev2 = await logger.log_event(
            db,
            trace_id="trc-2",
            agent_id="agent-1",
            session_id="sess-1",
            tool_name="get_customer_record",
            decision=Decision.BLOCK,
            reason_codes=["EXPLICIT_DENY_RESTRICTED_RESOURCE"],
            risk_score=0.91,
            risk_category=RiskCategory.CRITICAL,
            anomaly_score=0.45,
            execution_latency_ms=3.2,
            policy_id="customer_support_v1",
            policy_version="1.2.0",
            raw_arguments={"customer_id": "VIP-RESTRICTED-999"},
        )
        assert ev2.redacted_arguments.get("api_key") is None

        valid_report = await verify_audit_chain(db, hmac_key="unit-test-hmac-key")
        assert valid_report.valid is True
        assert valid_report.total_records == 2
        assert valid_report.verified_records == 2

        # Simulate database tampering on record #1
        row1 = (
            await db.execute(select(AuditEventORM).where(AuditEventORM.sequence_num == 1))
        ).scalar_one()
        row1.decision = "BLOCK"
        await db.commit()

        tamper_report = await verify_audit_chain(db, hmac_key="unit-test-hmac-key")
        assert tamper_report.valid is False
        assert tamper_report.first_tampered_sequence == 1
        assert tamper_report.first_tampered_id == row1.id
        assert len(tamper_report.failure_reasons) >= 1
