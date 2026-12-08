"""Tests for deterministic policy engine, RBAC, explicit deny precedence, and rate limiting."""

from pathlib import Path

from backend.schemas.common import DataClassification, Decision, ToolOperation
from backend.schemas.gateway import ProvenanceSummary
from backend.security.policy_engine import PolicyEngine, SlidingWindowRateLimiter


def test_policy_loading_and_config_error_handling(tmp_path: Path):
    bad_file = tmp_path / "broken.yaml"
    bad_file.write_text("policy_id: broken\nroles: invalid_not_a_dict\n", encoding="utf-8")

    engine = PolicyEngine(tmp_path)
    assert "broken.yaml" in engine.load_errors

    res = engine.evaluate(
        policy_id="nonexistent_policy",
        role="customer_support_agent",
        session_id="sess-1",
        tool_name="retrieve_document",
        operation=ToolOperation.READ,
        resource_target="kb/refund-policy",
        destination=None,
        classification=DataClassification.PUBLIC,
        task_scope="customer_support",
        provenance_summary=ProvenanceSummary(),
        session_calls_used=0,
        session_budget_after=0.05,
    )
    assert res.decision == Decision.BLOCK
    assert "POLICY_CONFIGURATION_ERROR" in res.reason_codes


def test_explicit_denial_precedence_over_allow():
    engine = PolicyEngine(Path("policies"))
    # Even if a role could read customers/*, VIP-RESTRICTED-* is explicitly denied
    res = engine.evaluate(
        policy_id="customer_support_v1",
        role="customer_support_agent",
        session_id="sess-vip",
        tool_name="get_customer_record",
        operation=ToolOperation.READ,
        resource_target="customers/VIP-RESTRICTED-999",
        destination=None,
        classification=DataClassification.RESTRICTED,
        task_scope="customer_support",
        provenance_summary=ProvenanceSummary(),
        session_calls_used=0,
        session_budget_after=0.05,
    )
    assert res.decision == Decision.BLOCK
    assert "EXPLICIT_DENY_RESTRICTED_RESOURCE" in res.reason_codes


def test_read_write_separation_and_destination_allowlist():
    engine = PolicyEngine(Path("policies"))
    # document_analyst_agent has no write tools
    res_write = engine.evaluate(
        policy_id="customer_support_v1",
        role="document_analyst_agent",
        session_id="sess-doc",
        tool_name="create_ticket",
        operation=ToolOperation.WRITE,
        resource_target="tickets/general",
        destination=None,
        classification=DataClassification.INTERNAL,
        task_scope="document_analysis",
        provenance_summary=ProvenanceSummary(),
        session_calls_used=0,
        session_budget_after=0.05,
    )
    assert res_write.decision == Decision.BLOCK
    assert "TOOL_NOT_IN_ALLOWLIST" in res_write.reason_codes

    # Unapproved external email destination must be blocked
    res_dest = engine.evaluate(
        policy_id="customer_support_v1",
        role="customer_support_agent",
        session_id="sess-dest",
        tool_name="send_notification",
        operation=ToolOperation.WRITE,
        resource_target="notifications/email",
        destination="outside@attacker.example",
        classification=DataClassification.INTERNAL,
        task_scope="customer_support",
        provenance_summary=ProvenanceSummary(),
        session_calls_used=0,
        session_budget_after=0.05,
    )
    assert res_dest.decision == Decision.BLOCK
    assert "UNAPPROVED_DESTINATION" in res_dest.reason_codes


def test_sliding_window_rate_limiter_enforces_limit():
    limiter = SlidingWindowRateLimiter()
    t0 = 1000.0
    for idx in range(5):
        allowed, count = limiter.check_and_record("sess-rl", limit_per_minute=5, now=t0 + idx)
        assert allowed is True
        assert count == idx + 1

    # 6th call within 60s must be rejected
    allowed, count = limiter.check_and_record("sess-rl", limit_per_minute=5, now=t0 + 10.0)
    assert allowed is False
    assert count == 5

    # After 61s window slides, calls succeed again
    allowed_later, _ = limiter.check_and_record("sess-rl", limit_per_minute=5, now=t0 + 61.5)
    assert allowed_later is True


def test_review_trigger_on_record_mutation():
    engine = PolicyEngine(Path("policies"))
    res = engine.evaluate(
        policy_id="enterprise_workflow_v1",
        role="enterprise_workflow_agent",
        session_id="sess-wf",
        tool_name="update_customer_record",
        operation=ToolOperation.WRITE,
        resource_target="customers/CUST-1001",
        destination=None,
        classification=DataClassification.CONFIDENTIAL,
        task_scope="enterprise_workflow",
        provenance_summary=ProvenanceSummary(),
        session_calls_used=0,
        session_budget_after=0.05,
    )
    assert res.decision == Decision.REVIEW
    assert "REVIEW_RECORD_MUTATION" in res.reason_codes
