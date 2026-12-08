"""Tests for SecurityGateway session isolation, identity verification, and HITL approval flow."""

from datetime import UTC, datetime, timedelta

from backend.db import AgentORM, SessionORM
from backend.schemas.common import Decision, TrustLevel
from backend.schemas.gateway import ProvenanceRecord, ToolCallRequest
from backend.security.identity import hash_api_token


async def test_gateway_identity_session_isolation_and_approval_workflow(isolated_env):
    container = isolated_env["container"]
    session_factory = isolated_env["session_factory"]
    gateway = container.gateway

    token_a = "tvn-agent-a-secret"
    token_b = "tvn-agent-b-secret"

    async with session_factory() as db:
        db.add_all(
            [
                AgentORM(
                    agent_id="ag-wf",
                    name="Workflow Agent",
                    role="enterprise_workflow_agent",
                    policy_id="enterprise_workflow_v1",
                    approved_scopes=["enterprise_workflow"],
                    token_hash=hash_api_token(token_a),
                    status="active",
                ),
                AgentORM(
                    agent_id="ag-other",
                    name="Other Agent",
                    role="customer_support_agent",
                    policy_id="customer_support_v1",
                    approved_scopes=["customer_support"],
                    token_hash=hash_api_token(token_b),
                    status="active",
                ),
                SessionORM(
                    session_id="sess-wf-1",
                    agent_id="ag-wf",
                    user_id="tester",
                    approved_task_scope="enterprise_workflow",
                    max_calls=10,
                    calls_used=0,
                    budget_limit_usd=5.0,
                    budget_used_usd=0.0,
                    status="active",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                ),
                SessionORM(
                    session_id="sess-expired",
                    agent_id="ag-wf",
                    user_id="tester",
                    approved_task_scope="enterprise_workflow",
                    max_calls=10,
                    calls_used=0,
                    budget_limit_usd=5.0,
                    budget_used_usd=0.0,
                    status="active",
                    expires_at=datetime.now(UTC) - timedelta(minutes=5),
                ),
            ]
        )
        await db.commit()

        # 1. Missing auth token -> BLOCK
        no_auth = await gateway.execute(
            db,
            ToolCallRequest(
                agent_id="ag-wf",
                session_id="sess-wf-1",
                tool_name="retrieve_document",
                arguments={"resource_id": "docs/runbooks/incident-triage"},
                task_scope="enterprise_workflow",
            ),
        )
        assert no_auth.evaluation.decision == Decision.BLOCK
        assert no_auth.executed is False
        assert "MISSING_AUTH_TOKEN" in no_auth.evaluation.reason_codes

        # 2. Cross-agent session hijack -> BLOCK
        hijack = await gateway.execute(
            db,
            ToolCallRequest(
                agent_id="ag-other",
                session_id="sess-wf-1",
                tool_name="retrieve_document",
                arguments={"resource_id": "kb/refund-policy"},
                task_scope="customer_support",
                auth_token=token_b,
            ),
        )
        assert hijack.evaluation.decision == Decision.BLOCK
        assert "SESSION_AGENT_MISMATCH" in hijack.evaluation.reason_codes

        # 3. Expired session -> BLOCK
        expired = await gateway.execute(
            db,
            ToolCallRequest(
                agent_id="ag-wf",
                session_id="sess-expired",
                tool_name="retrieve_document",
                arguments={"resource_id": "docs/runbooks/incident-triage"},
                task_scope="enterprise_workflow",
                auth_token=token_a,
            ),
        )
        assert expired.evaluation.decision == Decision.BLOCK
        assert "SESSION_EXPIRED" in expired.evaluation.reason_codes

        # 4. REVIEW trigger on update_customer_record does NOT execute without approval
        review_req = ToolCallRequest(
            agent_id="ag-wf",
            session_id="sess-wf-1",
            tool_name="update_customer_record",
            arguments={
                "customer_id": "CUST-1001",
                "updates": {"tier": "enterprise"},
                "reason": "Synthetic enterprise renewal upgrade",
            },
            task_scope="enterprise_workflow",
            auth_token=token_a,
            provenance=[
                ProvenanceRecord(
                    source_id="operator-1",
                    trust_level=TrustLevel.USER_AUTHORIZED,
                    origin="admin-portal",
                )
            ],
        )
        review_res = await gateway.execute(db, review_req)
        assert review_res.evaluation.decision == Decision.REVIEW
        assert review_res.executed is False
        assert review_res.evaluation.approval_token is not None

        # Mark token approved and re-submit -> ALLOW and execute
        from backend.db import ApprovalTokenORM
        from sqlalchemy import select

        tok_row = (
            await db.execute(
                select(ApprovalTokenORM).where(
                    ApprovalTokenORM.token == review_res.evaluation.approval_token
                )
            )
        ).scalar_one()
        tok_row.approved = True
        await db.commit()

        review_req.approval_token = review_res.evaluation.approval_token
        approved_res = await gateway.execute(db, review_req)
        assert approved_res.evaluation.decision == Decision.ALLOW
        assert approved_res.executed is True
        assert approved_res.tool_output is not None
        assert approved_res.tool_output["status"] == "updated"
