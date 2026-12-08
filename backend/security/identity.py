"""Agent and session identity verification, scope binding, and budget enforcement."""

import hashlib
import hmac
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db import AgentORM, SessionORM
from backend.schemas.gateway import ToolCallRequest


def hash_api_token(token: str) -> str:
    """Compute SHA-256 hex digest for API token verification."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class IdentityCheckResult:
    """Result of verifying agent identity, session state, scope, and budget."""

    valid: bool
    agent: AgentORM | None
    session: SessionORM | None
    reason_codes: list[str]
    errors: list[str]


class IdentityVerifier:
    """Verifies agent credentials, active session ownership, scope, and execution budgets."""

    async def verify(self, db: AsyncSession, request: ToolCallRequest) -> IdentityCheckResult:
        """Validate agent, bearer/auth token, session state, task scope, and quotas."""
        if not request.auth_token:
            return IdentityCheckResult(
                valid=False,
                agent=None,
                session=None,
                reason_codes=["MISSING_AUTH_TOKEN"],
                errors=["Missing agent authentication token."],
            )

        agent_res = await db.execute(select(AgentORM).where(AgentORM.agent_id == request.agent_id))
        agent = agent_res.scalar_one_or_none()
        if agent is None:
            return IdentityCheckResult(
                valid=False,
                agent=None,
                session=None,
                reason_codes=["UNKNOWN_AGENT"],
                errors=[f"Agent '{request.agent_id}' is not registered."],
            )

        if agent.status != "active":
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=None,
                reason_codes=["AGENT_INACTIVE"],
                errors=[f"Agent '{request.agent_id}' is not active (status={agent.status})."],
            )

        presented_hash = hash_api_token(request.auth_token)
        if not hmac.compare_digest(presented_hash, agent.token_hash):
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=None,
                reason_codes=["INVALID_AUTH_TOKEN"],
                errors=["Agent authentication token mismatch."],
            )

        session_res = await db.execute(
            select(SessionORM).where(SessionORM.session_id == request.session_id)
        )
        session = session_res.scalar_one_or_none()
        if session is None:
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=None,
                reason_codes=["UNKNOWN_SESSION"],
                errors=[f"Session '{request.session_id}' does not exist."],
            )

        if session.agent_id != agent.agent_id:
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["SESSION_AGENT_MISMATCH"],
                errors=[
                    f"Session '{session.session_id}' belongs to '{session.agent_id}', "
                    f"not '{agent.agent_id}'."
                ],
            )

        if session.status != "active":
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["SESSION_INACTIVE"],
                errors=[f"Session '{session.session_id}' is '{session.status}'."],
            )

        expires_at = session.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["SESSION_EXPIRED"],
                errors=[f"Session '{session.session_id}' has expired."],
            )

        if request.task_scope != session.approved_task_scope:
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["TASK_SCOPE_MISMATCH"],
                errors=[
                    f"Requested task_scope '{request.task_scope}' does not match session "
                    f"approved scope '{session.approved_task_scope}'."
                ],
            )

        if agent.approved_scopes and request.task_scope not in agent.approved_scopes:
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["AGENT_SCOPE_DENIED"],
                errors=[f"Task scope '{request.task_scope}' is not approved for agent."],
            )

        if (
            session.allowed_tools_override is not None
            and request.tool_name not in session.allowed_tools_override
        ):
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["SESSION_TOOL_RESTRICTED"],
                errors=[f"Tool '{request.tool_name}' is not in session allowed_tools_override."],
            )

        if session.calls_used >= session.max_calls:
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["SESSION_CALL_LIMIT_EXCEEDED"],
                errors=[f"Session call quota reached ({session.calls_used}/{session.max_calls})."],
            )

        if session.budget_used_usd + request.estimated_cost_usd > session.budget_limit_usd:
            return IdentityCheckResult(
                valid=False,
                agent=agent,
                session=session,
                reason_codes=["EXECUTION_BUDGET_EXCEEDED"],
                errors=[
                    f"Estimated cost {request.estimated_cost_usd:.2f} exceeds remaining budget."
                ],
            )

        return IdentityCheckResult(
            valid=True,
            agent=agent,
            session=session,
            reason_codes=[],
            errors=[],
        )
