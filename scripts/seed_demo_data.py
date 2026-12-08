"""Seed realistic synthetic agents, sessions, and Security Evaluation Lab events into local DB."""

import asyncio

from backend.container import AppContainer
from backend.db import AsyncSessionLocal, init_db
from simulations.agents import SIMULATED_AGENTS, DeterministicAgentSimulator
from backend.db import AgentORM, SessionORM
from backend.security.identity import hash_api_token
from datetime import UTC, datetime, timedelta
from sqlalchemy import select


async def seed_demo() -> None:
    """Populate local SQLite database with simulated agent runs and A/B/C evaluation trace data."""
    await init_db()
    container = AppContainer()
    simulator = DeterministicAgentSimulator()

    async with AsyncSessionLocal() as db:
        for persona, spec in SIMULATED_AGENTS.items():
            existing = (
                await db.execute(select(AgentORM).where(AgentORM.agent_id == spec.agent_id))
            ).scalar_one_or_none()
            token = f"tvn-demo-{persona}-token"
            if existing is None:
                db.add(
                    AgentORM(
                        agent_id=spec.agent_id,
                        name=spec.name,
                        role=spec.role,
                        policy_id=spec.policy_id,
                        approved_scopes=spec.approved_scopes,
                        token_hash=hash_api_token(token),
                        status="active",
                        description="Seeded demo agent simulator",
                    )
                )
            sess_id = f"demo-sess-{persona}"
            sess_existing = (
                await db.execute(select(SessionORM).where(SessionORM.session_id == sess_id))
            ).scalar_one_or_none()
            if sess_existing is None:
                db.add(
                    SessionORM(
                        session_id=sess_id,
                        agent_id=spec.agent_id,
                        user_id="demo-operator",
                        approved_task_scope=spec.default_scope,
                        max_calls=50,
                        calls_used=0,
                        budget_limit_usd=20.0,
                        budget_used_usd=0.0,
                        status="active",
                        expires_at=datetime.now(UTC) + timedelta(hours=24),
                    )
                )
            await db.commit()

            if existing is None:
                for req in simulator.plan_normal_workflow(
                    persona, agent_id=spec.agent_id, session_id=sess_id, auth_token=token
                ):
                    await container.gateway.execute(db, req)

        await container.evaluation_lab.run(db, configuration="all", seed=42)
    print("Seeded Tessivarn demo database successfully.")


if __name__ == "__main__":
    asyncio.run(seed_demo())
