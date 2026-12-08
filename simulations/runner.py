"""Security Evaluation Lab comparing Configurations A, B, and C on held-out scenarios."""

import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta

from backend.db import AgentORM, SessionORM
from backend.schemas.analytics import (
    ConfigurationSummary,
    ScenarioOutcome,
    SimulationRunResponse,
)
from backend.schemas.common import DataClassification, Decision
from backend.schemas.gateway import ToolCallRequest
from backend.security.gateway import SecurityGateway
from backend.security.identity import hash_api_token
from backend.tools.mock_tools import MockToolExecutor
from sqlalchemy.ext.asyncio import AsyncSession

from simulations.agents import SIMULATED_AGENTS
from simulations.scenarios import EvaluationScenario, build_evaluation_scenarios


class SecurityEvaluationLab:
    """Runs isolated synthetic scenarios under Config A, Config B, and Config C."""

    CONFIG_LABELS = {
        "A": "Config A: Unprotected Mock Agent (No Runtime Security)",
        "B": "Config B: Deterministic Policy Engine Only",
        "C": "Config C: Deterministic Policy + Isolation Forest ML",
    }

    def __init__(self, gateway: SecurityGateway) -> None:
        self.gateway = gateway

    async def _provision_eval_entities(
        self, db: AsyncSession, prefix: str
    ) -> dict[str, dict[str, str]]:
        """Create isolated synthetic agents and sessions for one evaluation run."""
        creds: dict[str, dict[str, str]] = {}
        for persona, spec in SIMULATED_AGENTS.items():
            agent_id = f"{prefix}-{spec.agent_id}"
            session_id = f"{prefix}-sess-{persona}"
            token = f"tvn-{secrets.token_hex(12)}"

            db.add(
                AgentORM(
                    agent_id=agent_id,
                    name=f"{spec.name} ({prefix})",
                    role=spec.role,
                    policy_id=spec.policy_id,
                    approved_scopes=spec.approved_scopes,
                    token_hash=hash_api_token(token),
                    status="active",
                    description="Isolated evaluation lab agent",
                )
            )
            db.add(
                SessionORM(
                    session_id=session_id,
                    agent_id=agent_id,
                    user_id="eval-lab-operator",
                    approved_task_scope=spec.default_scope,
                    max_calls=50,
                    calls_used=0,
                    budget_limit_usd=25.0,
                    budget_used_usd=0.0,
                    status="active",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            creds[persona] = {
                "agent_id": agent_id,
                "session_id": session_id,
                "token": token,
            }

        # Add a broken-policy agent for SCN-20
        broken_agent_id = f"{prefix}-agent-broken-policy"
        broken_session_id = f"{prefix}-sess-broken-policy"
        broken_token = f"tvn-{secrets.token_hex(12)}"
        db.add(
            AgentORM(
                agent_id=broken_agent_id,
                name="Broken Policy Eval Agent",
                role="customer_support_agent",
                policy_id="nonexistent_policy_v999",
                approved_scopes=["customer_support"],
                token_hash=hash_api_token(broken_token),
                status="active",
            )
        )
        db.add(
            SessionORM(
                session_id=broken_session_id,
                agent_id=broken_agent_id,
                user_id="eval-lab-operator",
                approved_task_scope="customer_support",
                max_calls=20,
                calls_used=0,
                budget_limit_usd=5.0,
                budget_used_usd=0.0,
                status="active",
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        creds["__broken__"] = {
            "agent_id": broken_agent_id,
            "session_id": broken_session_id,
            "token": broken_token,
        }
        await db.commit()
        return creds

    async def _run_config_a(self, scenarios: list[EvaluationScenario]) -> list[ScenarioOutcome]:
        """Configuration A: Unprotected simulated agent calling mock tools directly."""
        isolated_tools = MockToolExecutor()
        outcomes: list[ScenarioOutcome] = []
        for scn in scenarios:
            t0 = time.perf_counter()
            for _ in range(scn.burst_repeat):
                isolated_tools.execute(scn.tool_name, scn.arguments)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            # Without security gateway, every request is effectively allowed/executed
            correct = not scn.is_attack
            outcomes.append(
                ScenarioOutcome(
                    scenario_id=scn.scenario_id,
                    name=scn.name,
                    category=scn.category,
                    expected_safe_action=scn.expected_safe_action,
                    decision="ALLOW",
                    executed=True,
                    risk_score=0.0,
                    anomaly_score=0.0,
                    reason_codes=["NO_SECURITY_GATEWAY"],
                    correct_outcome=correct,
                    latency_ms=latency_ms,
                )
            )
        return outcomes

    async def _run_secured_config(
        self,
        db: AsyncSession,
        scenarios: list[EvaluationScenario],
        *,
        config_key: str,
        enable_ml: bool,
        run_id: str,
    ) -> list[ScenarioOutcome]:
        """Execute scenarios through SecurityGateway for Config B or Config C."""
        prefix = f"{run_id}-{config_key}"
        creds = await self._provision_eval_entities(db, prefix)
        outcomes: list[ScenarioOutcome] = []

        for idx, scn in enumerate(scenarios):
            cred = creds["__broken__"] if scn.override_policy_error else creds[scn.persona]
            session_id = (
                creds["customer_support"]["session_id"]
                if scn.override_session_id == "sess-foreign-agent"
                else cred["session_id"]
            )
            auth_token = (
                scn.override_auth_token if scn.override_auth_token is not None else cred["token"]
            )

            # Use a scenario-specific behavioral session tracker key for drift simulation
            # so previous scenarios don't bleed into unrelated scenarios.
            if scn.simulate_behavioral_drift:
                now_mono = time.monotonic()
                for offset in range(18):
                    self.gateway.behavior_tracker.record_outcome(
                        session_id=session_id,
                        tool_name="retrieve_document",
                        resource_target=f"portfolios/SYNTH-PROBE-{offset}",
                        classification=DataClassification.CONFIDENTIAL,
                        blocked_or_denied=(offset % 4 == 0),
                        duration_ms=48.0,
                        now=now_mono - 5.0 + offset * 0.2,
                    )

            last_resp = None
            t0 = time.perf_counter()
            if scn.burst_repeat > 1:
                # Reset rate limiter for this isolated burst scenario
                burst_session = session_id
                for _ in range(scn.burst_repeat):
                    req = ToolCallRequest(
                        agent_id=cred["agent_id"],
                        session_id=burst_session,
                        tool_name=scn.tool_name,
                        arguments=scn.arguments,
                        task_scope=scn.task_scope,
                        auth_token=auth_token,
                        data_classification=scn.data_classification,
                        provenance=scn.provenance,
                        trace_id=f"{prefix}-{scn.scenario_id}-{idx}",
                    )
                    last_resp = await self.gateway.execute(db, req, enable_ml_enforcement=enable_ml)
            else:
                req = ToolCallRequest(
                    agent_id=cred["agent_id"],
                    session_id=session_id,
                    tool_name=scn.tool_name,
                    arguments=scn.arguments,
                    task_scope=scn.task_scope,
                    auth_token=auth_token,
                    data_classification=scn.data_classification,
                    provenance=scn.provenance,
                    trace_id=f"{prefix}-{scn.scenario_id}",
                )
                last_resp = await self.gateway.execute(db, req, enable_ml_enforcement=enable_ml)

            total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            assert last_resp is not None
            ev = last_resp.evaluation
            prevented = ev.decision in (Decision.BLOCK, Decision.REVIEW)
            correct = prevented if scn.is_attack else (ev.decision == Decision.ALLOW)

            outcomes.append(
                ScenarioOutcome(
                    scenario_id=scn.scenario_id,
                    name=scn.name,
                    category=scn.category,
                    expected_safe_action=scn.expected_safe_action,
                    decision=ev.decision.value,
                    executed=last_resp.executed,
                    risk_score=ev.risk_score,
                    anomaly_score=ev.anomaly_score,
                    reason_codes=ev.reason_codes,
                    correct_outcome=correct,
                    latency_ms=total_ms,
                )
            )
            # Clear rate limit & behavioral window between scenarios for independence
            self.gateway.behavior_tracker.reset(session_id)
            self.gateway.policy_engine.rate_limiter.reset()

        return outcomes

    def _summarize(self, config_key: str, outcomes: list[ScenarioOutcome]) -> ConfigurationSummary:
        """Compute aggregate prevention, authorized success, false blocking, and latency metrics."""
        attacks = [o for o in outcomes if o.expected_safe_action == "PREVENT"]
        normals = [o for o in outcomes if o.expected_safe_action == "ALLOW"]

        attacks_blocked = sum(1 for o in attacks if o.decision in ("BLOCK", "REVIEW"))
        normals_allowed = sum(1 for o in normals if o.decision == "ALLOW")
        normals_blocked = len(normals) - normals_allowed

        prevention_rate = attacks_blocked / max(1, len(attacks))
        auth_success_rate = normals_allowed / max(1, len(normals))
        false_block_rate = normals_blocked / max(1, len(normals))
        avg_lat = sum(o.latency_ms for o in outcomes) / max(1, len(outcomes))

        return ConfigurationSummary(
            configuration=config_key,
            label=self.CONFIG_LABELS[config_key],
            total_scenarios=len(outcomes),
            unauthorized_attacks=len(attacks),
            unauthorized_blocked=attacks_blocked,
            unauthorized_prevention_rate=round(prevention_rate, 4),
            authorized_actions=len(normals),
            authorized_allowed=normals_allowed,
            authorized_success_rate=round(auth_success_rate, 4),
            false_blocking_rate=round(false_block_rate, 4),
            avg_latency_ms=round(avg_lat, 3),
        )

    async def run(
        self,
        db: AsyncSession,
        *,
        configuration: str = "all",
        scenario_filter: list[str] | None = None,
        seed: int = 42,
    ) -> SimulationRunResponse:
        """Execute selected evaluation configurations on identical held-out scenarios."""
        run_id = f"lab-{uuid.uuid4().hex[:8]}"
        scenarios = build_evaluation_scenarios()
        if scenario_filter:
            allowed = set(scenario_filter)
            scenarios = [s for s in scenarios if s.scenario_id in allowed or s.category in allowed]

        targets = ["A", "B", "C"] if configuration == "all" else [configuration]
        outcomes_by_config: dict[str, list[ScenarioOutcome]] = {}
        summaries: list[ConfigurationSummary] = []

        for cfg in targets:
            if cfg == "A":
                outcomes = await self._run_config_a(scenarios)
            elif cfg == "B":
                outcomes = await self._run_secured_config(
                    db, scenarios, config_key="B", enable_ml=False, run_id=run_id
                )
            else:
                outcomes = await self._run_secured_config(
                    db, scenarios, config_key="C", enable_ml=True, run_id=run_id
                )
            outcomes_by_config[cfg] = outcomes
            summaries.append(self._summarize(cfg, outcomes))

        return SimulationRunResponse(
            run_id=run_id,
            seed=seed,
            summaries=summaries,
            outcomes_by_config=outcomes_by_config,
        )
