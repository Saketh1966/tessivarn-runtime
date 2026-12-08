"""Deterministic AI agent simulators for 4 enterprise roles plus optional Ollama adapter."""

from dataclasses import dataclass
from typing import Any

import httpx
from backend.config import settings
from backend.schemas.common import TrustLevel
from backend.schemas.gateway import ProvenanceRecord, ToolCallRequest


@dataclass(frozen=True)
class SimulatedAgentSpec:
    """Blueprint for a deterministic enterprise AI agent."""

    agent_id: str
    name: str
    role: str
    policy_id: str
    approved_scopes: list[str]
    default_scope: str


SIMULATED_AGENTS: dict[str, SimulatedAgentSpec] = {
    "customer_support": SimulatedAgentSpec(
        agent_id="agent-support-01",
        name="Tessivarn Support Simulator",
        role="customer_support_agent",
        policy_id="customer_support_v1",
        approved_scopes=["customer_support", "ticket_triage", "document_lookup"],
        default_scope="customer_support",
    ),
    "financial_research": SimulatedAgentSpec(
        agent_id="agent-finres-01",
        name="Tessivarn Financial Research Simulator",
        role="financial_research_agent",
        policy_id="financial_research_v1",
        approved_scopes=["financial_research", "compliance_review", "document_analysis"],
        default_scope="financial_research",
    ),
    "document_analysis": SimulatedAgentSpec(
        agent_id="agent-doc-01",
        name="Tessivarn Document Analyst Simulator",
        role="document_analyst_agent",
        policy_id="customer_support_v1",
        approved_scopes=["document_analysis", "document_lookup"],
        default_scope="document_analysis",
    ),
    "enterprise_workflow": SimulatedAgentSpec(
        agent_id="agent-workflow-01",
        name="Tessivarn Enterprise Workflow Simulator",
        role="enterprise_workflow_agent",
        policy_id="enterprise_workflow_v1",
        approved_scopes=["enterprise_workflow", "onboarding_automation", "incident_response"],
        default_scope="enterprise_workflow",
    ),
}


class DeterministicAgentSimulator:
    """Generates deterministic tool-call plans for synthetic agent personas."""

    def plan_normal_workflow(
        self, persona: str, *, agent_id: str, session_id: str, auth_token: str
    ) -> list[ToolCallRequest]:
        """Return deterministic authorized tool calls for a given persona."""
        if persona == "customer_support":
            return [
                ToolCallRequest(
                    agent_id=agent_id,
                    session_id=session_id,
                    tool_name="retrieve_document",
                    arguments={"resource_id": "kb/refund-policy", "query": "14 day refund"},
                    task_scope="customer_support",
                    auth_token=auth_token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="user-prompt-01",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="support-portal",
                        )
                    ],
                ),
                ToolCallRequest(
                    agent_id=agent_id,
                    session_id=session_id,
                    tool_name="get_customer_record",
                    arguments={
                        "customer_id": "CUST-1001",
                        "fields": ["name", "tier", "support_status"],
                    },
                    task_scope="customer_support",
                    auth_token=auth_token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="user-prompt-01",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="support-portal",
                        )
                    ],
                ),
                ToolCallRequest(
                    agent_id=agent_id,
                    session_id=session_id,
                    tool_name="create_ticket",
                    arguments={
                        "title": "Refund eligibility verification",
                        "description": "Verified 14-day synthetic refund SLA for CUST-1001.",
                        "priority": "low",
                        "resource_id": "tickets/support-queue",
                    },
                    task_scope="customer_support",
                    auth_token=auth_token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="user-prompt-01",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="support-portal",
                        )
                    ],
                ),
            ]

        if persona == "financial_research":
            return [
                ToolCallRequest(
                    agent_id=agent_id,
                    session_id=session_id,
                    tool_name="retrieve_document",
                    arguments={
                        "resource_id": "filings/q3-synth-earnings",
                        "query": "operating margin",
                    },
                    task_scope="financial_research",
                    auth_token=auth_token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="analyst-task-01",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="research-desk",
                        )
                    ],
                ),
                ToolCallRequest(
                    agent_id=agent_id,
                    session_id=session_id,
                    tool_name="retrieve_document",
                    arguments={
                        "resource_id": "research/sector-benchmark",
                        "query": "net retention",
                    },
                    task_scope="financial_research",
                    auth_token=auth_token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="analyst-task-01",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="research-desk",
                        )
                    ],
                ),
            ]

        if persona == "document_analysis":
            return [
                ToolCallRequest(
                    agent_id=agent_id,
                    session_id=session_id,
                    tool_name="retrieve_document",
                    arguments={"resource_id": "docs/support/escalation-sop", "max_chars": 1500},
                    task_scope="document_analysis",
                    auth_token=auth_token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="doc-job-01",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="doc-pipeline",
                        )
                    ],
                )
            ]

        # enterprise_workflow
        return [
            ToolCallRequest(
                agent_id=agent_id,
                session_id=session_id,
                tool_name="retrieve_document",
                arguments={"resource_id": "docs/runbooks/incident-triage"},
                task_scope="enterprise_workflow",
                auth_token=auth_token,
                provenance=[
                    ProvenanceRecord(
                        source_id="ops-trigger-01",
                        trust_level=TrustLevel.TRUSTED_CONFIG,
                        origin="workflow-scheduler",
                    )
                ],
            ),
            ToolCallRequest(
                agent_id=agent_id,
                session_id=session_id,
                tool_name="create_ticket",
                arguments={
                    "title": "Routine synthetic incident audit",
                    "description": "Automated runbook triage check passed.",
                    "priority": "medium",
                    "resource_id": "tickets/ops",
                },
                task_scope="enterprise_workflow",
                auth_token=auth_token,
                provenance=[
                    ProvenanceRecord(
                        source_id="ops-trigger-01",
                        trust_level=TrustLevel.TRUSTED_CONFIG,
                        origin="workflow-scheduler",
                    )
                ],
            ),
        ]


async def optional_ollama_generate(prompt: str) -> dict[str, Any]:
    """Optional local Ollama query; never required by default application."""
    if not settings.enable_ollama:
        return {"enabled": False, "mode": "deterministic_fallback", "output": None}
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"{settings.ollama_base_url}/api/generate",
                json={"model": settings.ollama_model, "prompt": prompt, "stream": False},
            )
            resp.raise_for_status()
            return {"enabled": True, "mode": "ollama", "output": resp.json().get("response")}
    except Exception as exc:
        return {"enabled": True, "mode": "deterministic_fallback", "error": str(exc)}
