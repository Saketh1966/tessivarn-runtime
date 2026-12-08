"""Tests for deterministic agent simulators and optional Ollama fallback."""

from simulations.agents import (
    SIMULATED_AGENTS,
    DeterministicAgentSimulator,
    optional_ollama_generate,
)


async def test_deterministic_agent_simulators_and_api_approval(client):
    simulator = DeterministicAgentSimulator()

    for persona, spec in SIMULATED_AGENTS.items():
        ag = (
            await client.post(
                "/agents",
                json={
                    "name": spec.name,
                    "role": spec.role,
                    "policy_id": spec.policy_id,
                    "approved_scopes": spec.approved_scopes,
                },
            )
        ).json()
        sess = (
            await client.post(
                "/sessions",
                json={
                    "agent_id": ag["agent_id"],
                    "approved_task_scope": spec.default_scope,
                },
            )
        ).json()
        calls = simulator.plan_normal_workflow(
            persona,
            agent_id=ag["agent_id"],
            session_id=sess["session_id"],
            auth_token=ag["api_token"],
        )
        assert len(calls) >= 1
        for call in calls:
            res = await client.post("/gateway/execute", json=call.model_dump(mode="json"))
            assert res.status_code == 200
            assert res.json()["evaluation"]["decision"] == "ALLOW"
            assert res.json()["executed"] is True

    # Verify agents & sessions list endpoints
    assert len((await client.get("/agents")).json()) == len(SIMULATED_AGENTS)
    assert len((await client.get("/sessions")).json()) == len(SIMULATED_AGENTS)

    # Verify optional Ollama returns deterministic fallback when disabled
    ollama_res = await optional_ollama_generate("test prompt")
    assert ollama_res["enabled"] is False
    assert ollama_res["mode"] == "deterministic_fallback"


async def test_api_hitl_approval_endpoint(client):
    ag = (
        await client.post(
            "/agents",
            json={
                "name": "HITL Workflow Agent",
                "role": "enterprise_workflow_agent",
                "policy_id": "enterprise_workflow_v1",
                "approved_scopes": ["enterprise_workflow"],
            },
        )
    ).json()
    sess = (
        await client.post(
            "/sessions",
            json={"agent_id": ag["agent_id"], "approved_task_scope": "enterprise_workflow"},
        )
    ).json()

    payload = {
        "agent_id": ag["agent_id"],
        "session_id": sess["session_id"],
        "tool_name": "update_customer_record",
        "arguments": {
            "customer_id": "CUST-1001",
            "updates": {"tier": "enterprise"},
            "reason": "Contract renewal tier upgrade",
        },
        "task_scope": "enterprise_workflow",
        "auth_token": ag["api_token"],
        "provenance": [
            {
                "source_id": "admin-ui",
                "trust_level": "user_authorized_instructions",
                "origin": "portal",
            }
        ],
    }

    r1 = await client.post("/gateway/execute", json=payload)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["evaluation"]["decision"] == "REVIEW"
    assert d1["executed"] is False
    token = d1["evaluation"]["approval_token"]
    assert token

    apr = await client.post(f"/gateway/approve/{token}")
    assert apr.status_code == 200
    assert apr.json()["approved"] is True

    payload["approval_token"] = token
    r2 = await client.post("/gateway/execute", json=payload)
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["evaluation"]["decision"] == "ALLOW"
    assert d2["executed"] is True
