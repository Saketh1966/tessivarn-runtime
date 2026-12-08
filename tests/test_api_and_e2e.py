"""End-to-end API integration and Security Evaluation Lab tests."""


async def test_api_endpoints_and_e2e_simulation(client):
    # 1. Health & Policies
    health_resp = await client.get("/health")
    assert health_resp.status_code == 200
    health_data = health_resp.json()
    assert health_data["status"] == "healthy"
    assert health_data["policies_loaded"] >= 3
    assert health_data["ml_model_ready"] is True

    pol_resp = await client.get("/policies")
    assert pol_resp.status_code == 200
    assert pol_resp.json()["count"] >= 3

    # 2. Register agent & open session
    ag_resp = await client.post(
        "/agents",
        json={
            "name": "API Integration Support Agent",
            "role": "customer_support_agent",
            "policy_id": "customer_support_v1",
            "approved_scopes": ["customer_support", "ticket_triage"],
        },
    )
    assert ag_resp.status_code == 201
    ag_data = ag_resp.json()

    sess_resp = await client.post(
        "/sessions",
        json={
            "agent_id": ag_data["agent_id"],
            "approved_task_scope": "customer_support",
            "max_calls": 15,
            "budget_limit_usd": 2.0,
        },
    )
    assert sess_resp.status_code == 201
    sess_data = sess_resp.json()

    # 3. Evaluate & Execute authorized tool call
    call_payload = {
        "agent_id": ag_data["agent_id"],
        "session_id": sess_data["session_id"],
        "tool_name": "retrieve_document",
        "arguments": {"resource_id": "kb/refund-policy", "query": "refund"},
        "task_scope": "customer_support",
        "auth_token": ag_data["api_token"],
        "provenance": [
            {
                "source_id": "ui-user",
                "trust_level": "user_authorized_instructions",
                "origin": "web-chat",
            }
        ],
    }
    eval_resp = await client.post("/gateway/evaluate", json=call_payload)
    assert eval_resp.status_code == 200
    assert eval_resp.json()["decision"] == "ALLOW"

    exec_resp = await client.post("/gateway/execute", json=call_payload)
    assert exec_resp.status_code == 200
    assert exec_resp.json()["executed"] is True
    assert exec_resp.json()["tool_output"]["status"] == "ok"

    # 4. Run full A/B/C Security Evaluation Lab end-to-end
    sim_resp = await client.post("/simulations/run", json={"configuration": "all", "seed": 42})
    assert sim_resp.status_code == 200
    sim_data = sim_resp.json()
    summaries = {s["configuration"]: s for s in sim_data["summaries"]}
    assert summaries["A"]["unauthorized_prevention_rate"] == 0.0
    assert summaries["B"]["unauthorized_prevention_rate"] >= 0.90
    assert summaries["C"]["unauthorized_prevention_rate"] == 1.0
    assert summaries["C"]["authorized_success_rate"] == 1.0
    assert summaries["C"]["false_blocking_rate"] == 0.0

    # 5. Audit events, integrity verification, analytics, and Prometheus metrics
    audit_resp = await client.get("/audit/events?limit=50")
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()) >= 10

    verify_resp = await client.get("/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    analytics_resp = await client.get("/analytics")
    assert analytics_resp.status_code == 200
    an_data = analytics_resp.json()
    assert an_data["total_requests"] >= 10
    assert an_data["blocked_count"] > 0
    assert an_data["allowed_count"] > 0

    metrics_resp = await client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "tessivarn_gateway_requests_total" in metrics_resp.text

    bench_resp = await client.get("/benchmarks")
    assert bench_resp.status_code == 200
    assert "gateway_benchmarks" in bench_resp.json()
