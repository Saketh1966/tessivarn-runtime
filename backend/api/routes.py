"""FastAPI endpoints for Tessivarn Security Gateway, Observability, Lab, and Benchmarks."""

import json
import secrets
import uuid
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend import __version__
from backend.audit.verifier import verify_audit_chain
from backend.container import AppContainer
from backend.db import AgentORM, ApprovalTokenORM, AuditEventORM, SessionORM, get_db
from backend.schemas.agent import AgentCreate, AgentResponse, SessionCreate, SessionResponse
from backend.schemas.analytics import (
    AnalyticsResponse,
    SimulationRunRequest,
    SimulationRunResponse,
)
from backend.schemas.audit import AuditEventResponse, AuditVerifyResponse
from backend.schemas.gateway import (
    GatewayEvaluateResponse,
    GatewayExecuteResponse,
    ToolCallRequest,
)
from backend.security.identity import hash_api_token

router = APIRouter()


def get_container(request: Request) -> AppContainer:
    """Retrieve application container from FastAPI state."""
    return request.app.state.container


@router.get("/health", tags=["Observability"])
async def health_check(
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    """Return runtime health, database connectivity, policy count, and ML model readiness."""
    db_ok = True
    try:
        await db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "version": __version__,
        "database": "connected" if db_ok else "error",
        "policies_loaded": len(container.policy_engine.policies),
        "policy_load_errors": container.policy_engine.load_errors,
        "ml_model_ready": container.anomaly_detector.is_fitted,
        "ml_decision_threshold": container.anomaly_detector.decision_threshold,
        "timestamp": datetime.now(UTC).isoformat(),
    }


@router.get("/metrics", tags=["Observability"])
async def prometheus_metrics(container: AppContainer = Depends(get_container)) -> Response:
    """Expose Prometheus-compatible runtime security and latency metrics."""
    payload = container.metrics.prometheus_payload()
    return Response(content=payload, media_type="text/plain; version=0.0.4; charset=utf-8")


@router.post("/agents", response_model=AgentResponse, status_code=201, tags=["Identity"])
async def create_agent(
    payload: AgentCreate,
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> AgentResponse:
    """Register a new AI agent identity bound to a role and security policy."""
    policy = container.policy_engine.get_policy(payload.policy_id)
    if policy is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown policy_id '{payload.policy_id}'. Load a valid policy first.",
        )
    if payload.role not in policy.roles:
        raise HTTPException(
            status_code=400,
            detail=f"Role '{payload.role}' is not defined in policy '{payload.policy_id}'.",
        )

    agent_id = payload.agent_id or f"agent-{uuid.uuid4().hex[:10]}"
    existing = await db.execute(select(AgentORM).where(AgentORM.agent_id == agent_id))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail=f"Agent '{agent_id}' already exists.")

    api_token = f"tvn-{secrets.token_hex(16)}"
    row = AgentORM(
        agent_id=agent_id,
        name=payload.name,
        role=payload.role,
        policy_id=payload.policy_id,
        approved_scopes=payload.approved_scopes,
        token_hash=hash_api_token(api_token),
        status="active",
        description=payload.description,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)

    return AgentResponse(
        agent_id=row.agent_id,
        name=row.name,
        role=row.role,
        policy_id=row.policy_id,
        approved_scopes=row.approved_scopes,
        api_token=api_token,
        status=row.status,
        created_at=row.created_at,
    )


@router.get("/agents", tags=["Identity"])
async def list_agents(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List registered agents (credential hashes are never exposed)."""
    res = await db.execute(select(AgentORM).order_by(desc(AgentORM.created_at)))
    rows = res.scalars().all()
    return [
        {
            "agent_id": r.agent_id,
            "name": r.name,
            "role": r.role,
            "policy_id": r.policy_id,
            "approved_scopes": r.approved_scopes,
            "status": r.status,
            "description": r.description,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/sessions", response_model=SessionResponse, status_code=201, tags=["Identity"])
async def create_session(
    payload: SessionCreate,
    db: AsyncSession = Depends(get_db),
) -> SessionResponse:
    """Create a scoped execution session with call and budget quotas for an agent."""
    agent_res = await db.execute(select(AgentORM).where(AgentORM.agent_id == payload.agent_id))
    agent = agent_res.scalar_one_or_none()
    if agent is None:
        raise HTTPException(status_code=404, detail=f"Agent '{payload.agent_id}' not found.")

    session_id = payload.session_id or f"sess-{uuid.uuid4().hex[:10]}"
    existing = await db.execute(select(SessionORM).where(SessionORM.session_id == session_id))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail=f"Session '{session_id}' already exists.")

    expires_at = datetime.now(UTC) + timedelta(minutes=payload.ttl_minutes)
    row = SessionORM(
        session_id=session_id,
        agent_id=payload.agent_id,
        user_id=payload.user_id,
        approved_task_scope=payload.approved_task_scope,
        max_calls=payload.max_calls,
        calls_used=0,
        budget_limit_usd=payload.budget_limit_usd,
        budget_used_usd=0.0,
        allowed_tools_override=payload.allowed_tools_override,
        status="active",
        expires_at=expires_at,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)

    return SessionResponse(
        session_id=row.session_id,
        agent_id=row.agent_id,
        user_id=row.user_id,
        approved_task_scope=row.approved_task_scope,
        max_calls=row.max_calls,
        calls_used=row.calls_used,
        budget_limit_usd=row.budget_limit_usd,
        budget_used_usd=row.budget_used_usd,
        allowed_tools_override=row.allowed_tools_override,
        status=row.status,
        expires_at=row.expires_at,
        created_at=row.created_at,
    )


@router.get("/sessions", tags=["Identity"])
async def list_sessions(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List execution sessions and remaining quotas."""
    res = await db.execute(select(SessionORM).order_by(desc(SessionORM.created_at)))
    rows = res.scalars().all()
    return [
        {
            "session_id": r.session_id,
            "agent_id": r.agent_id,
            "user_id": r.user_id,
            "approved_task_scope": r.approved_task_scope,
            "max_calls": r.max_calls,
            "calls_used": r.calls_used,
            "budget_limit_usd": r.budget_limit_usd,
            "budget_used_usd": r.budget_used_usd,
            "status": r.status,
            "expires_at": r.expires_at.isoformat(),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/gateway/evaluate", response_model=GatewayEvaluateResponse, tags=["Gateway"])
async def gateway_evaluate(
    payload: ToolCallRequest,
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> GatewayEvaluateResponse:
    """Evaluate a proposed tool call through schema, identity, policy, ML, and risk stages."""
    eval_resp, _ = await container.gateway.evaluate(
        db, payload, record_rate_limit=False, issue_approval_on_review=True
    )
    return eval_resp


@router.post("/gateway/execute", response_model=GatewayExecuteResponse, tags=["Gateway"])
async def gateway_execute(
    payload: ToolCallRequest,
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> GatewayExecuteResponse:
    """Intercept, authorize, execute only on ALLOW, and write a hash-chained audit event."""
    return await container.gateway.execute(db, payload)


@router.post("/gateway/approve/{token}", tags=["Gateway"])
async def approve_review_token(
    token: str,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Approve a pending human-in-the-loop REVIEW token so the call may proceed on re-submit."""
    res = await db.execute(select(ApprovalTokenORM).where(ApprovalTokenORM.token == token))
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Approval token not found.")
    if row.used:
        raise HTTPException(status_code=409, detail="Approval token already consumed.")
    row.approved = True
    await db.commit()
    return {
        "token": row.token,
        "approved": True,
        "trace_id": row.trace_id,
        "tool_name": row.tool_name,
        "agent_id": row.agent_id,
        "session_id": row.session_id,
    }


@router.get("/audit/events", response_model=list[AuditEventResponse], tags=["Audit"])
async def list_audit_events(
    agent_id: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    tool_name: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> list[AuditEventResponse]:
    """Query structured, redacted, hash-chained audit events."""
    stmt = select(AuditEventORM).order_by(desc(AuditEventORM.sequence_num))
    if agent_id:
        stmt = stmt.where(AuditEventORM.agent_id == agent_id)
    if session_id:
        stmt = stmt.where(AuditEventORM.session_id == session_id)
    if decision:
        stmt = stmt.where(AuditEventORM.decision == decision.upper())
    if tool_name:
        stmt = stmt.where(AuditEventORM.tool_name == tool_name)

    res = await db.execute(stmt.offset(offset).limit(limit))
    rows = res.scalars().all()

    events: list[AuditEventResponse] = []
    for r in rows:
        if q:
            haystack = (
                f"{r.trace_id} {r.agent_id} {r.tool_name} {' '.join(r.reason_codes)} "
                f"{json.dumps(r.redacted_arguments)}"
            ).lower()
            if q.lower() not in haystack:
                continue
        events.append(
            AuditEventResponse(
                id=r.id,
                sequence_num=r.sequence_num,
                timestamp=r.timestamp,
                trace_id=r.trace_id,
                agent_id=r.agent_id,
                session_id=r.session_id,
                tool_name=r.tool_name,
                decision=r.decision,
                reason_codes=r.reason_codes,
                risk_score=r.risk_score,
                risk_category=r.risk_category,
                anomaly_score=r.anomaly_score,
                execution_latency_ms=r.execution_latency_ms,
                policy_id=r.policy_id,
                policy_version=r.policy_version,
                redacted_arguments=r.redacted_arguments,
                provenance_flags=r.provenance_flags,
                prev_hash=r.prev_hash,
                record_hash=r.record_hash,
                hmac_signature=r.hmac_signature,
            )
        )
    return events


@router.get("/audit/verify", response_model=AuditVerifyResponse, tags=["Audit"])
async def verify_audit(
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> AuditVerifyResponse:
    """Verify hash-chain linkage and HMAC signatures across all audit events."""
    return await verify_audit_chain(db, hmac_key=container.hmac_key)


@router.get("/policies", tags=["Policies"])
async def get_policies(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    """Return loaded declarative YAML/JSON security policies and any validation errors."""
    policies = [doc.model_dump(mode="json") for doc in container.policy_engine.list_policies()]
    return {
        "count": len(policies),
        "policies": policies,
        "load_errors": container.policy_engine.load_errors,
    }


@router.post("/simulations/run", response_model=SimulationRunResponse, tags=["Evaluation Lab"])
async def run_simulations(
    payload: SimulationRunRequest,
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> SimulationRunResponse:
    """Run Security Evaluation Lab comparing Configurations A, B, and C on held-out scenarios."""
    return await container.evaluation_lab.run(
        db,
        configuration=payload.configuration,
        scenario_filter=payload.scenario_filter,
        seed=payload.seed,
    )


@router.get("/benchmarks", tags=["Benchmarks"])
async def get_benchmarks() -> dict[str, Any]:
    """Return reproducible benchmark results and ML evaluation metrics."""
    bench_path = Path("benchmarks/benchmark_results.json")
    ml_report_path = Path("datasets/ml_evaluation_report.json")

    bench_data: dict[str, Any] = {}
    if bench_path.exists():
        bench_data = json.loads(bench_path.read_text(encoding="utf-8"))

    ml_data: dict[str, Any] = {}
    if ml_report_path.exists():
        ml_data = json.loads(ml_report_path.read_text(encoding="utf-8"))

    if not bench_data and not ml_data:
        raise HTTPException(
            status_code=404,
            detail="Benchmark artifacts not generated yet. Run benchmarks/run_benchmarks.py first.",
        )

    return {
        "status": "available",
        "gateway_benchmarks": bench_data.get("gateway_benchmarks", {}),
        "security_lab_comparison": bench_data.get("security_lab_comparison", []),
        "ml_evaluation": ml_data,
        "generated_at": bench_data.get("generated_at") or ml_data.get("generated_at", "unknown"),
        "seed": bench_data.get("seed", 42),
    }


@router.get("/analytics", response_model=AnalyticsResponse, tags=["Observability"])
async def get_analytics(
    db: AsyncSession = Depends(get_db),
    container: AppContainer = Depends(get_container),
) -> AnalyticsResponse:
    """Compute real-time analytics strictly from persisted audit records and gateway telemetry."""
    res = await db.execute(select(AuditEventORM).order_by(AuditEventORM.sequence_num))
    events = list(res.scalars().all())

    total = len(events)
    allowed = sum(1 for e in events if e.decision == "ALLOW")
    blocked = sum(1 for e in events if e.decision == "BLOCK")
    review = sum(1 for e in events if e.decision == "REVIEW")

    avg_risk = round(sum(e.risk_score for e in events) / total, 4) if total else 0.0

    # Compute P50/P95/P99 from persisted events (falling back to runtime metrics buffer if empty)
    if events:
        lat_arr = np.array([e.execution_latency_ms for e in events], dtype=np.float64)
        p50 = round(float(np.percentile(lat_arr, 50)), 3)
        p95 = round(float(np.percentile(lat_arr, 95)), 3)
        p99 = round(float(np.percentile(lat_arr, 99)), 3)
    else:
        pct = container.metrics.latency_percentiles()
        p50, p95, p99 = pct["p50_ms"], pct["p95_ms"], pct["p99_ms"]

    risk_counts = Counter(e.risk_category for e in events)
    risk_distribution = [
        {"category": cat, "count": risk_counts.get(cat, 0)}
        for cat in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    ]

    # Timeline grouped by minute bucket (most recent 24 buckets)
    timeline_buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"bucket": "", "ALLOW": 0, "BLOCK": 0, "REVIEW": 0, "total": 0}
    )
    for e in events:
        label = e.timestamp.strftime("%H:%M")
        b = timeline_buckets[label]
        b["bucket"] = label
        b[e.decision] = b.get(e.decision, 0) + 1
        b["total"] += 1
    decision_timeline = list(timeline_buckets.values())[-24:]

    # Agent activity
    agent_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"agent_id": "", "total": 0, "allowed": 0, "blocked": 0, "review": 0}
    )
    for e in events:
        st = agent_stats[e.agent_id]
        st["agent_id"] = e.agent_id
        st["total"] += 1
        if e.decision == "ALLOW":
            st["allowed"] += 1
        elif e.decision == "BLOCK":
            st["blocked"] += 1
        else:
            st["review"] += 1
    agent_activity = sorted(agent_stats.values(), key=lambda x: x["total"], reverse=True)[:12]

    # Tool usage
    tool_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"tool_name": "", "total": 0, "allowed": 0, "blocked": 0, "review": 0}
    )
    for e in events:
        st = tool_stats[e.tool_name]
        st["tool_name"] = e.tool_name
        st["total"] += 1
        if e.decision == "ALLOW":
            st["allowed"] += 1
        elif e.decision == "BLOCK":
            st["blocked"] += 1
        else:
            st["review"] += 1
    tool_usage = sorted(tool_stats.values(), key=lambda x: x["total"], reverse=True)

    # Policy violations (non-ALLOW reason codes, excluding benign POLICY_ALLOW prefix)
    violation_counts: Counter[str] = Counter()
    for e in events:
        if e.decision != "ALLOW":
            for code in e.reason_codes:
                if code not in ("POLICY_ALLOW", "HUMAN_APPROVAL_GRANTED"):
                    violation_counts[code] += 1
    policy_violations = [
        {"reason_code": code, "count": cnt} for code, cnt in violation_counts.most_common(10)
    ]

    anomalous_events = [
        e for e in events if e.anomaly_score >= container.anomaly_detector.decision_threshold
    ]
    anomaly_summary = {
        "total_anomalies": len(anomalous_events),
        "avg_anomaly_score": round(sum(e.anomaly_score for e in events) / total, 4)
        if total
        else 0.0,
        "max_anomaly_score": round(max((e.anomaly_score for e in events), default=0.0), 4),
        "threshold": container.anomaly_detector.decision_threshold,
    }

    return AnalyticsResponse(
        total_requests=total,
        allowed_count=allowed,
        blocked_count=blocked,
        review_count=review,
        avg_risk_score=avg_risk,
        p50_latency_ms=p50,
        p95_latency_ms=p95,
        p99_latency_ms=p99,
        risk_distribution=risk_distribution,
        decision_timeline=decision_timeline,
        agent_activity=agent_activity,
        tool_usage=tool_usage,
        policy_violations=policy_violations,
        anomaly_summary=anomaly_summary,
    )
