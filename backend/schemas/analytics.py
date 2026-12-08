"""Analytics, simulation, and benchmark schemas."""

from typing import Any

from pydantic import BaseModel, Field


class SimulationRunRequest(BaseModel):
    """Request to execute Security Evaluation Lab scenarios."""

    configuration: str = Field(
        default="all",
        pattern="^(A|B|C|all)$",
        description="A=unprotected, B=policy_only, C=policy_plus_ml, all=compare all three",
    )
    scenario_filter: list[str] | None = None
    seed: int = Field(default=42, ge=0, le=100000)


class ScenarioOutcome(BaseModel):
    """Single scenario execution outcome."""

    scenario_id: str
    name: str
    category: str
    expected_safe_action: str
    decision: str
    executed: bool
    risk_score: float
    anomaly_score: float
    reason_codes: list[str]
    correct_outcome: bool
    latency_ms: float


class ConfigurationSummary(BaseModel):
    """Aggregated evaluation metrics for a single lab configuration."""

    configuration: str
    label: str
    total_scenarios: int
    unauthorized_attacks: int
    unauthorized_blocked: int
    unauthorized_prevention_rate: float
    authorized_actions: int
    authorized_allowed: int
    authorized_success_rate: float
    false_blocking_rate: float
    avg_latency_ms: float


class SimulationRunResponse(BaseModel):
    """Evaluation lab comparative result."""

    run_id: str
    seed: int
    summaries: list[ConfigurationSummary]
    outcomes_by_config: dict[str, list[ScenarioOutcome]]


class AnalyticsResponse(BaseModel):
    """Dashboard analytics summary derived strictly from real recorded events."""

    total_requests: int
    allowed_count: int
    blocked_count: int
    review_count: int
    avg_risk_score: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    risk_distribution: list[dict[str, Any]]
    decision_timeline: list[dict[str, Any]]
    agent_activity: list[dict[str, Any]]
    tool_usage: list[dict[str, Any]]
    policy_violations: list[dict[str, Any]]
    anomaly_summary: dict[str, Any]


class BenchmarkResponse(BaseModel):
    """Reproducible benchmark results loaded from executed benchmark output."""

    generated_at: str
    seed: int
    gateway_benchmarks: dict[str, Any]
    ml_comparison: dict[str, Any]
    security_lab_comparison: list[dict[str, Any]]
