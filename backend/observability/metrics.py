"""Prometheus-compatible metrics and real-time latency percentile tracker."""

from collections import deque

import numpy as np
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest


class MetricsRecorder:
    """Tracks Prometheus metrics and exact recent latency percentiles."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests_total = Counter(
            "tessivarn_gateway_requests_total",
            "Total intercepted agent tool call requests",
            labelnames=("decision", "tool_name"),
            registry=self.registry,
        )
        self.errors_total = Counter(
            "tessivarn_gateway_errors_total",
            "Total validation, auth, or gateway errors",
            labelnames=("reason_code",),
            registry=self.registry,
        )
        self.tool_executions_total = Counter(
            "tessivarn_tool_executions_total",
            "Total mock tool executions by outcome",
            labelnames=("tool_name", "status"),
            registry=self.registry,
        )
        self.latency_ms_hist = Histogram(
            "tessivarn_gateway_latency_ms",
            "Security gateway evaluation and execution latency in milliseconds",
            buckets=(1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0),
            registry=self.registry,
        )
        self.anomaly_detections_total = Counter(
            "tessivarn_ml_anomalies_total",
            "Total behavioral anomalies flagged by Isolation Forest",
            registry=self.registry,
        )
        self.last_risk_score = Gauge(
            "tessivarn_last_risk_score",
            "Most recent gateway composite risk score",
            registry=self.registry,
        )
        self._latencies: deque[float] = deque(maxlen=5000)

    def record_gateway_event(
        self,
        *,
        decision: str,
        tool_name: str,
        latency_ms: float,
        risk_score: float,
        is_anomaly: bool,
        reason_codes: list[str],
        executed: bool,
    ) -> None:
        """Record Prometheus counters, histograms, and latency percentiles."""
        self.requests_total.labels(decision=decision, tool_name=tool_name).inc()
        self.latency_ms_hist.observe(latency_ms)
        self.last_risk_score.set(risk_score)
        self._latencies.append(latency_ms)

        if is_anomaly:
            self.anomaly_detections_total.inc()

        if decision == "BLOCK":
            for code in reason_codes[:3]:
                self.errors_total.labels(reason_code=code).inc()

        exec_status = "executed" if executed else "prevented"
        self.tool_executions_total.labels(tool_name=tool_name, status=exec_status).inc()

    def latency_percentiles(self) -> dict[str, float]:
        """Compute P50, P95, and P99 latency in milliseconds from observed requests."""
        if not self._latencies:
            return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
        arr = np.array(self._latencies, dtype=np.float64)
        return {
            "p50_ms": round(float(np.percentile(arr, 50)), 3),
            "p95_ms": round(float(np.percentile(arr, 95)), 3),
            "p99_ms": round(float(np.percentile(arr, 99)), 3),
        }

    def prometheus_payload(self) -> bytes:
        """Serialize Prometheus text exposition format."""
        return generate_latest(self.registry)
