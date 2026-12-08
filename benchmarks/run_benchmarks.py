"""Reproducible benchmark harness measuring security, ML, latency, and overhead."""

import asyncio
import json
import tempfile
import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
from backend.container import AppContainer
from backend.db import AgentORM, Base, SessionORM, create_engine_and_sessionmaker
from backend.ml.training import train_and_evaluate
from backend.schemas.common import TrustLevel
from backend.schemas.gateway import ProvenanceRecord, ToolCallRequest
from backend.security.identity import hash_api_token
from backend.tools.mock_tools import MockToolExecutor


async def run_all_benchmarks(
    output_json: Path = Path("benchmarks/benchmark_results.json"),
    seed: int = 42,
    throughput_iterations: int = 150,
) -> dict[str, Any]:
    """Execute reproducible ML, Security Evaluation Lab, and Gateway overhead benchmarks."""
    ml_report = train_and_evaluate(
        dataset_dir=Path("datasets"),
        model_path=Path("datasets/isolation_forest_model.joblib"),
        report_path=Path("datasets/ml_evaluation_report.json"),
        seed=seed,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "bench.db"
        engine, session_factory = create_engine_and_sessionmaker(
            f"sqlite+aiosqlite:///{db_path.as_posix()}"
        )
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        container = AppContainer(
            policy_dir=Path("policies"),
            model_path=Path("datasets/isolation_forest_model.joblib"),
            hmac_key="benchmark-integrity-key",
        )

        # 1. Security Evaluation Lab A/B/C Comparison
        async with session_factory() as db:
            lab_result = await container.evaluation_lab.run(db, configuration="all", seed=seed)

        # 2. Baseline unprotected mock tool latency
        raw_tools = MockToolExecutor()
        baseline_latencies: list[float] = []
        t_raw_start = time.perf_counter()
        for _ in range(throughput_iterations):
            t0 = time.perf_counter()
            raw_tools.execute("retrieve_document", {"resource_id": "kb/refund-policy"})
            baseline_latencies.append((time.perf_counter() - t0) * 1000.0)
        raw_total_s = max(1e-6, time.perf_counter() - t_raw_start)

        # 3. Full Security Gateway latency, throughput, and memory footprint
        tracemalloc.start()
        gateway_latencies: list[float] = []
        async with session_factory() as db:
            token = "tvn-bench-token-01"
            db.add(
                AgentORM(
                    agent_id="bench-agent-01",
                    name="Benchmark Agent",
                    role="customer_support_agent",
                    policy_id="customer_support_v1",
                    approved_scopes=["customer_support"],
                    token_hash=hash_api_token(token),
                    status="active",
                )
            )
            db.add(
                SessionORM(
                    session_id="bench-sess-01",
                    agent_id="bench-agent-01",
                    user_id="bench-user",
                    approved_task_scope="customer_support",
                    max_calls=throughput_iterations + 50,
                    calls_used=0,
                    budget_limit_usd=100.0,
                    budget_used_usd=0.0,
                    status="active",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            await db.commit()

            # Reset rate limiter cleanly every 15 requests in throughput test so we measure
            # authorized pipeline throughput rather than rate-limit rejections
            t_gw_start = time.perf_counter()
            for idx in range(throughput_iterations):
                if idx % 15 == 0:
                    container.rate_limiter.reset()
                req = ToolCallRequest(
                    agent_id="bench-agent-01",
                    session_id="bench-sess-01",
                    tool_name="retrieve_document",
                    arguments={"resource_id": "kb/refund-policy", "query": "refund"},
                    task_scope="customer_support",
                    auth_token=token,
                    provenance=[
                        ProvenanceRecord(
                            source_id="bench-user",
                            trust_level=TrustLevel.USER_AUTHORIZED,
                            origin="bench-harness",
                        )
                    ],
                )
                t0 = time.perf_counter()
                await container.gateway.execute(db, req)
                gateway_latencies.append((time.perf_counter() - t0) * 1000.0)
            gw_total_s = max(1e-6, time.perf_counter() - t_gw_start)

        _, peak_mem_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        await engine.dispose()

    gw_arr = np.array(gateway_latencies, dtype=np.float64)
    raw_arr = np.array(baseline_latencies, dtype=np.float64)

    p50_gw = round(float(np.percentile(gw_arr, 50)), 3)
    p95_gw = round(float(np.percentile(gw_arr, 95)), 3)
    p99_gw = round(float(np.percentile(gw_arr, 99)), 3)
    p50_raw = round(float(np.percentile(raw_arr, 50)), 3)

    results = {
        "generated_at": datetime.now(UTC).isoformat(),
        "seed": seed,
        "throughput_iterations": throughput_iterations,
        "gateway_benchmarks": {
            "throughput_req_per_sec": round(throughput_iterations / gw_total_s, 2),
            "unprotected_throughput_req_per_sec": round(throughput_iterations / raw_total_s, 2),
            "p50_latency_ms": p50_gw,
            "p95_latency_ms": p95_gw,
            "p99_latency_ms": p99_gw,
            "unprotected_p50_latency_ms": p50_raw,
            "gateway_overhead_p50_ms": round(max(0.0, p50_gw - p50_raw), 3),
            "peak_traced_memory_mb": round(peak_mem_bytes / (1024.0 * 1024.0), 3),
        },
        "ml_comparison": ml_report["test_comparison"],
        "security_lab_comparison": [s.model_dump() for s in lab_result.summaries],
    }

    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    out = asyncio.run(run_all_benchmarks())
    print(json.dumps(out, indent=2))
