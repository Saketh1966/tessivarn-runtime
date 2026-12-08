# Tessivarn Engineering & ML Security Interview Preparation Guide

## 1. Why This Project Was Developed
AI agents equipped with tool-use capabilities shift LLM risks from passive text generation to active side effects: unauthorized data exfiltration, unintended record mutations, prompt-injection-driven tool abuse, and runaway loop costs. Most agent frameworks embed tool checks inside the prompt or rely on ad-hoc `if` statements inside tool wrappers. **Tessivarn** separates security enforcement into an independent, fail-closed runtime gateway (`SecurityGateway`) that mediates every proposed tool call before execution.

## 2. System Architecture
The request lifecycle follows an 11-stage modular pipeline:
1. **Agent Simulator** proposes a `ToolCallRequest` (`agent_id`, `session_id`, `tool_name`, `arguments`, `task_scope`, `provenance`).
2. **Security Gateway** (`backend/security/gateway.py`) intercepts the call before any tool runs.
3. **Schema Validation** (`schema_validator.py`) verifies tool registration, strict Pydantic argument types (`extra="forbid"`), payload size (`<= 16 KB`), email destination format, and path traversal (`..`).
4. **Identity & Session Verification** (`identity.py`) checks constant-time SHA-256 token hash, agent status, session ownership, TTL expiration, task scope binding, call quota, and USD execution budget.
5. **Trust & Provenance Analysis** (`provenance.py`) classifies sources (`trusted_application_configuration`, `user_authorized_instructions`, `untrusted_documents`, `untrusted_tool_responses`, `model_generated_content`) and detects prompt injection or untrusted influence over privileged fields.
6. **Deterministic Policy Engine** (`policy_engine.py`) evaluates YAML/JSON policies with explicit denial precedence, RBAC tool allowlists, read/write separation, resource pattern matching, data classification ceilings, approved destinations, and sliding-window rate limits.
7. **Behavioral Anomaly Detection** (`anomaly_detector.py` + `features.py`) extracts 8 session-window features and scores them with `IsolationForest`.
8. **Explainable Risk Engine** (`risk_engine.py`) combines policy + provenance + ML anomaly rank into a heuristic `[0, 1]` risk score, `RiskCategory`, reason codes, and final decision (`ALLOW`, `BLOCK`, `REVIEW`).
9. **Mock Tool Execution** (`mock_tools.py`) runs only when `decision == ALLOW`.
10. **Audit Logging** (`audit/logger.py`) redacts sensitive fields/PII (`redactor.py`) and persists SHA-256 hash-chained + HMAC-signed records into SQLite.
11. **Observability & Dashboard** exposes Prometheus `/metrics`, `/analytics`, `/audit/verify`, and a React/TypeScript/Recharts console.

## 3. Why FastAPI Was Selected
- **Schema-first validation**: Native Pydantic v2 integration gives strict request/response typing, automatic OpenAPI 3.1 docs, and zero-boilerplate serialization.
- **Async I/O**: Matches non-blocking SQLite (`aiosqlite`), future async policy/feature stores, and optional async Ollama calls.
- **Dependency & testing ergonomics**: Clean lifespan management and `httpx.ASGITransport` integration allow deterministic in-process integration testing without spinning up external sockets.

## 4. Why Isolation Forest Was Selected
- **Unsupervised normal-only fit**: Trained on `2,000` normal synthetic traces (`contamination=0.03`) without requiring labeled attack data during training.
- **Multi-dimensional drift detection**: Isolates anomalies using random feature splits, naturally catching combined shifts (e.g., elevated frequency + elevated sensitive ratio + large payload + low sequence entropy) that evade single-threshold rules. In our held-out test (`n=1,040`), Isolation Forest achieved **0.9958 precision, 0.9917 recall, 0.9937 F1, 0.9997 PR-AUC, and 0.0013 FPR**, outperforming the rule-based baseline (`0.8125` recall, `0.8966` F1).
- **Low memory & fast CPU inference**: `0.625 MB` peak traced memory with zero GPU dependency.

## 5. Alternative ML Models & Comparison
| Model | Strengths | Weaknesses for Agent Runtime Gateway |
|---|---|---|
| **Isolation Forest (Selected)** | Fast CPU training/inference, handles non-linear multi-feature drift, minimal hyperparameter sensitivity | Scores are uncalibrated anomaly ranks; ignores temporal order unless sequence features (entropy, repeats) are engineered |
| **One-Class SVM** | Strong margin boundary on clean scaled features | $O(n^2)$–$O(n^3)$ training scaling, sensitive to RBF gamma tuning |
| **Local Outlier Factor (LOF)** | Captures local density anomalies | Memory-heavy at inference (retains training neighborhood), slower tail latency |
| **Autoencoder (MLP)** | Models complex non-linear feature correlations | Requires PyTorch/TF heavyweight runtime, harder threshold explainability |
| **Supervised Classifier (XGBoost/RF)** | High accuracy on known attacks | Fails to generalize to unseen attack vectors not present in training labels |

## 6. Deterministic vs. Probabilistic Security
Deterministic controls enforce **hard invariants** (RBAC, explicit denies, schema validity, token verification, provenance isolation). Probabilistic/ML models provide **soft behavioral defense-in-depth** against abuse inside nominal policy bounds (e.g., credentialed scraping loops). In Tessivarn, ML can escalate `ALLOW -> REVIEW/BLOCK`, but can **never** override a deterministic `BLOCK`.

## 7. Authorization Architecture
Tessivarn uses **deny-by-default** RBAC + resource-pattern ACLs + read/write operation separation + session scoping:
- Every tool is mapped to `READ` or `WRITE`.
- Policies evaluate `explicit_denies` first, then global provenance isolation, session quotas/rate limits, task scope, tool allowlist, read/write role lists, approved destinations, data classification ceiling, resource patterns (`fnmatch`), and finally `review_triggers`.
- `REVIEW` decisions issue a cryptographic `approval_token` bound to `(agent_id, session_id, tool_name, sha256(arguments))`.

## 8. Evaluation Methodology
- **ML Evaluation**: Three independent RNG-seeded splits: `train` (`2,000` normal), `validation` (`500` normal + `150` anomalous, used solely to tune `decision_threshold=0.61` with `FPR <= 3%`), and held-out `test` (`800` normal + `240` anomalous across 4 adversarial patterns).
- **Security Evaluation Lab**: Evaluates 20 held-out scenarios across 10 categories under identical conditions for **Config A** (unprotected), **Config B** (deterministic policy only), and **Config C** (deterministic policy + Isolation Forest ML). Measured results: Config A `0.0%` prevention, Config B `92.86%` prevention, Config C `100.0%` prevention with `0.0%` false blocking.

## 9. Scalability
- Stateless validation, policy evaluation, and Isolation Forest scoring scale horizontally behind an API load balancer.
- Current bottlenecks in the prototype are **in-memory** `SlidingWindowRateLimiter` / `SessionBehaviorTracker` and **single-writer SQLite** with an `asyncio.Lock` for hash-chain sequencing.
- To scale horizontally: move rate limits and session feature windows to Redis Lua scripts/sorted sets, move policy storage to versioned PostgreSQL/etcd with local read caches, and offload audit hashing/shipping to a partitioned append-only queue (Kafka -> ClickHouse + WORM S3).

## 10. Design Trade-Offs
- **Synchronous durability vs. throughput**: Committing audit events synchronously before returning `GatewayExecuteResponse` guarantees no unlogged tool execution, yielding `18.41 req/s` (`53.36 ms` P50) on local SQLite, versus higher throughput with async buffered logging (which risks losing the final audit entry on crash).
- **Zero external dependencies vs. distributed state**: Choosing SQLite + local joblib + deterministic simulators ensures zero-cost local reproducibility while bounding horizontal multi-node deployment.

## 11. Current Limitations
1. Trained on synthetic traces rather than production multi-tenant enterprise logs.
2. Regex-based prompt injection heuristics and explicit `influenced_fields` metadata cannot catch arbitrary semantic obfuscation inside raw LLM prompts without deeper taint tracking.
3. Single-process in-memory rate limiter and behavior tracker do not share state across multiple worker processes.
4. Hash chaining detects tampering inside the SQLite table but requires external WORM storage to prevent root-level chain rewriting.

## 12. Production Deployment Considerations
- Run multiple Uvicorn/Gunicorn workers behind TLS termination (Nginx/Envoy) with external secret management for `TESSIVARN_AUDIT_HMAC_KEY` and agent tokens.
- Replace SQLite with PostgreSQL (`asyncpg`) + Redis for distributed rate limiting and session feature windows.
- Ship audit records asynchronously (with outbox pattern) to immutable WORM storage (S3 Object Lock) and SIEM pipelines.
- Continuously monitor feature drift, false-blocking rates, and retrain/re-validate Isolation Forest thresholds against curated production baselines.
