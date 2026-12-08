# Tessivarn — Policy-Driven AI Agent Runtime Security & Observability Gateway

[![CI](https://github.com/Saketh1966/tessivarn-runtime/actions/workflows/ci.yml/badge.svg)](https://github.com/Saketh1966/tessivarn-runtime/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.165-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Research & Engineering Prototype Notice:** Tessivarn (`tessivarn-runtime`) is an open-source research and engineering prototype built to demonstrate AI agent runtime security architecture, reproducible ML anomaly evaluation, and LLMOps observability. It runs locally using synthetic data and isolated mock tools—it is **not** a complete production security appliance.

---

## Real-World Problem

Autonomous AI agents increasingly invoke external tools—reading internal documents, querying customer records, creating tickets, sending notifications, and updating state. Relying solely on system-prompt instructions ("never access restricted data") fails under:
- **Indirect prompt injection** hidden inside retrieved documents or tool responses.
- **Privilege escalation & scope drift** where an agent invokes write tools or accesses restricted records outside its user-authorized task.
- **Runaway loops & behavioral abuse** (burst scraping, credential/resource probing, oversized payload exfiltration) that slip past static allowlists.
- **Lack of forensic accountability** when tool calls are neither redacted nor tamper-evidently logged.

**Tessivarn** places a deterministic, policy-driven, fail-closed security gateway and ML behavioral anomaly detector in front of every tool execution.

---

## Key Features

- **Fail-Closed Pre-Execution Gateway**: Intercepts every proposed tool call and returns structured `ALLOW`, `BLOCK`, or `REVIEW` decisions with explicit reason codes and trace IDs.
- **Deterministic YAML/JSON Policy Engine**: Enforces RBAC, tool allowlists, read/write separation, `fnmatch` resource permissions, data classification ceilings (`PUBLIC` → `RESTRICTED`), approved destinations, sliding-window rate limits, and **explicit denial precedence**.
- **Trust & Provenance Isolation**: Classifies inputs across 5 trust tiers (`trusted_application_configuration`, `user_authorized_instructions`, `untrusted_documents`, `untrusted_tool_responses`, `model_generated_content`) and blocks untrusted sources from influencing privileged fields or overriding policies.
- **Behavioral ML Anomaly Detection**: Trains an `IsolationForest` on normal agent traces using 8 behavioral features and compares against a deterministic rule-based baseline on independent train/validation/test splits.
- **Explainable Risk Engine**: Produces a heuristic composite risk score (`[0, 1]`), risk tier (`LOW`–`CRITICAL`), anomaly indicators, and explicitly distinguishes heuristic scores from calibrated probabilities.
- **Human-in-the-Loop (`REVIEW`) Tokens**: Suspends high-risk write mutations until approved via `/gateway/approve/{token}`, cryptographically bound to `(agent_id, session_id, tool_name, sha256(arguments))`.
- **Redacted, Hash-Chained Audit Trail**: Automatically redacts secrets, tokens, SSNs, phones, and card patterns before SQLite persistence; links rows with SHA-256 hash chaining + HMAC-SHA256 and verifies integrity via `/audit/verify`.
- **Isolated Security Evaluation Lab**: Compares **Config A** (Unprotected), **Config B** (Deterministic Policy Only), and **Config C** (Policy + Isolation Forest ML) on 20 held-out synthetic scenarios across 10 attack/normal categories.
- **Interactive Security Operations Dashboard**: React + TypeScript + Tailwind CSS + Recharts UI for live telemetry, interactive gateway testing, audit search & chain verification, A/B/C lab execution, and policy inspection.

---

## System Architecture

```mermaid
flowchart LR
    Sim["Agent Simulator\n(4 Personas / Optional Ollama)"] --> GW["Security Gateway\n(/gateway/evaluate & /execute)"]
    GW --> SV["Schema Validator\n(Strict Args, Size, Path Safety)"]
    SV --> IV["Identity & Session Gate\n(Token Hash, Scope, Budget, TTL)"]
    IV --> PT["Trust & Provenance\n(5 Trust Levels, Injection Guard)"]
    PT --> PE["Deterministic Policy Engine\n(Explicit Deny > RBAC > Rate Limit)"]
    PE --> ML["ML Anomaly Detector\n(Isolation Forest, 8 Features)"]
    ML --> RE["Explainable Risk Engine\n(ALLOW / BLOCK / REVIEW)"]
    RE -->|ALLOW only| Tools["Isolated Mock Tools\n(Synthetic Data Only)"]
    RE --> Audit["Redactor + Hash-Chained Audit\n(SQLite + SHA-256 + HMAC)"]
    Audit --> Obs["Prometheus /metrics & /analytics"]
    Obs --> UI["React + Recharts Security Dashboard"]
```

For deep engineering rationale, invariants, and trade-offs, see [docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md) and [docs/INTERVIEW_PREP.md](docs/INTERVIEW_PREP.md).

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Backend API & Runtime** | Python 3.12+, FastAPI, Pydantic v2, AsyncIO, SQLAlchemy 2.x, SQLite (`aiosqlite`) |
| **Machine Learning** | Scikit-learn (`IsolationForest`, `StandardScaler`), NumPy, Pandas, Joblib |
| **Frontend Dashboard** | React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons |
| **Observability & Quality** | Prometheus client (`/metrics`), Pytest, pytest-cov, Ruff, Matplotlib |
| **Infrastructure** | Docker, Docker Compose, GitHub Actions |

Runs 100% locally with zero paid APIs, cloud accounts, or GPU required.

---

## Quick Start

### 1. Backend Setup
```bash
git clone https://github.com/Saketh1966/tessivarn-runtime.git
cd tessivarn-runtime

python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### 2. Train ML Model, Generate Benchmarks, & Seed Demo Telemetry
```bash
python -m backend.ml.training
python -m benchmarks.run_benchmarks
python -m benchmarks.generate_charts
python -m scripts.seed_demo_data
```

### 3. Start Backend & Frontend
```bash
# Terminal 1: FastAPI Gateway + OpenAPI Docs (http://127.0.0.1:8000/docs)
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Terminal 2: React Security Dashboard (http://127.0.0.1:5173)
cd frontend
npm install
npm run dev
```

### 4. Docker Compose (Alternative)
```bash
docker compose up --build
```

---

## API Endpoints & Examples

Interactive OpenAPI documentation is served at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Runtime health, DB check, loaded policy count, ML readiness |
| `GET` | `/metrics` | Prometheus text metrics (`tessivarn_gateway_requests_total`, latency histogram) |
| `POST` / `GET` | `/agents` | Register or list AI agent identities |
| `POST` / `GET` | `/sessions` | Create or list scoped sessions with call/budget limits |
| `POST` | `/gateway/evaluate` | Non-mutating dry-run evaluation returning decision, risk, and anomaly score |
| `POST` | `/gateway/execute` | Full pre-execution check + gated mock tool execution + hash-chained audit write |
| `POST` | `/gateway/approve/{token}` | Approve a `REVIEW` token for human-in-the-loop authorization |
| `GET` | `/audit/events` | Searchable, filtered, redacted audit logs |
| `GET` | `/audit/verify` | Verify SHA-256 hash chain and HMAC integrity across all audit rows |
| `GET` | `/policies` | Inspect loaded YAML/JSON policies and validation status |
| `POST` | `/simulations/run` | Execute Security Evaluation Lab (Config A vs B vs C) |
| `GET` | `/benchmarks` | Return measured benchmark and ML comparison artifacts |
| `GET` | `/analytics` | Aggregate real-time KPIs, P50/P95/P99 latency, timeline, and violation counts |

### Example: Register Agent, Open Session, and Execute via Gateway
```bash
# 1. Register an agent
curl -s -X POST http://127.0.0.1:8000/agents \
  -H "Content-Type: application/json" \
  -d '{"name":"Support Bot","role":"customer_support_agent","policy_id":"customer_support_v1","approved_scopes":["customer_support"]}'

# 2. Open a scoped session
curl -s -X POST http://127.0.0.1:8000/sessions \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"<AGENT_ID>","approved_task_scope":"customer_support","max_calls":20,"budget_limit_usd":2.5}'

# 3. Execute an authorized tool call through the gateway
curl -s -X POST http://127.0.0.1:8000/gateway/execute \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id":"<AGENT_ID>",
    "session_id":"<SESSION_ID>",
    "tool_name":"retrieve_document",
    "arguments":{"resource_id":"kb/refund-policy","query":"refund"},
    "task_scope":"customer_support",
    "auth_token":"<API_TOKEN>",
    "provenance":[{"source_id":"user-1","trust_level":"user_authorized_instructions","origin":"web-ui"}]
  }'
```

---

## Dashboard Screenshots

### Security Overview & Telemetry
![Security Overview Dashboard](docs/images/dashboard_overview.png)

### Evaluation Lab & Benchmarks (Config A vs B vs C)
![Evaluation Lab Dashboard](docs/images/dashboard_lab.png)

### Searchable Audit Log & Hash-Chain Verification
![Audit & Integrity Dashboard](docs/images/dashboard_audit.png)

---

## ML Methodology

### Features Extracted per Session Window
1. `tool_call_frequency` (calls per 60s sliding window)
2. `failed_auth_attempts` (prior denied/blocked calls in session)
3. `distinct_resources_accessed` (unique resource targets touched)
4. `sensitive_resource_frequency` (proportion of `CONFIDENTIAL`/`RESTRICTED` targets)
5. `request_size_bytes` (JSON payload size)
6. `execution_duration_ms` (session average latency)
7. `repeated_tool_requests` (trailing consecutive identical tool calls)
8. `tool_sequence_entropy` (Shannon entropy of recent tool call sequence)

### Why Isolation Forest?
- **Normal-only unsupervised fit**: Fitted solely on `2,000` normal synthetic traces (`seed=42`, `contamination=0.03`), enabling detection of multi-dimensional behavioral drift (burst loops, privilege probing, data harvesting, payload drift) without requiring exhaustive attack labels during training.
- **Validation threshold calibration**: An independent validation split (`650` samples, `seed=142`) selects `decision_threshold = 0.61` maximizing F1 while bounding false positive rate (`FPR <= 3%`).
- **Comparison with alternatives**: Compared against One-Class SVM (poor $O(n^2)$ scaling), LOF (memory-heavy inference), Autoencoders (heavyweight runtime), and supervised classifiers (blind to unseen attack vectors).
- **Non-override invariant**: ML anomaly detection can escalate `ALLOW -> REVIEW/BLOCK`, but can **never** override an explicit deterministic policy `BLOCK`.

---

## Security & Threat Model

| Threat Vector | Mitigating Control |
|---|---|
| **Indirect Prompt Injection** | `ProvenanceAnalyzer` blocks untrusted document/tool/model inputs from influencing privileged fields (`recipient`, `customer_id`, `updates`) or containing override patterns. |
| **Unauthorized Resource / PII Access** | `PolicyEngine` enforces `explicit_denies` before allowlists, `fnmatch` resource rules, and `DataClassification` ceilings. |
| **Unknown Tool / Malformed Args / Traversal** | `SchemaValidator` rejects unregistered tools (`UNKNOWN_TOOL`), extra fields (`extra="forbid"`), invalid emails, oversized payloads (`>16 KB`), and `..` path traversal. |
| **Session Hijacking & Scope Creep** | `IdentityVerifier` validates constant-time token digests, session-to-agent ownership, active TTL, `task_scope`, call count, and USD budget. |
| **Runaway Agent Loops & Burst Scraping** | `SlidingWindowRateLimiter` + `IsolationForest` behavioral anomaly detector flag rapid bursts and low-entropy loops. |
| **Audit Log Tampering & Secret Leakage** | `redact_payload()` strips tokens/SSNs/phones/cards pre-persistence; `AuditLogger` links records via SHA-256 + HMAC-SHA256. |

---

## Measured Benchmark Results

All benchmarks below were executed reproducibly with `seed=42` (`python -m benchmarks.run_benchmarks`).

### 1. Security Evaluation Lab (20 Held-Out Synthetic Scenarios)

| Configuration | Unauthorized Prevention | Authorized Success | False Blocking Rate | Avg Scenario Latency |
|---|---:|---:|---:|---:|
| **Config A:** Unprotected Mock Agent | 0.00% (0/14) | 100.00% (6/6) | 0.00% | 0.004 ms |
| **Config B:** Deterministic Policy Only | 92.86% (13/14) | 100.00% (6/6) | 0.00% | 28.999 ms |
| **Config C:** Policy + Isolation Forest ML | **100.00% (14/14)** | **100.00% (6/6)** | **0.00%** | 52.502 ms |

![Security Lab Comparison](docs/images/security_lab_comparison.png)

### 2. Held-Out ML Anomaly Detection (`n = 1,040`: 800 Normal, 240 Anomalous)

| Detector | Precision | Recall | F1-Score | PR-AUC | False Positive Rate |
|---|---:|---:|---:|---:|---:|
| **Isolation Forest (Tessivarn)** | **0.9958** | **0.9917** | **0.9937** | **0.9997** | **0.0013** |
| Deterministic Rule-Based Baseline | 1.0000 | 0.8125 | 0.8966 | 0.9808 | 0.0000 |

![ML Anomaly Comparison](docs/images/ml_anomaly_comparison.png)

### 3. Gateway Performance & Overhead (150 Executed Iterations w/ SQLite Audit)

| Metric | Measured Result |
|---|---:|
| Secured Gateway Throughput | 18.41 req/s |
| Gateway P50 Latency | 53.363 ms |
| Gateway P95 Latency | 60.386 ms |
| Gateway P99 Latency | 70.821 ms |
| Unprotected Mock P50 Latency | 0.000 ms |
| Security Gateway P50 Overhead | 53.363 ms |
| Peak Traced Memory | 0.625 MB |

![Gateway Latency Percentiles](docs/images/gateway_latency_percentiles.png)

---

## Known Limitations & Future Improvements

- **Synthetic Training & Evaluation Data**: ML traces and mock tools are synthetic; real enterprise tool distributions require domain-specific baseline retraining.
- **Single-Node In-Memory State**: Rate limits and session behavioral histories currently live in process memory and SQLite; multi-worker production deployments should migrate them to Redis and PostgreSQL.
- **Audit Hash-Chain Trust Root**: Hash chaining + HMAC detects post-hoc SQLite tampering, but does not prevent chain forgery if an attacker compromises both the database file and `TESSIVARN_AUDIT_HMAC_KEY`. Future work: ship events to append-only WORM storage (e.g., S3 Object Lock).
- **Semantic Prompt Injection**: Provenance tracking + regex injection checks cover explicit untrusted source tainting; future work includes dual-LLM privilege separation and token-level taint propagation.

---

## License

MIT License — see [LICENSE](LICENSE).
