# Tessivarn Technical Design Document

> **Disclaimer:** Tessivarn is a research and engineering prototype designed to demonstrate AI agent runtime security patterns, reproducible evaluation, and LLMOps observability. It is not a complete production security product.

## 1. Architectural Principles

1. **Pre-Execution Interception (Fail-Closed)**: Every proposed tool call passes through `SecurityGateway.evaluate()` before any tool side-effect occurs. Unknown tools, invalid schemas, missing tokens, or policy load errors always resolve to `BLOCK`.
2. **Deterministic Boundary First, Probabilistic Signals Second**: Deterministic rules (schema validation, identity/session checks, explicit denies, RBAC, resource patterns, provenance isolation) execute before ML behavioral scoring. Isolation Forest can escalate an `ALLOW` to `REVIEW` or `BLOCK`, **never** downgrade an explicit policy `BLOCK` to `ALLOW`.
3. **Trust & Provenance Isolation**: Instructions and tool parameters carry explicit trust metadata (`trusted_application_configuration`, `user_authorized_instructions`, `untrusted_documents`, `untrusted_tool_responses`, `model_generated_content`). Any privileged field (`recipient`, `customer_id`, `resource_id`, `updates`, `role`, `task_scope`) influenced by untrusted content triggers `UNTRUSTED_PROVENANCE_ESCALATION` and is blocked.
4. **Redacted, Tamper-Evident Observability**: Secrets, tokens, SSNs, phone numbers, and card patterns are redacted by `redact_payload()` prior to SQLite persistence. Audit rows are serialized canonically and linked via SHA-256 `prev_hash -> record_hash` plus an HMAC-SHA256 signature.

## 2. Key Engineering Decisions & Trade-Offs

### Decision 1: Async FastAPI + SQLite (`aiosqlite`) as Default Storage
- **Rationale**: Enables single-command local reproducibility with zero external services, cloud keys, or database servers while keeping the persistence layer async-ready (`SQLAlchemy 2.x`).
- **Trade-off**: SQLite serializes writes, and our `AuditLogger` uses an `asyncio.Lock` to guarantee strictly monotonic `sequence_num` and unbroken `prev_hash` links. That bounds write concurrency compared to a partitioned append-only log (e.g., PostgreSQL + Kafka/WORM S3), which is why our single-process benchmark measures **18.41 req/s** with synchronous commit durability on every gateway execution.

### Decision 2: Heuristic Composite Risk Score vs. Calibrated Probabilities
- **Rationale**: Security policies and unsupervised Isolation Forest anomaly ranks do not naturally share a calibrated probabilistic scale. `RiskEngine` combines weighted deterministic signals (`policy_decision`, `data_classification`, `operation`, `provenance`) with the normalized Isolation Forest rank score (`[0, 1]`) and labels the output explicitly as a **heuristic composite risk score** (`calibrated_probability_available: false`).
- **Trade-off**: Avoids misleading operators into treating `risk_score = 0.80` as an "80% calibrated probability of attack".

### Decision 3: Unsupervised Isolation Forest vs. Supervised Classification
- **Rationale**: In production agent runtimes, novel abuse patterns (burst scraping, subtle multi-feature drift) are rarely exhaustively labeled upfront. Training `IsolationForest` solely on normal behavioral traces (`2,000` normal samples) allows zero-day behavioral drift detection without needing attack labels during fit, while a held-out labeled validation split (`650` samples) tunes `decision_threshold = 0.61` to bound false positives (`FPR <= 3%`).
- **Trade-off**: Behavioral features depend on per-session sliding history (`SessionBehaviorTracker`). Multi-session distributed attackers resetting session IDs each call would require cross-session/tenant aggregation in Redis or a feature store.

### Decision 4: Human-in-the-Loop Approval Tokens (`REVIEW`)
- **Rationale**: High-impact mutations (e.g., `update_customer_record`) or ML-flagged anomalies should pause safely rather than silently executing or permanently breaking legitimate workflows.
- **Trade-off**: `ApprovalTokenORM` binds each approval token to `(agent_id, session_id, tool_name, sha256(arguments))` and single-use expiration (`15 min`), preventing parameter-substitution replay attacks, at the cost of requiring a second `POST /gateway/execute` submission after `POST /gateway/approve/{token}`.

### Decision 5: Hash-Chained Audit Logs in SQLite
- **Rationale**: Provides lightweight cryptographic tamper detection (`GET /audit/verify`) for post-hoc field edits, deletions, or sequence tampering.
- **Trade-off**: As documented in `AuditVerifyResponse.disclaimer`, an adversary with host root access to both the SQLite file and `TESSIVARN_AUDIT_HMAC_KEY` could recompute the entire chain. Production deployments must stream audit events to external write-once storage (e.g., S3 Object Lock or an append-only ledger).
