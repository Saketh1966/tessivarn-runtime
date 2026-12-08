# Changelog

All notable changes to `tessivarn-runtime` are documented in this file.

## [0.1.0] - 2026-12-08

### Added
- Pre-execution `SecurityGateway` pipeline with deny-by-default authorization (`ALLOW`, `BLOCK`, `REVIEW`).
- Deterministic YAML/JSON `PolicyEngine` with RBAC, read/write tool separation, resource pattern matching, sliding-window rate limiting, and explicit denial precedence.
- `ProvenanceAnalyzer` tracking 5 trust classifications and isolating untrusted document/tool/model inputs from overriding policies.
- `SchemaValidator` enforcing strict Pydantic argument schemas, payload limits, destination format validation, and path traversal checks.
- `IdentityVerifier` enforcing SHA-256 token verification, session ownership, task scope binding, TTL, call quotas, and execution budgets.
- `AnomalyDetector` using scikit-learn `IsolationForest` trained on reproducible synthetic normal traces, compared against a deterministic rule-based baseline across independent train/val/test splits.
- Explainable `RiskEngine` distinguishing heuristic risk scores from calibrated probabilities.
- Redacted, SHA-256 hash-chained and HMAC-signed `AuditLogger` with `verify_audit_chain` tamper detection.
- Isolated `SecurityEvaluationLab` comparing unprotected (Config A), deterministic policy (Config B), and policy + ML (Config C) across 20 held-out scenarios.
- React + TypeScript + Tailwind CSS + Recharts security operations dashboard.
- Prometheus `/metrics`, OpenAPI documentation, Docker / Docker Compose setup, and GitHub Actions CI.
