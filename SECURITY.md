# Security Policy

## Scope & Prototype Notice

Tessivarn (`tessivarn-runtime`) is an open-source **research and engineering prototype** demonstrating pre-execution runtime security, provenance isolation, behavioral anomaly detection, and tamper-evident audit logging for AI agents. It is not a turnkey production security appliance.

## Threat Boundaries & Guarantees

1. **Deny-by-Default Authorization**: Unknown tools, malformed schemas, invalid/missing agent tokens, expired sessions, and missing/invalid policy configurations fail closed (`BLOCK`).
2. **Deterministic Denial Precedence**: Explicit policy denials and provenance escalation blocks cannot be overridden by ML anomaly scores or human review approvals.
3. **Audit Integrity Caveat**: SHA-256 hash chaining and HMAC-SHA256 signatures detect post-hoc modification or deletion of persisted audit rows, **but do not provide absolute immutability** if an attacker controls both the SQLite database file and the HMAC key without external write-once (WORM) log shipping.
4. **Synthetic Execution Only**: All included tools and datasets operate exclusively on isolated synthetic data. Never connect Tessivarn's default mock adapters or development HMAC keys to live production credentials.

## Reporting a Vulnerability

If you discover a security bug or bypass in Tessivarn, please open a private security advisory on GitHub (`Saketh1966/tessivarn-runtime`) or contact the maintainer with reproduction steps and affected module paths.
