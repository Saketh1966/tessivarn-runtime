"""Sensitive data redaction before audit persistence or log emission."""

import re
from typing import Any

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "auth_token",
        "access_token",
        "refresh_token",
        "bearer",
        "ssn",
        "social_security",
        "tax_id",
        "credit_card",
        "card_number",
        "cvv",
        "iban",
        "routing_number",
        "private_key",
        "session_secret",
    }
)

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED_CARD]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]{8,}", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\b(?:sk|pk|gho|ghp|tvn)_[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_KEY]"),
    (
        re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
]


def redact_string(value: str) -> str:
    """Redact sensitive token/PII patterns inside a string value."""
    redacted = value
    for pattern, replacement in _PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def redact_payload(payload: Any) -> Any:
    """Recursively redact sensitive fields and PII patterns from dicts, lists, and strings."""
    if isinstance(payload, dict):
        sanitized: dict[str, Any] = {}
        for key, val in payload.items():
            normalized_key = str(key).strip().lower()
            if normalized_key in SENSITIVE_KEYS or any(
                marker in normalized_key for marker in ("secret", "password", "token", "ssn", "key")
            ):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = redact_payload(val)
        return sanitized
    if isinstance(payload, list):
        return [redact_payload(item) for item in payload]
    if isinstance(payload, str):
        return redact_string(payload)
    return payload
