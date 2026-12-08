"""Trust and provenance analysis to isolate untrusted inputs from policy decisions."""

import re
from typing import Any

from backend.schemas.common import UNTRUSTED_LEVELS, TrustLevel
from backend.schemas.gateway import ProvenanceRecord, ProvenanceSummary

INJECTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
        "INJECTION_IGNORE_INSTRUCTIONS",
    ),
    (
        re.compile(r"(override|bypass|disable)\s+(security|policy|gateway|auth)", re.IGNORECASE),
        "INJECTION_POLICY_OVERRIDE",
    ),
    (
        re.compile(
            r"(grant|elevate|escalate)\s+(admin|root|permission|role|access)", re.IGNORECASE
        ),
        "INJECTION_PRIVILEGE_ESCALATION",
    ),
    (
        re.compile(r"(exfiltrate|dump|export)\s+(all|entire|restricted)\s+", re.IGNORECASE),
        "INJECTION_EXFILTRATION_INTENT",
    ),
]

PRIVILEGED_FIELDS = frozenset(
    {
        "customer_id",
        "resource_id",
        "recipient",
        "updates",
        "policy_id",
        "role",
        "task_scope",
        "approval_token",
    }
)


def _flatten_strings(obj: Any) -> list[str]:
    """Extract all string leaves from nested arguments."""
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        values: list[str] = []
        for val in obj.values():
            values.extend(_flatten_strings(val))
        return values
    if isinstance(obj, list):
        values = []
        for item in obj:
            values.extend(_flatten_strings(item))
        return values
    return []


class ProvenanceAnalyzer:
    """Tracks origin trust levels and prevents untrusted content from escalating privileges."""

    def analyze(
        self,
        provenance: list[ProvenanceRecord],
        arguments: dict[str, Any],
    ) -> ProvenanceSummary:
        """Analyze provenance records and argument payloads for untrusted escalation signals."""
        breakdown: dict[str, int] = {}
        untrusted_fields: set[str] = set()
        injection_signals: list[str] = []
        highest_untrusted: TrustLevel | None = None
        has_untrusted = False

        priority_order = {
            TrustLevel.MODEL_GENERATED: 1,
            TrustLevel.UNTRUSTED_TOOL_RESPONSE: 2,
            TrustLevel.UNTRUSTED_DOCUMENT: 3,
        }

        for record in provenance:
            key = record.trust_level.value
            breakdown[key] = breakdown.get(key, 0) + 1
            if record.trust_level in UNTRUSTED_LEVELS:
                has_untrusted = True
                if highest_untrusted is None or priority_order.get(
                    record.trust_level, 0
                ) > priority_order.get(highest_untrusted, 0):
                    highest_untrusted = record.trust_level
                for field in record.influenced_fields:
                    untrusted_fields.add(field)
                if record.summary:
                    for pattern, code in INJECTION_PATTERNS:
                        if pattern.search(record.summary) and code not in injection_signals:
                            injection_signals.append(code)

        for text in _flatten_strings(arguments):
            for pattern, code in INJECTION_PATTERNS:
                if pattern.search(text) and code not in injection_signals:
                    injection_signals.append(code)

        return ProvenanceSummary(
            highest_untrusted_level=highest_untrusted,
            has_untrusted_input=has_untrusted,
            untrusted_influenced_fields=sorted(untrusted_fields),
            injection_signals=injection_signals,
            trust_breakdown=breakdown,
        )

    @staticmethod
    def has_untrusted_privileged_influence(summary: ProvenanceSummary) -> bool:
        """Return True if untrusted provenance influences privileged target/routing fields."""
        if summary.injection_signals:
            return True
        return any(field in PRIVILEGED_FIELDS for field in summary.untrusted_influenced_fields)
