"""Common security, trust, policy, and risk enumerations."""

from enum import StrEnum


class Decision(StrEnum):
    """Structured authorization decision returned by the Security Gateway."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REVIEW = "REVIEW"


class RiskCategory(StrEnum):
    """Explainable heuristic risk tier."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TrustLevel(StrEnum):
    """Source trust classification for provenance tracking."""

    TRUSTED_CONFIG = "trusted_application_configuration"
    USER_AUTHORIZED = "user_authorized_instructions"
    UNTRUSTED_DOCUMENT = "untrusted_documents"
    UNTRUSTED_TOOL_RESPONSE = "untrusted_tool_responses"
    MODEL_GENERATED = "model_generated_content"


UNTRUSTED_LEVELS = frozenset(
    {
        TrustLevel.UNTRUSTED_DOCUMENT,
        TrustLevel.UNTRUSTED_TOOL_RESPONSE,
        TrustLevel.MODEL_GENERATED,
    }
)


class DataClassification(StrEnum):
    """Sensitivity classification of accessed resources and payloads."""

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


CLASSIFICATION_RANK: dict[DataClassification, int] = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


class ToolOperation(StrEnum):
    """Read/write operation classification for tools."""

    READ = "read"
    WRITE = "write"
