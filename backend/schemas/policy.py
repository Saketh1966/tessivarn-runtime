"""Policy document and rule schemas."""

from pydantic import BaseModel, Field

from backend.schemas.common import DataClassification, Decision, ToolOperation


class RateLimitConfig(BaseModel):
    """Per-session sliding-window rate limit configuration."""

    requests_per_minute: int = Field(default=20, ge=1, le=10000)
    burst: int = Field(default=5, ge=1, le=1000)


class ResourcePermission(BaseModel):
    """Resource-level permission rule with read/write and classification ceiling."""

    resource_pattern: str = Field(..., min_length=1)
    operations: list[ToolOperation] = Field(default_factory=lambda: [ToolOperation.READ])
    max_classification: DataClassification = DataClassification.INTERNAL


class RolePolicy(BaseModel):
    """RBAC role capability definition."""

    description: str = ""
    allowed_tools: list[str] = Field(default_factory=list)
    read_only_tools: list[str] = Field(default_factory=list)
    write_tools: list[str] = Field(default_factory=list)
    max_data_classification: DataClassification = DataClassification.INTERNAL
    allowed_task_scopes: list[str] = Field(default_factory=list)
    approved_destinations: list[str] = Field(default_factory=list)
    resource_permissions: list[ResourcePermission] = Field(default_factory=list)


class ExplicitDenyRule(BaseModel):
    """Explicit denial rule taking precedence over all allows."""

    id: str
    description: str = ""
    tools: list[str] = Field(default_factory=list)
    resource_patterns: list[str] = Field(default_factory=list)
    block_untrusted_escalation: bool = False
    unapproved_destination_block: bool = False
    reason_code: str


class ReviewTriggerRule(BaseModel):
    """Rule triggering mandatory human-in-the-loop REVIEW."""

    tools: list[str] = Field(default_factory=list)
    operations: list[ToolOperation] = Field(default_factory=list)
    data_classifications: list[DataClassification] = Field(default_factory=list)
    condition: str | None = None
    reason_code: str


class PolicyDocument(BaseModel):
    """Validated YAML/JSON policy specification."""

    policy_id: str
    version: str
    name: str
    description: str = ""
    default_decision: Decision = Decision.BLOCK
    max_session_calls: int = Field(default=25, ge=1)
    max_session_budget_usd: float = Field(default=5.0, ge=0.0)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    roles: dict[str, RolePolicy] = Field(default_factory=dict)
    explicit_denies: list[ExplicitDenyRule] = Field(default_factory=list)
    review_triggers: list[ReviewTriggerRule] = Field(default_factory=list)
