"""Agent and session management schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class AgentCreate(BaseModel):
    """Request to register an AI agent identity."""

    agent_id: str | None = Field(default=None, max_length=64)
    name: str = Field(..., min_length=2, max_length=100)
    role: str = Field(..., min_length=2, max_length=64)
    policy_id: str = Field(..., min_length=2, max_length=64)
    approved_scopes: list[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=300)


class AgentResponse(BaseModel):
    """Registered agent identity response."""

    agent_id: str
    name: str
    role: str
    policy_id: str
    approved_scopes: list[str]
    api_token: str
    status: str
    created_at: datetime


class SessionCreate(BaseModel):
    """Request to open an authorized agent execution session."""

    session_id: str | None = Field(default=None, max_length=64)
    agent_id: str = Field(..., min_length=1, max_length=64)
    user_id: str = Field(default="synthetic-operator", min_length=1, max_length=64)
    approved_task_scope: str = Field(..., min_length=2, max_length=64)
    max_calls: int = Field(default=20, ge=1, le=200)
    budget_limit_usd: float = Field(default=2.5, ge=0.01, le=100.0)
    allowed_tools_override: list[str] | None = None
    ttl_minutes: int = Field(default=60, ge=1, le=1440)


class SessionResponse(BaseModel):
    """Active session metadata."""

    session_id: str
    agent_id: str
    user_id: str
    approved_task_scope: str
    max_calls: int
    calls_used: int
    budget_limit_usd: float
    budget_used_usd: float
    allowed_tools_override: list[str] | None
    status: str
    expires_at: datetime
    created_at: datetime
