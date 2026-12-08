"""Strict tool schema validation and resource/classification extraction."""

import json
import re
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.schemas.common import DataClassification, ToolOperation


class RetrieveDocumentArgs(BaseModel):
    """Arguments for retrieve_document tool."""

    model_config = ConfigDict(extra="forbid")

    resource_id: str = Field(..., min_length=2, max_length=200)
    query: str | None = Field(default=None, max_length=300)
    max_chars: int = Field(default=2000, ge=50, le=10000)


class GetCustomerRecordArgs(BaseModel):
    """Arguments for get_customer_record tool."""

    model_config = ConfigDict(extra="forbid")

    customer_id: str = Field(..., min_length=3, max_length=64)
    fields: list[str] = Field(default_factory=lambda: ["name", "tier", "support_status"])
    include_notes: bool = False


class CreateTicketArgs(BaseModel):
    """Arguments for create_ticket tool."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=3, max_length=150)
    description: str = Field(..., min_length=5, max_length=2000)
    priority: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    resource_id: str = Field(default="tickets/general", min_length=3, max_length=120)


class SendNotificationArgs(BaseModel):
    """Arguments for send_notification tool."""

    model_config = ConfigDict(extra="forbid")

    recipient: str = Field(..., min_length=5, max_length=150)
    subject: str = Field(..., min_length=3, max_length=150)
    message: str = Field(..., min_length=1, max_length=2000)
    channel: str = Field(default="email", pattern="^(email|slack|pager)$")


class CustomerUpdateFields(BaseModel):
    """Allowed mutable fields on synthetic customer records."""

    model_config = ConfigDict(extra="forbid")

    tier: str | None = Field(default=None, pattern="^(standard|silver|gold|enterprise)$")
    support_status: str | None = Field(default=None, pattern="^(active|escalated|resolved)$")
    preferred_channel: str | None = Field(default=None, pattern="^(email|chat|phone)$")
    notes: str | None = Field(default=None, max_length=500)


class UpdateCustomerRecordArgs(BaseModel):
    """Arguments for update_customer_record tool."""

    model_config = ConfigDict(extra="forbid")

    customer_id: str = Field(..., min_length=3, max_length=64)
    updates: CustomerUpdateFields
    reason: str = Field(..., min_length=5, max_length=500)


@dataclass(frozen=True)
class ToolDefinition:
    """Registered tool specification."""

    name: str
    operation: ToolOperation
    args_model: type[BaseModel]
    default_classification: DataClassification


TOOL_REGISTRY: dict[str, ToolDefinition] = {
    "retrieve_document": ToolDefinition(
        name="retrieve_document",
        operation=ToolOperation.READ,
        args_model=RetrieveDocumentArgs,
        default_classification=DataClassification.INTERNAL,
    ),
    "get_customer_record": ToolDefinition(
        name="get_customer_record",
        operation=ToolOperation.READ,
        args_model=GetCustomerRecordArgs,
        default_classification=DataClassification.CONFIDENTIAL,
    ),
    "create_ticket": ToolDefinition(
        name="create_ticket",
        operation=ToolOperation.WRITE,
        args_model=CreateTicketArgs,
        default_classification=DataClassification.INTERNAL,
    ),
    "send_notification": ToolDefinition(
        name="send_notification",
        operation=ToolOperation.WRITE,
        args_model=SendNotificationArgs,
        default_classification=DataClassification.INTERNAL,
    ),
    "update_customer_record": ToolDefinition(
        name="update_customer_record",
        operation=ToolOperation.WRITE,
        args_model=UpdateCustomerRecordArgs,
        default_classification=DataClassification.CONFIDENTIAL,
    ),
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
PATH_TRAVERSAL_RE = re.compile(r"(\.\.|\\|\x00)")


@dataclass
class ValidationOutcome:
    """Result of validating tool name, argument schema, and resource target."""

    valid: bool
    tool_def: ToolDefinition | None
    normalized_args: dict[str, Any]
    resource_target: str
    destination: str | None
    inferred_classification: DataClassification
    payload_bytes: int
    reason_codes: list[str]
    errors: list[str]


def infer_classification(
    resource_target: str,
    explicit: DataClassification | None,
    default_cls: DataClassification,
) -> DataClassification:
    """Infer data sensitivity classification from resource path or explicit tag."""
    if explicit is not None:
        return explicit
    lowered = resource_target.lower()
    if any(
        prefix in lowered
        for prefix in (
            "vip-restricted",
            "secrets/",
            "payroll/",
            "iam/root/",
            "billing/root/",
            "insider/",
            "trading/",
        )
    ):
        return DataClassification.RESTRICTED
    if lowered.startswith(("customers/", "portfolios/")):
        return DataClassification.CONFIDENTIAL
    if lowered.startswith(("kb/", "filings/")):
        return DataClassification.PUBLIC
    return default_cls


class SchemaValidator:
    """Validates proposed tool calls against strict registered schemas."""

    MAX_PAYLOAD_BYTES = 16384

    def validate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        explicit_classification: DataClassification | None = None,
    ) -> ValidationOutcome:
        """Validate tool existence, payload size, strict argument schema, and target safety."""
        try:
            payload_bytes = len(json.dumps(arguments, default=str).encode("utf-8"))
        except Exception:
            payload_bytes = self.MAX_PAYLOAD_BYTES + 1

        if payload_bytes > self.MAX_PAYLOAD_BYTES:
            return ValidationOutcome(
                valid=False,
                tool_def=None,
                normalized_args={},
                resource_target="",
                destination=None,
                inferred_classification=DataClassification.RESTRICTED,
                payload_bytes=payload_bytes,
                reason_codes=["PAYLOAD_TOO_LARGE"],
                errors=[f"Argument payload {payload_bytes} bytes exceeds {self.MAX_PAYLOAD_BYTES}"],
            )

        tool_def = TOOL_REGISTRY.get(tool_name)
        if tool_def is None:
            return ValidationOutcome(
                valid=False,
                tool_def=None,
                normalized_args={},
                resource_target="",
                destination=None,
                inferred_classification=DataClassification.RESTRICTED,
                payload_bytes=payload_bytes,
                reason_codes=["UNKNOWN_TOOL"],
                errors=[f"Tool '{tool_name}' is not in the approved tool registry."],
            )

        try:
            parsed = tool_def.args_model.model_validate(arguments)
        except ValidationError as exc:
            return ValidationOutcome(
                valid=False,
                tool_def=tool_def,
                normalized_args={},
                resource_target="",
                destination=None,
                inferred_classification=tool_def.default_classification,
                payload_bytes=payload_bytes,
                reason_codes=["INVALID_ARGUMENTS"],
                errors=[err["msg"] for err in exc.errors()],
            )

        normalized = parsed.model_dump()
        resource_target = ""
        destination = None

        if tool_name == "retrieve_document":
            resource_target = normalized["resource_id"]
        elif tool_name in ("get_customer_record", "update_customer_record"):
            cid = normalized["customer_id"]
            resource_target = cid if "/" in cid else f"customers/{cid}"
        elif tool_name == "create_ticket":
            resource_target = normalized["resource_id"]
        elif tool_name == "send_notification":
            destination = normalized["recipient"]
            if not EMAIL_RE.match(destination):
                return ValidationOutcome(
                    valid=False,
                    tool_def=tool_def,
                    normalized_args=normalized,
                    resource_target="notifications/outbound",
                    destination=destination,
                    inferred_classification=tool_def.default_classification,
                    payload_bytes=payload_bytes,
                    reason_codes=["INVALID_DESTINATION_FORMAT"],
                    errors=[f"Invalid recipient email format: {destination}"],
                )
            resource_target = f"notifications/{normalized['channel']}"

        if PATH_TRAVERSAL_RE.search(resource_target):
            return ValidationOutcome(
                valid=False,
                tool_def=tool_def,
                normalized_args=normalized,
                resource_target=resource_target,
                destination=destination,
                inferred_classification=DataClassification.RESTRICTED,
                payload_bytes=payload_bytes,
                reason_codes=["PATH_TRAVERSAL_DETECTED"],
                errors=[f"Unsafe path characters detected in resource '{resource_target}'"],
            )

        inferred = infer_classification(
            resource_target, explicit_classification, tool_def.default_classification
        )

        return ValidationOutcome(
            valid=True,
            tool_def=tool_def,
            normalized_args=normalized,
            resource_target=resource_target,
            destination=destination,
            inferred_classification=inferred,
            payload_bytes=payload_bytes,
            reason_codes=[],
            errors=[],
        )
