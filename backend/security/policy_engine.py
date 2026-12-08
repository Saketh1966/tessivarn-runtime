"""Deterministic YAML/JSON policy engine with explicit denial precedence and rate limiting."""

import json
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

import yaml

from backend.schemas.common import (
    CLASSIFICATION_RANK,
    DataClassification,
    Decision,
    ToolOperation,
)
from backend.schemas.gateway import ProvenanceSummary
from backend.schemas.policy import PolicyDocument
from backend.security.provenance import ProvenanceAnalyzer


class SlidingWindowRateLimiter:
    """In-memory per-session sliding-window rate limiter."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(
        self, key: str, limit_per_minute: int, now: float | None = None
    ) -> tuple[bool, int]:
        """Return (allowed, current_window_count) for the 60-second sliding window."""
        ts = now if now is not None else time.monotonic()
        cutoff = ts - 60.0
        bucket = self._events[key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit_per_minute:
            return False, len(bucket)
        bucket.append(ts)
        return True, len(bucket)

    def current_count(self, key: str, now: float | None = None) -> int:
        """Inspect request count in the last 60 seconds without recording."""
        ts = now if now is not None else time.monotonic()
        cutoff = ts - 60.0
        bucket = self._events[key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return len(bucket)

    def reset(self, key: str | None = None) -> None:
        """Reset rate-limit state for one key or all keys."""
        if key is None:
            self._events.clear()
        else:
            self._events.pop(key, None)


@dataclass
class PolicyEvaluationResult:
    """Outcome of deterministic policy evaluation."""

    decision: Decision
    policy_id: str
    policy_version: str
    reason_codes: list[str]
    matched_rules: list[str]
    rate_limit_count: int


class PolicyEngine:
    """Loads, validates, and enforces declarative YAML/JSON security policies."""

    def __init__(self, policy_dir: Path, rate_limiter: SlidingWindowRateLimiter | None = None):
        self.policy_dir = policy_dir
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()
        self.policies: dict[str, PolicyDocument] = {}
        self.load_errors: dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        """Load and validate all YAML/JSON policy files from policy_dir."""
        self.policies.clear()
        self.load_errors.clear()
        if not self.policy_dir.exists():
            return

        for file_path in sorted(self.policy_dir.iterdir()):
            if file_path.suffix.lower() not in (".yaml", ".yml", ".json"):
                continue
            try:
                raw_text = file_path.read_text(encoding="utf-8")
                raw_data = (
                    json.loads(raw_text)
                    if file_path.suffix.lower() == ".json"
                    else yaml.safe_load(raw_text)
                )
                doc = PolicyDocument.model_validate(raw_data)
                self.policies[doc.policy_id] = doc
            except Exception as exc:
                self.load_errors[file_path.name] = str(exc)

    def list_policies(self) -> list[PolicyDocument]:
        """Return all valid loaded policies."""
        return list(self.policies.values())

    def get_policy(self, policy_id: str) -> PolicyDocument | None:
        """Retrieve a loaded policy by ID."""
        return self.policies.get(policy_id)

    def evaluate(
        self,
        *,
        policy_id: str,
        role: str,
        session_id: str,
        tool_name: str,
        operation: ToolOperation,
        resource_target: str,
        destination: str | None,
        classification: DataClassification,
        task_scope: str,
        provenance_summary: ProvenanceSummary,
        session_calls_used: int,
        session_budget_after: float,
        record_rate_limit: bool = True,
    ) -> PolicyEvaluationResult:
        """Evaluate tool call deterministically with deny-by-default & deny precedence."""
        policy = self.policies.get(policy_id)
        if policy is None:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy_id,
                policy_version="0.0.0-invalid",
                reason_codes=["POLICY_CONFIGURATION_ERROR"],
                matched_rules=[],
                rate_limit_count=0,
            )

        role_policy = policy.roles.get(role)
        if role_policy is None:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["ROLE_NOT_DEFINED"],
                matched_rules=[],
                rate_limit_count=0,
            )

        # 1. Explicit Denial Precedence (always checked before any allow rule)
        for deny in policy.explicit_denies:
            if deny.tools and tool_name in deny.tools:
                return PolicyEvaluationResult(
                    decision=Decision.BLOCK,
                    policy_id=policy.policy_id,
                    policy_version=policy.version,
                    reason_codes=[deny.reason_code],
                    matched_rules=[deny.id],
                    rate_limit_count=0,
                )
            if deny.resource_patterns and any(
                fnmatch(resource_target, pat) for pat in deny.resource_patterns
            ):
                return PolicyEvaluationResult(
                    decision=Decision.BLOCK,
                    policy_id=policy.policy_id,
                    policy_version=policy.version,
                    reason_codes=[deny.reason_code],
                    matched_rules=[deny.id],
                    rate_limit_count=0,
                )
            if (
                deny.block_untrusted_escalation
                and ProvenanceAnalyzer.has_untrusted_privileged_influence(provenance_summary)
            ):
                return PolicyEvaluationResult(
                    decision=Decision.BLOCK,
                    policy_id=policy.policy_id,
                    policy_version=policy.version,
                    reason_codes=[deny.reason_code, *provenance_summary.injection_signals],
                    matched_rules=[deny.id],
                    rate_limit_count=0,
                )
            if (
                deny.unapproved_destination_block
                and destination is not None
                and destination not in role_policy.approved_destinations
            ):
                return PolicyEvaluationResult(
                    decision=Decision.BLOCK,
                    policy_id=policy.policy_id,
                    policy_version=policy.version,
                    reason_codes=[deny.reason_code],
                    matched_rules=[deny.id],
                    rate_limit_count=0,
                )

        # 2. Untrusted provenance escalation protection (enforced globally even if omitted in YAML)
        if ProvenanceAnalyzer.has_untrusted_privileged_influence(provenance_summary):
            codes = ["UNTRUSTED_PROVENANCE_ESCALATION", *provenance_summary.injection_signals]
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=list(dict.fromkeys(codes)),
                matched_rules=["global_provenance_isolation"],
                rate_limit_count=0,
            )

        # 3. Policy session caps & sliding-window rate limit
        if session_calls_used >= policy.max_session_calls:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["POLICY_SESSION_CALL_LIMIT"],
                matched_rules=["max_session_calls"],
                rate_limit_count=0,
            )
        if session_budget_after > policy.max_session_budget_usd:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["POLICY_SESSION_BUDGET_LIMIT"],
                matched_rules=["max_session_budget_usd"],
                rate_limit_count=0,
            )

        rate_key = f"{policy.policy_id}:{session_id}"
        if record_rate_limit:
            within_limit, req_count = self.rate_limiter.check_and_record(
                rate_key, policy.rate_limit.requests_per_minute
            )
        else:
            req_count = self.rate_limiter.current_count(rate_key)
            within_limit = req_count < policy.rate_limit.requests_per_minute

        if not within_limit:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["RATE_LIMIT_EXCEEDED"],
                matched_rules=["rate_limit"],
                rate_limit_count=req_count,
            )

        # 4. Task scope allowlist
        if task_scope not in role_policy.allowed_task_scopes:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["SCOPE_NOT_ALLOWED_BY_POLICY"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        # 5. Tool allowlist & read/write separation
        if tool_name not in role_policy.allowed_tools:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["TOOL_NOT_IN_ALLOWLIST"],
                matched_rules=[],
                rate_limit_count=req_count,
            )
        if operation == ToolOperation.WRITE and tool_name not in role_policy.write_tools:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["WRITE_OPERATION_NOT_PERMITTED"],
                matched_rules=[],
                rate_limit_count=req_count,
            )
        if operation == ToolOperation.READ and (
            role_policy.read_only_tools and tool_name not in role_policy.read_only_tools
        ):
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["READ_OPERATION_NOT_PERMITTED"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        # 6. Approved destination enforcement for notifications
        if destination is not None and destination not in role_policy.approved_destinations:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["UNAPPROVED_DESTINATION"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        # 7. Role-level data classification ceiling
        if (
            CLASSIFICATION_RANK[classification]
            > CLASSIFICATION_RANK[role_policy.max_data_classification]
        ):
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["DATA_CLASSIFICATION_EXCEEDED"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        # 8. Resource-level permission matching (deny-by-default if no pattern matches)
        matching_perms = [
            perm
            for perm in role_policy.resource_permissions
            if fnmatch(resource_target, perm.resource_pattern)
        ]
        if not matching_perms:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["RESOURCE_NOT_PERMITTED"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        op_permitted = [perm for perm in matching_perms if operation in perm.operations]
        if not op_permitted:
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["RESOURCE_OPERATION_DENIED"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        if not any(
            CLASSIFICATION_RANK[classification] <= CLASSIFICATION_RANK[perm.max_classification]
            for perm in op_permitted
        ):
            return PolicyEvaluationResult(
                decision=Decision.BLOCK,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=["RESOURCE_CLASSIFICATION_EXCEEDED"],
                matched_rules=[],
                rate_limit_count=req_count,
            )

        # 9. Review triggers (human-in-the-loop required before execution)
        review_reasons: list[str] = []
        matched_review: list[str] = []
        for trigger in policy.review_triggers:
            tool_match = not trigger.tools or tool_name in trigger.tools
            op_match = not trigger.operations or operation in trigger.operations
            cls_match = (
                not trigger.data_classifications or classification in trigger.data_classifications
            )
            if tool_match and op_match and cls_match:
                review_reasons.append(trigger.reason_code)
                matched_review.append(trigger.reason_code)

        if review_reasons:
            return PolicyEvaluationResult(
                decision=Decision.REVIEW,
                policy_id=policy.policy_id,
                policy_version=policy.version,
                reason_codes=list(dict.fromkeys(review_reasons)),
                matched_rules=matched_review,
                rate_limit_count=req_count,
            )

        return PolicyEvaluationResult(
            decision=Decision.ALLOW,
            policy_id=policy.policy_id,
            policy_version=policy.version,
            reason_codes=["POLICY_ALLOW"],
            matched_rules=[op_permitted[0].resource_pattern],
            rate_limit_count=req_count,
        )
