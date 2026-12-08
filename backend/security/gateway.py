"""Security Gateway orchestrating validation, identity, policy, ML, risk, and audit."""

import hashlib
import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.audit.logger import AuditLogger
from backend.db import ApprovalTokenORM
from backend.ml.anomaly_detector import AnomalyDetector, AnomalyResult
from backend.ml.features import SessionBehaviorTracker
from backend.observability.metrics import MetricsRecorder
from backend.schemas.common import DataClassification, Decision, RiskCategory
from backend.schemas.gateway import (
    GatewayEvaluateResponse,
    GatewayExecuteResponse,
    ProvenanceSummary,
    ToolCallRequest,
)
from backend.security.identity import IdentityVerifier
from backend.security.policy_engine import PolicyEngine
from backend.security.provenance import ProvenanceAnalyzer
from backend.security.risk_engine import RiskEngine
from backend.security.schema_validator import SchemaValidator
from backend.tools.mock_tools import MockToolExecutor


def hash_arguments(arguments: dict[str, Any]) -> str:
    """Deterministic SHA-256 hash of normalized arguments for approval token binding."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SecurityGateway:
    """Fail-closed AI Agent Runtime Security Gateway."""

    def __init__(
        self,
        *,
        schema_validator: SchemaValidator,
        identity_verifier: IdentityVerifier,
        provenance_analyzer: ProvenanceAnalyzer,
        policy_engine: PolicyEngine,
        behavior_tracker: SessionBehaviorTracker,
        anomaly_detector: AnomalyDetector,
        risk_engine: RiskEngine,
        audit_logger: AuditLogger,
        tool_executor: MockToolExecutor,
        metrics: MetricsRecorder,
    ) -> None:
        self.schema_validator = schema_validator
        self.identity_verifier = identity_verifier
        self.provenance_analyzer = provenance_analyzer
        self.policy_engine = policy_engine
        self.behavior_tracker = behavior_tracker
        self.anomaly_detector = anomaly_detector
        self.risk_engine = risk_engine
        self.audit_logger = audit_logger
        self.tool_executor = tool_executor
        self.metrics = metrics

    async def _check_approval_token(
        self,
        db: AsyncSession,
        request: ToolCallRequest,
        normalized_args: dict[str, Any],
    ) -> bool:
        """Verify whether a presented human approval token is valid and approved."""
        if not request.approval_token:
            return False
        res = await db.execute(
            select(ApprovalTokenORM).where(ApprovalTokenORM.token == request.approval_token)
        )
        row = res.scalar_one_or_none()
        if row is None or not row.approved or row.used:
            return False
        if (
            row.agent_id != request.agent_id
            or row.session_id != request.session_id
            or row.tool_name != request.tool_name
        ):
            return False
        if row.arguments_hash != hash_arguments(normalized_args):
            return False
        exp = row.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        return exp > datetime.now(UTC)

    async def _issue_approval_token(
        self,
        db: AsyncSession,
        *,
        trace_id: str,
        request: ToolCallRequest,
        normalized_args: dict[str, Any],
    ) -> str:
        """Issue a pending human-in-the-loop approval token for REVIEW decisions."""
        token = f"apr-{uuid.uuid4().hex[:20]}"
        row = ApprovalTokenORM(
            token=token,
            trace_id=trace_id,
            agent_id=request.agent_id,
            session_id=request.session_id,
            tool_name=request.tool_name,
            arguments_hash=hash_arguments(normalized_args),
            approved=False,
            used=False,
            expires_at=datetime.now(UTC) + timedelta(minutes=15),
        )
        db.add(row)
        await db.commit()
        return token

    async def _consume_approval_token(self, db: AsyncSession, token: str) -> None:
        """Mark approval token as consumed after successful execution."""
        res = await db.execute(select(ApprovalTokenORM).where(ApprovalTokenORM.token == token))
        row = res.scalar_one_or_none()
        if row is not None:
            row.used = True
            await db.commit()

    async def evaluate(
        self,
        db: AsyncSession,
        request: ToolCallRequest,
        *,
        enable_ml_enforcement: bool = True,
        record_rate_limit: bool = True,
        issue_approval_on_review: bool = True,
    ) -> tuple[GatewayEvaluateResponse, dict[str, Any]]:
        """Run full pre-execution security pipeline and return evaluation + context."""
        t0 = time.perf_counter()
        trace_id = request.trace_id or f"trc-{uuid.uuid4().hex[:16]}"

        # Step 1: Provenance analysis (runs even on invalid requests so injections are logged)
        prov_summary: ProvenanceSummary = self.provenance_analyzer.analyze(
            request.provenance, request.arguments
        )

        # Step 2: Schema & tool validation
        schema_res = self.schema_validator.validate(
            request.tool_name,
            request.arguments,
            explicit_classification=request.data_classification,
        )
        if not schema_res.valid or schema_res.tool_def is None:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            reasons = list(dict.fromkeys(schema_res.reason_codes + prov_summary.injection_signals))
            self.behavior_tracker.record_outcome(
                session_id=request.session_id,
                tool_name=request.tool_name,
                resource_target=schema_res.resource_target,
                classification=schema_res.inferred_classification,
                blocked_or_denied=True,
                duration_ms=latency_ms,
            )
            return (
                GatewayEvaluateResponse(
                    trace_id=trace_id,
                    decision=Decision.BLOCK,
                    risk_score=0.90,
                    risk_category=RiskCategory.CRITICAL,
                    anomaly_score=0.0,
                    is_anomaly=False,
                    reason_codes=reasons,
                    anomaly_indicators=[],
                    policy_id="schema-validation",
                    policy_version="1.0.0",
                    provenance_summary=prov_summary,
                    latency_ms=latency_ms,
                    requires_approval=False,
                    approval_token=None,
                    evaluated_at=datetime.now(UTC),
                ),
                {
                    "normalized_args": request.arguments,
                    "resource_target": schema_res.resource_target,
                    "classification": schema_res.inferred_classification,
                    "session": None,
                },
            )

        # Step 3: Agent identity, session ownership, scope, and quota verification
        id_res = await self.identity_verifier.verify(db, request)
        if not id_res.valid or id_res.agent is None or id_res.session is None:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            policy_id = id_res.agent.policy_id if id_res.agent else "identity-gate"
            self.behavior_tracker.record_outcome(
                session_id=request.session_id,
                tool_name=request.tool_name,
                resource_target=schema_res.resource_target,
                classification=schema_res.inferred_classification,
                blocked_or_denied=True,
                duration_ms=latency_ms,
            )
            return (
                GatewayEvaluateResponse(
                    trace_id=trace_id,
                    decision=Decision.BLOCK,
                    risk_score=0.88,
                    risk_category=RiskCategory.CRITICAL,
                    anomaly_score=0.0,
                    is_anomaly=False,
                    reason_codes=id_res.reason_codes,
                    anomaly_indicators=[],
                    policy_id=policy_id,
                    policy_version="1.0.0",
                    provenance_summary=prov_summary,
                    latency_ms=latency_ms,
                    requires_approval=False,
                    approval_token=None,
                    evaluated_at=datetime.now(UTC),
                ),
                {
                    "normalized_args": schema_res.normalized_args,
                    "resource_target": schema_res.resource_target,
                    "classification": schema_res.inferred_classification,
                    "session": id_res.session,
                },
            )

        agent = id_res.agent
        session = id_res.session

        # Step 4: Deterministic Policy Engine
        policy_res = self.policy_engine.evaluate(
            policy_id=agent.policy_id,
            role=agent.role,
            session_id=session.session_id,
            tool_name=request.tool_name,
            operation=schema_res.tool_def.operation,
            resource_target=schema_res.resource_target,
            destination=schema_res.destination,
            classification=schema_res.inferred_classification,
            task_scope=request.task_scope,
            provenance_summary=prov_summary,
            session_calls_used=session.calls_used,
            session_budget_after=session.budget_used_usd + request.estimated_cost_usd,
            record_rate_limit=record_rate_limit,
        )

        # Step 5: Behavioral Anomaly Detection (Isolation Forest)
        features = self.behavior_tracker.build_features(
            session_id=session.session_id,
            tool_name=request.tool_name,
            resource_target=schema_res.resource_target,
            classification=schema_res.inferred_classification,
            request_size_bytes=schema_res.payload_bytes,
            estimated_duration_ms=max(4.0, (time.perf_counter() - t0) * 1000.0 + 10.0),
        )
        anomaly_res: AnomalyResult = (
            self.anomaly_detector.score_features(features)
            if enable_ml_enforcement
            else AnomalyResult(
                anomaly_score=0.0, is_anomaly=False, indicators=[], raw_decision_score=0.0
            )
        )

        # Step 6: Approval token verification (if provided)
        has_valid_approval = await self._check_approval_token(
            db, request, schema_res.normalized_args
        )

        # Step 7: Explainable Risk Scoring & Final Decision Synthesis
        risk_assessment = self.risk_engine.assess(
            policy_decision=policy_res.decision,
            policy_reason_codes=policy_res.reason_codes,
            operation=schema_res.tool_def.operation,
            classification=schema_res.inferred_classification,
            provenance_summary=prov_summary,
            anomaly_score=anomaly_res.anomaly_score,
            is_anomaly=anomaly_res.is_anomaly,
            anomaly_indicators=anomaly_res.indicators,
            has_valid_approval=has_valid_approval,
            enable_ml_enforcement=enable_ml_enforcement,
        )

        approval_token: str | None = None
        requires_approval = risk_assessment.final_decision == Decision.REVIEW
        if requires_approval and issue_approval_on_review:
            approval_token = await self._issue_approval_token(
                db,
                trace_id=trace_id,
                request=request,
                normalized_args=schema_res.normalized_args,
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if not record_rate_limit:
            # Evaluation-only dry-run does not mutate session counters unless executing
            pass

        eval_resp = GatewayEvaluateResponse(
            trace_id=trace_id,
            decision=risk_assessment.final_decision,
            risk_score=risk_assessment.risk_score,
            risk_category=risk_assessment.risk_category,
            anomaly_score=anomaly_res.anomaly_score,
            is_anomaly=anomaly_res.is_anomaly,
            reason_codes=risk_assessment.reason_codes,
            anomaly_indicators=risk_assessment.anomaly_indicators,
            policy_id=policy_res.policy_id,
            policy_version=policy_res.policy_version,
            provenance_summary=prov_summary,
            latency_ms=latency_ms,
            requires_approval=requires_approval,
            approval_token=approval_token,
            evaluated_at=datetime.now(UTC),
        )
        return eval_resp, {
            "normalized_args": schema_res.normalized_args,
            "resource_target": schema_res.resource_target,
            "classification": schema_res.inferred_classification,
            "session": session,
            "used_approval_token": request.approval_token if has_valid_approval else None,
        }

    async def execute(
        self,
        db: AsyncSession,
        request: ToolCallRequest,
        *,
        enable_ml_enforcement: bool = True,
    ) -> GatewayExecuteResponse:
        """Intercept, evaluate, execute only on ALLOW, and record hash-chained audit event."""
        t0 = time.perf_counter()
        eval_resp, ctx = await self.evaluate(
            db,
            request,
            enable_ml_enforcement=enable_ml_enforcement,
            record_rate_limit=True,
            issue_approval_on_review=True,
        )

        executed = False
        tool_output: dict[str, Any] | None = None
        session = ctx.get("session")

        if eval_resp.decision == Decision.ALLOW:
            tool_output = self.tool_executor.execute(request.tool_name, ctx["normalized_args"])
            executed = True
            if session is not None:
                session.calls_used += 1
                session.budget_used_usd = round(
                    session.budget_used_usd + request.estimated_cost_usd, 4
                )
                await db.commit()
            if ctx.get("used_approval_token"):
                await self._consume_approval_token(db, ctx["used_approval_token"])

        total_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        self.behavior_tracker.record_outcome(
            session_id=request.session_id,
            tool_name=request.tool_name,
            resource_target=ctx.get("resource_target", ""),
            classification=ctx.get("classification", DataClassification.INTERNAL),
            blocked_or_denied=(eval_resp.decision != Decision.ALLOW),
            duration_ms=total_latency_ms,
        )

        prov_flags = list(eval_resp.provenance_summary.injection_signals)
        if eval_resp.provenance_summary.has_untrusted_input:
            prov_flags.append("HAS_UNTRUSTED_PROVENANCE")

        audit_row = await self.audit_logger.log_event(
            db,
            trace_id=eval_resp.trace_id,
            agent_id=request.agent_id,
            session_id=request.session_id,
            tool_name=request.tool_name,
            decision=eval_resp.decision,
            reason_codes=eval_resp.reason_codes,
            risk_score=eval_resp.risk_score,
            risk_category=eval_resp.risk_category,
            anomaly_score=eval_resp.anomaly_score,
            execution_latency_ms=total_latency_ms,
            policy_id=eval_resp.policy_id,
            policy_version=eval_resp.policy_version,
            raw_arguments=request.arguments,
            provenance_flags=prov_flags,
        )

        self.metrics.record_gateway_event(
            decision=eval_resp.decision.value,
            tool_name=request.tool_name,
            latency_ms=total_latency_ms,
            risk_score=eval_resp.risk_score,
            is_anomaly=eval_resp.is_anomaly,
            reason_codes=eval_resp.reason_codes,
            executed=executed,
        )

        return GatewayExecuteResponse(
            evaluation=eval_resp,
            executed=executed,
            tool_output=tool_output,
            audit_event_id=audit_row.id,
            record_hash=audit_row.record_hash,
            execution_latency_ms=total_latency_ms,
        )
