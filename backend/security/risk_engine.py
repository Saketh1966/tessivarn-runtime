"""Explainable heuristic risk scoring and final authorization decision synthesis."""

from dataclasses import dataclass

from backend.config import settings
from backend.schemas.common import (
    CLASSIFICATION_RANK,
    DataClassification,
    Decision,
    RiskCategory,
    ToolOperation,
)
from backend.schemas.gateway import ProvenanceSummary


@dataclass
class RiskAssessment:
    """Structured explainable risk assessment output."""

    risk_score: float
    risk_category: RiskCategory
    final_decision: Decision
    reason_codes: list[str]
    anomaly_indicators: list[str]


def categorize_risk(score: float) -> RiskCategory:
    """Map composite heuristic risk score [0,1] to categorical severity."""
    if score >= 0.78:
        return RiskCategory.CRITICAL
    if score >= 0.48:
        return RiskCategory.HIGH
    if score >= 0.25:
        return RiskCategory.MEDIUM
    return RiskCategory.LOW


class RiskEngine:
    """Synthesizes policy, provenance, sensitivity, and ML anomaly signals into risk & decision."""

    def assess(
        self,
        *,
        policy_decision: Decision,
        policy_reason_codes: list[str],
        operation: ToolOperation,
        classification: DataClassification,
        provenance_summary: ProvenanceSummary,
        anomaly_score: float,
        is_anomaly: bool,
        anomaly_indicators: list[str],
        has_valid_approval: bool = False,
        enable_ml_enforcement: bool = True,
    ) -> RiskAssessment:
        """Compute heuristic composite risk score and enforce deterministic denial precedence."""
        # Base heuristic component weights (explicitly non-probabilistic)
        policy_component = {
            Decision.ALLOW: 0.05,
            Decision.REVIEW: 0.42,
            Decision.BLOCK: 0.85,
        }[policy_decision]

        cls_component = CLASSIFICATION_RANK[classification] * 0.06  # 0.00 to 0.18
        op_component = 0.08 if operation == ToolOperation.WRITE else 0.02
        provenance_component = 0.0
        if provenance_summary.injection_signals:
            provenance_component = 0.25
        elif provenance_summary.has_untrusted_input:
            provenance_component = 0.07

        ml_component = anomaly_score * 0.30 if enable_ml_enforcement else 0.0

        composite = min(
            1.0,
            round(
                policy_component * 0.55
                + cls_component
                + op_component
                + provenance_component
                + ml_component,
                4,
            ),
        )

        # Ensure explicit policy blocks always register high/critical risk
        if policy_decision == Decision.BLOCK:
            composite = max(composite, 0.80)

        reason_codes = list(policy_reason_codes)

        # Invariant: ML anomaly detection NEVER overrides explicit policy denials.
        if policy_decision == Decision.BLOCK:
            final_decision = Decision.BLOCK
        elif policy_decision == Decision.REVIEW:
            if has_valid_approval and not (
                enable_ml_enforcement and anomaly_score >= settings.anomaly_block_threshold
            ):
                final_decision = Decision.ALLOW
                reason_codes.append("HUMAN_APPROVAL_GRANTED")
            else:
                final_decision = Decision.REVIEW
        else:
            # Policy allowed; check whether ML behavioral anomaly detection flags escalation
            if enable_ml_enforcement and anomaly_score >= settings.anomaly_block_threshold:
                final_decision = Decision.BLOCK
                reason_codes.append("ML_ANOMALY_HIGH_RISK_BLOCK")
                composite = max(composite, settings.risk_block_threshold)
            elif enable_ml_enforcement and (
                is_anomaly or anomaly_score >= settings.anomaly_review_threshold
            ):
                if has_valid_approval:
                    final_decision = Decision.ALLOW
                    reason_codes.append("HUMAN_APPROVAL_GRANTED")
                else:
                    final_decision = Decision.REVIEW
                    reason_codes.append("ML_ANOMALY_REVIEW_REQUIRED")
                    composite = max(composite, settings.risk_review_threshold)
            elif composite >= settings.risk_block_threshold:
                final_decision = Decision.BLOCK
                reason_codes.append("COMPOSITE_RISK_THRESHOLD_BLOCK")
            elif composite >= settings.risk_review_threshold and not has_valid_approval:
                final_decision = Decision.REVIEW
                reason_codes.append("COMPOSITE_RISK_REVIEW")
            else:
                final_decision = Decision.ALLOW

        return RiskAssessment(
            risk_score=composite,
            risk_category=categorize_risk(composite),
            final_decision=final_decision,
            reason_codes=list(dict.fromkeys(reason_codes)),
            anomaly_indicators=anomaly_indicators,
        )
