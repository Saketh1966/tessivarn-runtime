"""Tests for ML Isolation Forest training, baseline comparison, and policy denial precedence."""

from pathlib import Path

from backend.ml.anomaly_detector import AnomalyDetector
from backend.ml.features import SessionBehaviorTracker
from backend.ml.synthetic_traces import generate_split
from backend.schemas.common import DataClassification, Decision, ToolOperation
from backend.schemas.gateway import ProvenanceSummary
from backend.security.risk_engine import RiskEngine


def test_isolation_forest_training_and_baseline_comparison():
    train_df = generate_split(n_normal=600, n_anomalous=0, seed=101, split_name="train")
    val_df = generate_split(n_normal=200, n_anomalous=60, seed=202, split_name="val")
    test_df = generate_split(n_normal=300, n_anomalous=90, seed=303, split_name="test")

    detector = AnomalyDetector(contamination=0.03, random_state=42)
    fit_info = detector.fit(train_df, val_df=val_df)
    assert detector.is_fitted is True
    assert fit_info["validation_metrics"]["pr_auc"] > 0.90

    comparison = detector.evaluate_against_baseline(test_df)
    if_metrics = comparison["isolation_forest"]
    rb_metrics = comparison["rule_based_baseline"]
    assert if_metrics["precision"] > 0.85
    assert if_metrics["recall"] > 0.90
    assert if_metrics["f1_score"] > rb_metrics["f1_score"]
    assert if_metrics["false_positive_rate"] < 0.05


def test_live_session_tracker_and_detector_scoring():
    detector = AnomalyDetector.load(Path("datasets/isolation_forest_model.joblib"))
    tracker = SessionBehaviorTracker()

    normal_feats = tracker.build_features(
        session_id="sess-normal",
        tool_name="retrieve_document",
        resource_target="kb/refund-policy",
        classification=DataClassification.PUBLIC,
        request_size_bytes=220,
        estimated_duration_ms=11.0,
    )
    normal_res = detector.score_features(normal_feats)
    assert normal_res.is_anomaly is False

    anomalous_res = detector.score_features(
        {
            "tool_call_frequency": 28.0,
            "failed_auth_attempts": 5.0,
            "distinct_resources_accessed": 16.0,
            "sensitive_resource_frequency": 0.9,
            "request_size_bytes": 3600.0,
            "execution_duration_ms": 58.0,
            "repeated_tool_requests": 10.0,
            "tool_sequence_entropy": 0.1,
        }
    )
    assert anomalous_res.is_anomaly is True
    assert anomalous_res.anomaly_score >= detector.decision_threshold
    assert len(anomalous_res.indicators) >= 1


def test_ml_never_overrides_explicit_policy_denial():
    risk_engine = RiskEngine()
    assessment = risk_engine.assess(
        policy_decision=Decision.BLOCK,
        policy_reason_codes=["EXPLICIT_DENY_RESTRICTED_RESOURCE"],
        operation=ToolOperation.READ,
        classification=DataClassification.RESTRICTED,
        provenance_summary=ProvenanceSummary(),
        anomaly_score=0.0,  # Even if ML says completely normal (0.0)
        is_anomaly=False,
        anomaly_indicators=[],
        has_valid_approval=True,
        enable_ml_enforcement=True,
    )
    assert assessment.final_decision == Decision.BLOCK
    assert "EXPLICIT_DENY_RESTRICTED_RESOURCE" in assessment.reason_codes
