"""Dependency container assembling the Tessivarn runtime pipeline."""

from pathlib import Path

from simulations.runner import SecurityEvaluationLab

from backend.audit.logger import AuditLogger
from backend.config import settings
from backend.ml.anomaly_detector import AnomalyDetector
from backend.ml.features import SessionBehaviorTracker
from backend.ml.training import train_and_evaluate
from backend.observability.metrics import MetricsRecorder
from backend.security.gateway import SecurityGateway
from backend.security.identity import IdentityVerifier
from backend.security.policy_engine import PolicyEngine, SlidingWindowRateLimiter
from backend.security.provenance import ProvenanceAnalyzer
from backend.security.risk_engine import RiskEngine
from backend.security.schema_validator import SchemaValidator
from backend.tools.mock_tools import MockToolExecutor


class AppContainer:
    """Wires modular runtime security, ML, audit, and observability components."""

    def __init__(
        self,
        *,
        policy_dir: Path | None = None,
        model_path: Path | None = None,
        hmac_key: str | None = None,
    ) -> None:
        self.policy_dir = policy_dir or settings.policy_dir
        self.model_path = model_path or settings.model_artifact_path
        self.hmac_key = hmac_key or settings.audit_hmac_key

        self.schema_validator = SchemaValidator()
        self.identity_verifier = IdentityVerifier()
        self.provenance_analyzer = ProvenanceAnalyzer()
        self.rate_limiter = SlidingWindowRateLimiter()
        self.policy_engine = PolicyEngine(self.policy_dir, rate_limiter=self.rate_limiter)
        self.behavior_tracker = SessionBehaviorTracker()
        self.anomaly_detector = self._load_or_train_detector()
        self.risk_engine = RiskEngine()
        self.audit_logger = AuditLogger(hmac_key=self.hmac_key)
        self.tool_executor = MockToolExecutor()
        self.metrics = MetricsRecorder()

        self.gateway = SecurityGateway(
            schema_validator=self.schema_validator,
            identity_verifier=self.identity_verifier,
            provenance_analyzer=self.provenance_analyzer,
            policy_engine=self.policy_engine,
            behavior_tracker=self.behavior_tracker,
            anomaly_detector=self.anomaly_detector,
            risk_engine=self.risk_engine,
            audit_logger=self.audit_logger,
            tool_executor=self.tool_executor,
            metrics=self.metrics,
        )
        self.evaluation_lab = SecurityEvaluationLab(self.gateway)

    def _load_or_train_detector(self) -> AnomalyDetector:
        """Load persisted Isolation Forest artifact or train reproducibly if absent."""
        if self.model_path.exists():
            try:
                return AnomalyDetector.load(self.model_path)
            except Exception:
                pass
        dataset_dir = self.model_path.parent
        report_path = dataset_dir / "ml_evaluation_report.json"
        train_and_evaluate(
            dataset_dir=dataset_dir,
            model_path=self.model_path,
            report_path=report_path,
            seed=42,
        )
        return AnomalyDetector.load(self.model_path)
