"""Isolation Forest anomaly detection model, rule-based baseline, and evaluator."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import StandardScaler

from backend.ml.features import FEATURE_NAMES, extract_feature_vector


@dataclass
class AnomalyResult:
    """Single-request runtime anomaly detection output."""

    anomaly_score: float  # Normalized [0, 1] rank score (NOT a calibrated probability)
    is_anomaly: bool
    indicators: list[str]
    raw_decision_score: float


def rule_based_baseline_scores(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Deterministic threshold baseline for comparison with Isolation Forest.

    Flags anomalies only when rigid single-feature thresholds are exceeded.
    """
    scores = np.zeros(len(df), dtype=np.float64)
    scores += (df["tool_call_frequency"].to_numpy() > 16.0) * 0.35
    scores += (df["failed_auth_attempts"].to_numpy() >= 3.0) * 0.40
    scores += (df["sensitive_resource_frequency"].to_numpy() > 0.75) * 0.25
    scores += (df["request_size_bytes"].to_numpy() > 1800.0) * 0.25
    scores += (df["repeated_tool_requests"].to_numpy() >= 6.0) * 0.30
    scores = np.clip(scores, 0.0, 1.0)
    preds = (scores >= 0.50).astype(int)
    return preds, scores


def compute_classification_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray
) -> dict[str, float]:
    """Compute precision, recall, F1, PR-AUC, and false positive rate."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4),
        "false_positive_rate": round(fpr, 4),
        "true_positives": int(tp),
        "false_positives": int(fp),
        "true_negatives": int(tn),
        "false_negatives": int(fn),
    }


class AnomalyDetector:
    """Isolation Forest behavioral anomaly detector with explainable feature indicators."""

    def __init__(
        self,
        contamination: float = 0.03,
        random_state: int = 42,
    ) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=200,
            max_samples="auto",
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        self.feature_means: np.ndarray | None = None
        self.feature_stds: np.ndarray | None = None
        self.score_low: float = -0.25
        self.score_high: float = 0.25
        self.decision_threshold: float = 0.52
        self.is_fitted: bool = False

    def fit(self, train_df: pd.DataFrame, val_df: pd.DataFrame | None = None) -> dict[str, Any]:
        """Fit StandardScaler + IsolationForest strictly on normal training traces."""
        x_train = train_df[FEATURE_NAMES].to_numpy(dtype=np.float64)
        x_scaled = self.scaler.fit_transform(x_train)
        self.model.fit(x_scaled)

        self.feature_means = np.mean(x_train, axis=0)
        self.feature_stds = np.maximum(np.std(x_train, axis=0), 1e-6)

        train_raw = -self.model.decision_function(x_scaled)
        self.score_low = float(np.percentile(train_raw, 5))
        # Span from inlier low end up into the outlier positive tail
        self.score_high = float(np.percentile(train_raw, 99.5)) + 0.16

        val_metrics: dict[str, Any] = {}
        if val_df is not None and "label" in val_df.columns:
            val_scores = self.score_batch(val_df)
            y_val = val_df["label"].to_numpy(dtype=int)
            # Tune threshold on validation split maximizing F1 while keeping FPR <= 3%
            best_f1 = -1.0
            best_thresh = 0.62
            for candidate in np.linspace(0.25, 0.92, 68):
                preds = (val_scores >= candidate).astype(int)
                tn, fp, _, _ = confusion_matrix(y_val, preds, labels=[0, 1]).ravel()
                fpr = fp / max(1, fp + tn)
                if fpr <= 0.03:
                    f1 = float(f1_score(y_val, preds, zero_division=0))
                    if f1 > best_f1:
                        best_f1 = f1
                        best_thresh = float(candidate)
            self.decision_threshold = round(best_thresh, 4)
            val_preds = (val_scores >= self.decision_threshold).astype(int)
            val_metrics = compute_classification_metrics(y_val, val_preds, val_scores)

        self.is_fitted = True
        return {
            "decision_threshold": self.decision_threshold,
            "score_low": round(self.score_low, 4),
            "score_high": round(self.score_high, 4),
            "validation_metrics": val_metrics,
        }

    def _normalize_raw(self, raw_anomaly: np.ndarray) -> np.ndarray:
        """Map raw inverted Isolation Forest decision_function to [0, 1] rank score."""
        span = max(1e-6, self.score_high - self.score_low)
        norm = (raw_anomaly - self.score_low) / span
        return np.clip(norm, 0.0, 1.0)

    def score_batch(self, df: pd.DataFrame) -> np.ndarray:
        """Score a DataFrame batch of feature vectors."""
        x = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
        x_scaled = self.scaler.transform(x)
        raw = -self.model.decision_function(x_scaled)
        return self._normalize_raw(raw)

    def evaluate_against_baseline(self, test_df: pd.DataFrame) -> dict[str, Any]:
        """Evaluate Isolation Forest vs deterministic rule-based baseline on held-out test set."""
        y_true = test_df["label"].to_numpy(dtype=int)
        if_scores = self.score_batch(test_df)
        if_preds = (if_scores >= self.decision_threshold).astype(int)
        if_metrics = compute_classification_metrics(y_true, if_preds, if_scores)

        base_preds, base_scores = rule_based_baseline_scores(test_df)
        base_metrics = compute_classification_metrics(y_true, base_preds, base_scores)

        return {
            "test_samples": int(len(test_df)),
            "normal_samples": int((y_true == 0).sum()),
            "anomalous_samples": int((y_true == 1).sum()),
            "isolation_forest": if_metrics,
            "rule_based_baseline": base_metrics,
            "decision_threshold": self.decision_threshold,
        }

    def score_features(self, features: dict[str, float]) -> AnomalyResult:
        """Score a single live gateway request feature dict and return explainable indicators."""
        if not self.is_fitted:
            return AnomalyResult(
                anomaly_score=0.0,
                is_anomaly=False,
                indicators=[],
                raw_decision_score=0.0,
            )

        vec = extract_feature_vector(
            tool_call_frequency=features["tool_call_frequency"],
            failed_auth_attempts=int(features["failed_auth_attempts"]),
            distinct_resources_accessed=int(features["distinct_resources_accessed"]),
            sensitive_resource_frequency=features["sensitive_resource_frequency"],
            request_size_bytes=int(features["request_size_bytes"]),
            execution_duration_ms=features["execution_duration_ms"],
            repeated_tool_requests=int(features["repeated_tool_requests"]),
            tool_sequence_entropy=features["tool_sequence_entropy"],
        ).reshape(1, -1)

        vec_scaled = self.scaler.transform(vec)
        raw = float(-self.model.decision_function(vec_scaled)[0])
        score = float(self._normalize_raw(np.array([raw]))[0])
        is_anomaly = score >= self.decision_threshold

        indicators: list[str] = []
        if self.feature_means is not None and self.feature_stds is not None:
            z_scores = (vec[0] - self.feature_means) / self.feature_stds
            for idx, name in enumerate(FEATURE_NAMES):
                if name == "tool_sequence_entropy" and z_scores[idx] < -2.0:
                    indicators.append("LOW_SEQUENCE_ENTROPY_LOOP")
                elif z_scores[idx] >= 2.2:
                    indicators.append(f"ELEVATED_{name.upper()}")

        return AnomalyResult(
            anomaly_score=round(score, 4),
            is_anomaly=is_anomaly,
            indicators=indicators,
            raw_decision_score=round(raw, 4),
        )

    def save(self, path: Path) -> None:
        """Persist fitted detector artifact."""
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @classmethod
    def load(cls, path: Path) -> "AnomalyDetector":
        """Load persisted detector artifact."""
        return joblib.load(path)
