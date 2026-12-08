"""Reproducible training and evaluation entrypoint for the ML anomaly detector."""

import json
from pathlib import Path
from typing import Any

import pandas as pd

from backend.ml.anomaly_detector import AnomalyDetector
from backend.ml.synthetic_traces import generate_all_datasets


def train_and_evaluate(
    dataset_dir: Path = Path("datasets"),
    model_path: Path = Path("datasets/isolation_forest_model.joblib"),
    report_path: Path = Path("datasets/ml_evaluation_report.json"),
    seed: int = 42,
) -> dict[str, Any]:
    """Generate datasets, fit Isolation Forest, evaluate on held-out test set, and save."""
    paths = generate_all_datasets(dataset_dir, base_seed=seed)
    train_df = pd.read_csv(paths["train"])
    val_df = pd.read_csv(paths["validation"])
    test_df = pd.read_csv(paths["test"])

    detector = AnomalyDetector(contamination=0.03, random_state=seed)
    fit_summary = detector.fit(train_df, val_df=val_df)
    test_comparison = detector.evaluate_against_baseline(test_df)

    detector.save(model_path)

    report = {
        "seed": seed,
        "model_type": "IsolationForest",
        "training_samples": int(len(train_df)),
        "validation_samples": int(len(val_df)),
        "fit_summary": fit_summary,
        "test_comparison": test_comparison,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(json.dumps(summary, indent=2))
