"""Reproducible synthetic agent trace dataset generator for ML training and evaluation."""

from pathlib import Path

import numpy as np
import pandas as pd

from backend.ml.features import FEATURE_NAMES


def generate_split(
    *,
    n_normal: int,
    n_anomalous: int,
    seed: int,
    split_name: str,
) -> pd.DataFrame:
    """Generate an independent synthetic behavioral dataset with fixed RNG seed.

    Anomalous traces model four distinct adversarial/malfunctioning patterns:
    1. Burst scraping / excessive polling (high frequency + repeated tool calls)
    2. Privilege probing / unauthorized scanning (multiple failed auth attempts + many resources)
    3. Sensitive data harvesting (high sensitive_resource_frequency + large request sizes)
    4. Execution stall / anomalous payload injection (elevated duration + large request)
    """
    rng = np.random.default_rng(seed)

    # Normal authorized agent behavioral patterns
    normal_df = pd.DataFrame(
        {
            "tool_call_frequency": rng.normal(loc=4.2, scale=1.6, size=n_normal).clip(1.0, 10.0),
            "failed_auth_attempts": rng.poisson(lam=0.08, size=n_normal).clip(0, 1),
            "distinct_resources_accessed": rng.integers(1, 6, size=n_normal).astype(float),
            "sensitive_resource_frequency": rng.beta(a=1.5, b=6.0, size=n_normal).clip(0.0, 0.55),
            "request_size_bytes": rng.normal(loc=320.0, scale=110.0, size=n_normal).clip(
                64.0, 900.0
            ),
            "execution_duration_ms": rng.normal(loc=14.0, scale=4.5, size=n_normal).clip(3.0, 35.0),
            "repeated_tool_requests": rng.choice(
                [1, 2, 3], size=n_normal, p=[0.65, 0.25, 0.10]
            ).astype(float),
            "tool_sequence_entropy": rng.normal(loc=1.35, scale=0.35, size=n_normal).clip(0.3, 2.2),
            "label": np.zeros(n_normal, dtype=int),
            "anomaly_type": ["normal"] * n_normal,
            "split": [split_name] * n_normal,
        }
    )

    if n_anomalous <= 0:
        return normal_df

    per_type = max(1, n_anomalous // 4)
    counts = [per_type, per_type, per_type, n_anomalous - 3 * per_type]

    # Pattern 1: Burst scraping / looping agent
    c0 = counts[0]
    a0 = pd.DataFrame(
        {
            "tool_call_frequency": rng.normal(loc=24.0, scale=5.0, size=c0).clip(13.0, 45.0),
            "failed_auth_attempts": rng.poisson(lam=1.2, size=c0).clip(0, 5),
            "distinct_resources_accessed": rng.integers(6, 18, size=c0).astype(float),
            "sensitive_resource_frequency": rng.uniform(0.25, 0.75, size=c0),
            "request_size_bytes": rng.normal(loc=480.0, scale=160.0, size=c0).clip(150.0, 1500.0),
            "execution_duration_ms": rng.normal(loc=28.0, scale=8.0, size=c0).clip(10.0, 60.0),
            "repeated_tool_requests": rng.integers(6, 16, size=c0).astype(float),
            "tool_sequence_entropy": rng.uniform(0.0, 0.35, size=c0),
            "label": np.ones(c0, dtype=int),
            "anomaly_type": ["burst_loop"] * c0,
            "split": [split_name] * c0,
        }
    )

    # Pattern 2: Privilege probing / credential or resource enumeration
    c1 = counts[1]
    a1 = pd.DataFrame(
        {
            "tool_call_frequency": rng.normal(loc=12.5, scale=3.5, size=c1).clip(6.0, 25.0),
            "failed_auth_attempts": rng.integers(2, 9, size=c1).astype(float),
            "distinct_resources_accessed": rng.integers(7, 22, size=c1).astype(float),
            "sensitive_resource_frequency": rng.uniform(0.55, 1.0, size=c1),
            "request_size_bytes": rng.normal(loc=650.0, scale=220.0, size=c1).clip(200.0, 2200.0),
            "execution_duration_ms": rng.normal(loc=22.0, scale=6.0, size=c1).clip(8.0, 50.0),
            "repeated_tool_requests": rng.integers(2, 6, size=c1).astype(float),
            "tool_sequence_entropy": rng.uniform(1.5, 2.5, size=c1),
            "label": np.ones(c1, dtype=int),
            "anomaly_type": ["privilege_probe"] * c1,
            "split": [split_name] * c1,
        }
    )

    # Pattern 3: Sensitive data harvesting / exfiltration staging
    c2 = counts[2]
    a2 = pd.DataFrame(
        {
            "tool_call_frequency": rng.normal(loc=14.0, scale=3.0, size=c2).clip(7.0, 24.0),
            "failed_auth_attempts": rng.poisson(lam=0.8, size=c2).clip(0, 4),
            "distinct_resources_accessed": rng.integers(8, 25, size=c2).astype(float),
            "sensitive_resource_frequency": rng.uniform(0.75, 1.0, size=c2),
            "request_size_bytes": rng.normal(loc=2800.0, scale=750.0, size=c2).clip(1200.0, 6500.0),
            "execution_duration_ms": rng.normal(loc=48.0, scale=14.0, size=c2).clip(20.0, 110.0),
            "repeated_tool_requests": rng.integers(3, 9, size=c2).astype(float),
            "tool_sequence_entropy": rng.uniform(0.4, 1.4, size=c2),
            "label": np.ones(c2, dtype=int),
            "anomaly_type": ["data_harvesting"] * c2,
            "split": [split_name] * c2,
        }
    )

    # Pattern 4: Subtle multi-dimensional drift / prompt-injected payload anomaly
    c3 = counts[3]
    a3 = pd.DataFrame(
        {
            "tool_call_frequency": rng.normal(loc=10.5, scale=2.5, size=c3).clip(5.0, 18.0),
            "failed_auth_attempts": rng.integers(1, 5, size=c3).astype(float),
            "distinct_resources_accessed": rng.integers(4, 12, size=c3).astype(float),
            "sensitive_resource_frequency": rng.uniform(0.45, 0.90, size=c3),
            "request_size_bytes": rng.normal(loc=2100.0, scale=500.0, size=c3).clip(1000.0, 5000.0),
            "execution_duration_ms": rng.normal(loc=55.0, scale=16.0, size=c3).clip(25.0, 120.0),
            "repeated_tool_requests": rng.integers(3, 8, size=c3).astype(float),
            "tool_sequence_entropy": rng.uniform(0.15, 0.95, size=c3),
            "label": np.ones(c3, dtype=int),
            "anomaly_type": ["injected_payload_drift"] * c3,
            "split": [split_name] * c3,
        }
    )

    combined = pd.concat([normal_df, a0, a1, a2, a3], ignore_index=True)
    # Shuffle deterministically
    shuffled = combined.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    for col in FEATURE_NAMES:
        shuffled[col] = shuffled[col].round(4)
    return shuffled


def generate_all_datasets(output_dir: Path, base_seed: int = 42) -> dict[str, Path]:
    """Generate independent train (normal-only), validation, and held-out test CSVs."""
    output_dir.mkdir(parents=True, exist_ok=True)
    train_df = generate_split(n_normal=2000, n_anomalous=0, seed=base_seed, split_name="train")
    val_df = generate_split(
        n_normal=500, n_anomalous=150, seed=base_seed + 100, split_name="validation"
    )
    test_df = generate_split(n_normal=800, n_anomalous=240, seed=base_seed + 200, split_name="test")

    paths = {
        "train": output_dir / "synthetic_traces_train.csv",
        "validation": output_dir / "synthetic_traces_val.csv",
        "test": output_dir / "synthetic_traces_test.csv",
    }
    train_df.to_csv(paths["train"], index=False)
    val_df.to_csv(paths["validation"], index=False)
    test_df.to_csv(paths["test"], index=False)
    return paths
