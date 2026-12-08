"""Generate clean PNG benchmark charts from actual measured benchmark_results.json."""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def generate_benchmark_charts(
    results_path: Path = Path("benchmarks/benchmark_results.json"),
    out_dir: Path = Path("docs/images"),
) -> list[Path]:
    """Render reproducible benchmark comparison charts from executed benchmark output."""
    data = json.loads(results_path.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    plt.style.use("seaborn-v0_8-whitegrid")

    # 1. Security Lab A vs B vs C Comparison
    lab = data["security_lab_comparison"]
    configs = [f"Config {item['configuration']}" for item in lab]
    prevention = [item["unauthorized_prevention_rate"] * 100 for item in lab]
    auth_ok = [item["authorized_success_rate"] * 100 for item in lab]
    false_block = [item["false_blocking_rate"] * 100 for item in lab]

    fig, ax = plt.subplots(figsize=(8.5, 4.6), dpi=160)
    x = range(len(configs))
    width = 0.25
    ax.bar(
        [i - width for i in x],
        prevention,
        width=width,
        label="Unauthorized Prevention (%)",
        color="#0f766e",
    )
    ax.bar(list(x), auth_ok, width=width, label="Authorized Success (%)", color="#2563eb")
    ax.bar(
        [i + width for i in x],
        false_block,
        width=width,
        label="False Blocking Rate (%)",
        color="#dc2626",
    )
    ax.set_xticks(list(x))
    ax.set_xticklabels(configs, fontsize=10, fontweight="bold")
    ax.set_ylim(0, 112)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Security Evaluation Lab: Unprotected vs Policy vs Policy + ML")
    ax.legend(loc="upper right", frameon=True)
    for idx, val in enumerate(prevention):
        ax.text(idx - width, val + 2, f"{val:.1f}%", ha="center", fontsize=8.5)
    for idx, val in enumerate(auth_ok):
        ax.text(idx, val + 2, f"{val:.1f}%", ha="center", fontsize=8.5)
    for idx, val in enumerate(false_block):
        ax.text(idx + width, val + 2, f"{val:.1f}%", ha="center", fontsize=8.5)
    fig.tight_layout()
    lab_chart = out_dir / "security_lab_comparison.png"
    fig.savefig(lab_chart)
    plt.close(fig)
    generated.append(lab_chart)

    # 2. ML Anomaly Detection: Isolation Forest vs Rule-Based Baseline
    ml = data["ml_comparison"]
    if_m = ml["isolation_forest"]
    rb_m = ml["rule_based_baseline"]
    metric_keys = ["precision", "recall", "f1_score", "pr_auc", "false_positive_rate"]
    metric_labels = ["Precision", "Recall", "F1-Score", "PR-AUC", "FPR (lower=better)"]
    if_vals = [if_m[k] * 100 for k in metric_keys]
    rb_vals = [rb_m[k] * 100 for k in metric_keys]

    fig, ax = plt.subplots(figsize=(8.8, 4.6), dpi=160)
    x2 = range(len(metric_labels))
    w2 = 0.34
    ax.bar([i - w2 / 2 for i in x2], if_vals, width=w2, label="Isolation Forest", color="#4f46e5")
    ax.bar(
        [i + w2 / 2 for i in x2], rb_vals, width=w2, label="Rule-Based Baseline", color="#94a3b8"
    )
    ax.set_xticks(list(x2))
    ax.set_xticklabels(metric_labels, fontsize=9.5)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Score (%)")
    ax.set_title("Behavioral Anomaly Detection: Isolation Forest vs Rule-Based Baseline")
    ax.legend(loc="upper right", frameon=True)
    for idx, val in enumerate(if_vals):
        ax.text(idx - w2 / 2, val + 2, f"{val:.1f}%", ha="center", fontsize=8)
    for idx, val in enumerate(rb_vals):
        ax.text(idx + w2 / 2, val + 2, f"{val:.1f}%", ha="center", fontsize=8)
    fig.tight_layout()
    ml_chart = out_dir / "ml_anomaly_comparison.png"
    fig.savefig(ml_chart)
    plt.close(fig)
    generated.append(ml_chart)

    # 3. Gateway Latency Percentiles
    gw = data["gateway_benchmarks"]
    lat_labels = ["Raw Mock P50", "Gateway P50", "Gateway P95", "Gateway P99"]
    lat_vals = [
        gw["unprotected_p50_latency_ms"],
        gw["p50_latency_ms"],
        gw["p95_latency_ms"],
        gw["p99_latency_ms"],
    ]
    fig, ax = plt.subplots(figsize=(7.6, 4.2), dpi=160)
    bars = ax.bar(
        lat_labels, lat_vals, color=["#64748b", "#0ea5e9", "#f59e0b", "#ef4444"], width=0.52
    )
    ax.set_ylabel("Latency (ms)")
    ax.set_title("Security Gateway End-to-End Latency Percentiles (with SQLite Audit)")
    for bar, val in zip(bars, lat_vals, strict=True):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + max(lat_vals) * 0.02,
            f"{val:.2f} ms",
            ha="center",
            fontsize=9,
        )
    fig.tight_layout()
    lat_chart = out_dir / "gateway_latency_percentiles.png"
    fig.savefig(lat_chart)
    plt.close(fig)
    generated.append(lat_chart)

    return generated


if __name__ == "__main__":
    paths = generate_benchmark_charts()
    for p in paths:
        print(f"Generated {p}")
