
from pathlib import Path
import pandas as pd
import numpy as np

ROOT = Path(__file__).resolve().parents[1]

DATASET = (
    ROOT
    / "data"
    / "processed"
    / "combined_window_experiment.csv"
)

FEATURES = [
    "flow_count",
    "flow_duration_mean",
    "total_fwd_packets_sum",
    "total_backward_packets_sum",
    "flow_packets_per_second_mean",
    "flow_bytes_per_second_mean",
    "packet_length_mean",
    "syn_flag_count_sum",
    "ack_flag_count_sum",
    "rst_flag_count_sum",
]


def main():
    if not DATASET.exists():
        raise FileNotFoundError(DATASET)

    print("Loading training dataset...")
    df = pd.read_csv(DATASET)

    missing = [f for f in FEATURES if f not in df.columns]

    if missing:
        raise ValueError(f"Missing features: {missing}")

    print("\n========== DATASET INFORMATION ==========")
    print("Dataset:", DATASET.name)
    print("Total rows:", len(df))
    print("\nLabels:")
    print(df["label"].value_counts().to_string())

    for label in ["BENIGN", "ATTACK"]:
        subset = df[df["label"] == label]

        if subset.empty:
            continue

        print(f"\n========== {label} FEATURE DISTRIBUTION ==========")

        summary = subset[FEATURES].describe(
            percentiles=[0.25, 0.50, 0.75, 0.95, 0.99]
        ).T

        print(summary.to_string(float_format=lambda x: f"{x:.4f}"))

    print("\n========== ZERO AND NON-FINITE CHECK ==========")

    for feature in FEATURES:
        values = pd.to_numeric(df[feature], errors="coerce")

        print(
            f"{feature:40s} "
            f"zeros={int((values == 0).sum()):8d} "
            f"non_finite={int((~np.isfinite(values)).sum()):8d}"
        )

    print("\nRead-only feature inspection completed.")
    print("No dataset or model files were modified.")


if __name__ == "__main__":
    main()
