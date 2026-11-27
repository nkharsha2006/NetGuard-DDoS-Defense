
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

TRAINING_FILE = (
    ROOT / "data" / "processed"
    / "combined_window_experiment.csv"
)

AUDIT_FILE = (
    ROOT / "data" / "processed"
    / "combined_window_audit.csv"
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
    print("EXTRA TRAINING ROW FEATURE AUDIT")
    print("=" * 70)

    training = pd.read_csv(TRAINING_FILE)
    audit = pd.read_csv(AUDIT_FILE)

    training["window_start"] = pd.to_datetime(
        training["window_start"],
        errors="coerce"
    )

    audit["window_start"] = pd.to_datetime(
        audit["window_start"],
        errors="coerce"
    )

    audit_timestamps = set(audit["window_start"])

    extra = training[
        ~training["window_start"].isin(audit_timestamps)
    ].copy()

    print("\nROW COUNTS")
    print("=" * 70)
    print("Training rows:", len(training))
    print("Audit rows:", len(audit))
    print("Extra training rows:", len(extra))

    print("\nEXTRA ROW LABEL DISTRIBUTION")
    print("=" * 70)
    print(extra["label"].value_counts(dropna=False))

    print("\nFEATURE SUMMARY")
    print("=" * 70)
    print(extra[FEATURES].describe().T.to_string())

    print("\nZERO COUNTS")
    print("=" * 70)
    for feature in FEATURES:
        print(
            feature,
            "zeros:",
            int((extra[feature] == 0).sum())
        )

    print("\nFIRST 10 EXTRA ROWS")
    print("=" * 70)
    print(
        extra[
            ["window_start", "label"] + FEATURES
        ].head(10).to_string(index=False)
    )

    print("\nLAST 10 EXTRA ROWS")
    print("=" * 70)
    print(
        extra[
            ["window_start", "label"] + FEATURES
        ].tail(10).to_string(index=False)
    )

    print("\nAUDIT COMPLETE")


if __name__ == "__main__":
    main()
