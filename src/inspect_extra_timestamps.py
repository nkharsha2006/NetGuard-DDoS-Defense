
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

RAW_DIR = ROOT / "data" / "raw"
TRAINING_FILE = (
    ROOT / "data" / "processed" /
    "combined_window_experiment.csv"
)

CHUNK_SIZE = 200_000

MODEL_FEATURES = [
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
    print("EXTRA TRAINING WINDOW DATA AUDIT")
    print("=" * 65)

    training = pd.read_csv(TRAINING_FILE)

    training["window_start"] = pd.to_datetime(
        training["window_start"],
        errors="coerce"
    ).dt.floor("s")

    raw_times = set()

    for file_path in sorted(RAW_DIR.glob("*.csv")):
        print("Reading raw file:", file_path.name)

        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk.columns = [
                str(c).replace("\ufeff", "").strip()
                for c in chunk.columns
            ]

            timestamps = pd.to_datetime(
                chunk["Timestamp"],
                errors="coerce"
            ).dropna().dt.floor("s")

            raw_times.update(timestamps.tolist())

    extra_mask = (
        training["window_start"].notna()
        & ~training["window_start"].isin(raw_times)
    )

    extra = training.loc[extra_mask].copy()

    print("\n1. TIMESTAMP SUMMARY")
    print("=" * 65)

    print("Training rows:", len(training))
    print("Extra training rows:", len(extra))
    print("Raw unique timestamps:", len(raw_times))

    if extra.empty:
        print("No extra rows found.")
        return

    print("First extra timestamp:", extra["window_start"].min())
    print("Last extra timestamp:", extra["window_start"].max())

    print("\n2. LABEL DISTRIBUTION")
    print("=" * 65)

    print(extra["label"].value_counts(dropna=False).to_string())

    print("\n3. FLOW COUNT SUMMARY")
    print("=" * 65)

    flow_columns = [
        "flow_count",
        "benign_flow_count",
        "attack_flow_count",
    ]

    available_flow_columns = [
        col for col in flow_columns if col in extra.columns
    ]

    if available_flow_columns:
        print(
            extra[available_flow_columns]
            .describe()
            .to_string()
        )

    print("\n4. MODEL FEATURE SUMMARY")
    print("=" * 65)

    available_features = [
        col for col in MODEL_FEATURES if col in extra.columns
    ]

    if available_features:
        print(
            extra[available_features]
            .describe()
            .to_string()
        )

    print("\n5. ZERO AND MISSING VALUE COUNTS")
    print("=" * 65)

    if available_features:
        print("\nZero values:")
        print(
            (extra[available_features] == 0)
            .sum()
            .to_string()
        )

        print("\nMissing values:")
        print(
            extra[available_features]
            .isna()
            .sum()
            .to_string()
        )

    print("\n6. FIRST 10 EXTRA WINDOWS")
    print("=" * 65)

    display_columns = [
        "window_start",
        "flow_count",
        "benign_flow_count",
        "attack_flow_count",
        "label",
    ] + available_features

    display_columns = list(dict.fromkeys(
        col for col in display_columns if col in extra.columns
    ))

    print(
        extra[display_columns]
        .head(10)
        .to_string(index=False)
    )

    print("\n7. LAST 10 EXTRA WINDOWS")
    print("=" * 65)

    print(
        extra[display_columns]
        .tail(10)
        .to_string(index=False)
    )

    print("\n8. EXTRA WINDOWS BY HOUR")
    print("=" * 65)

    hourly = extra.groupby(
        extra["window_start"].dt.floor("h")
    ).size()

    print(hourly.to_string())

    print("\n9. AUDIT COMPLETE")
    print("=" * 65)


if __name__ == "__main__":
    main()
