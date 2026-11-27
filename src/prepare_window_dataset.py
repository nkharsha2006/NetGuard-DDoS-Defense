
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT_FILE = ROOT / "data" / "raw" / "DrDoS_DNS.csv"
OUTPUT_FILE = ROOT / "data" / "processed" / "dns_window_experiment.csv"

MAX_ROWS = 100_000
WINDOW_SECONDS = "1s"

FLOW_COLUMNS = {
    "Flow Duration": "flow_duration_mean",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_backward_packets",
    "Flow Packets/s": "flow_packets_per_second_mean",
    "Flow Bytes/s": "flow_bytes_per_second_mean",
    "Packet Length Mean": "packet_length_mean",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "RST Flag Count": "rst_flag_count",
}


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"Source dataset not found: {INPUT_FILE}")

    print(f"Reading up to {MAX_ROWS:,} rows from {INPUT_FILE.name}")
    df = pd.read_csv(INPUT_FILE, nrows=MAX_ROWS, low_memory=False)
    df.columns = df.columns.str.strip()

    required = ["Timestamp", "Label", *FLOW_COLUMNS.keys()]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    df["Label"] = df["Label"].astype(str).str.strip()

    for column in FLOW_COLUMNS:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    numeric_columns = list(FLOW_COLUMNS.keys())
    df[numeric_columns] = df[numeric_columns].replace(
        [np.inf, -np.inf], np.nan
    )

    # Keep rows with valid timestamps, labels and numeric features.
    df = df.dropna(subset=["Timestamp", "Label", *numeric_columns]).copy()
    df = df[df["Label"] != ""]

    if df.empty:
        raise ValueError("No valid source rows remain.")

    # Group source flow records into one-second timestamp windows.
    df = df.set_index("Timestamp").sort_index()

    aggregation = {column: "mean" for column in numeric_columns}
    aggregation["Label"] = lambda labels: (
        "ATTACK"
        if (labels.astype(str).str.upper() != "BENIGN").any()
        else "BENIGN"
    )

    windows = df.resample(WINDOW_SECONDS).agg(aggregation)
    windows = windows.dropna(subset=numeric_columns + ["Label"])

    flow_counts = df["Label"].resample(WINDOW_SECONDS).count()
    windows["flow_count"] = flow_counts.reindex(windows.index).fillna(0).astype(int)

    windows = windows.rename(columns=FLOW_COLUMNS)
    windows = windows.rename(columns={"Label": "label"})
    windows.index.name = "window_start"
    windows = windows.reset_index()

    feature_columns = list(FLOW_COLUMNS.values()) + ["flow_count"]

    # Drop any windows whose features are still missing or non-finite.
    windows[feature_columns] = windows[feature_columns].replace(
        [np.inf, -np.inf], np.nan
    )
    windows = windows.dropna(subset=feature_columns + ["label"]).copy()

    if windows.empty:
        raise ValueError("No valid windows remain after aggregation.")

    if windows["label"].nunique() < 2:
        raise ValueError(
            "The experiment needs both ATTACK and BENIGN windows."
        )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    windows.to_csv(OUTPUT_FILE, index=False)

    print("\nDataset preparation complete.")
    print(f"Output file: {OUTPUT_FILE}")
    print(f"Valid source flow rows: {len(df):,}")
    print(f"Valid one-second windows: {len(windows):,}")
    print("\nWindow labels:")
    print(windows["label"].value_counts().to_string())
    print("\nMissing values:")
    print(windows.isna().sum().to_string())
    print(
        "\nResearch limitation: these are flow-derived windows, not "
        "packet-level live-capture windows. The label ATTACK means at "
        "least one non-BENIGN flow occurred in that second."
    )


if __name__ == "__main__":
    main()
