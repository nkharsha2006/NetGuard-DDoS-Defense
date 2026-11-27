
from pathlib import Path

import pandas as pd
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
OUTPUT_FILE = ROOT / "data" / "processed" / "combined_window_experiment.csv"

CHUNK_SIZE = 200_000
WINDOW_SECONDS = "1s"

# Source flow-level fields used to build experimental windows.
NUMERIC_COLUMNS = {
    "Flow Duration": "flow_duration_mean",
    "Total Fwd Packets": "total_fwd_packets_sum",
    "Total Backward Packets": "total_backward_packets_sum",
    "Flow Packets/s": "flow_packets_per_second_mean",
    "Flow Bytes/s": "flow_bytes_per_second_mean",
    "Packet Length Mean": "packet_length_mean",
    "SYN Flag Count": "syn_flag_count_sum",
    "ACK Flag Count": "ack_flag_count_sum",
    "RST Flag Count": "rst_flag_count_sum",
}

REQUIRED_COLUMNS = [
    "Timestamp",
    "Label",
    *NUMERIC_COLUMNS.keys(),
]


def find_column(columns, expected):
    """Match CSV headers while ignoring leading/trailing spaces and BOM."""
    for column in columns:
        cleaned = str(column).strip().lstrip("\ufeff")
        if cleaned == expected:
            return column
    return None


def read_source_in_chunks(path):
    """Read one source file safely, normalizing its header names."""
    header = pd.read_csv(path, nrows=0, encoding="utf-8-sig")

    original_names = {}
    for expected in REQUIRED_COLUMNS:
        actual = find_column(header.columns, expected)
        if actual is None:
            raise ValueError(
                f"{path.name}: required column {expected!r} was not found."
            )
        original_names[expected] = actual

    usecols = list(original_names.values())

    for chunk in pd.read_csv(
        path,
        usecols=usecols,
        chunksize=CHUNK_SIZE,
        low_memory=False,
        encoding="utf-8-sig",
    ):
        chunk = chunk.rename(
            columns={
                actual: expected
                for expected, actual in original_names.items()
            }
        )
        yield chunk


def main():
    files = sorted(RAW_DIR.glob("*.csv"))

    if not files:
        raise FileNotFoundError(f"No CSV files found in {RAW_DIR}")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    # Accumulate per-second aggregates across chunks.
    # Each entry stores sums, counts, and label counts for one second.
    windows = {}

    total_rows = 0
    invalid_rows = 0

    for file_number, path in enumerate(files, start=1):
        print(f"\n[{file_number}/{len(files)}] Processing {path.name}")

        for chunk in read_source_in_chunks(path):
            total_rows += len(chunk)

            chunk["Timestamp"] = pd.to_datetime(
                chunk["Timestamp"], errors="coerce"
            )
            chunk["Label"] = (
                chunk["Label"].astype(str).str.strip().str.upper()
            )

            for column in NUMERIC_COLUMNS:
                chunk[column] = pd.to_numeric(
                    chunk[column], errors="coerce"
                )

            numeric_source_columns = list(NUMERIC_COLUMNS.keys())
            chunk[numeric_source_columns] = chunk[
                numeric_source_columns
            ].replace([np.inf, -np.inf], np.nan)

            valid = (
                chunk["Timestamp"].notna()
                & chunk["Label"].ne("")
                & chunk[numeric_source_columns].notna().all(axis=1)
            )

            invalid_rows += int((~valid).sum())
            chunk = chunk.loc[valid].copy()

            if chunk.empty:
                continue

            chunk["window_start"] = chunk["Timestamp"].dt.floor("s")

            # Map the original label to the two experimental classes.
            chunk["class_label"] = np.where(
                chunk["Label"].eq("BENIGN"), "BENIGN", "ATTACK"
            )

            grouped = chunk.groupby("window_start", sort=False)

            for timestamp, group in grouped:
                if timestamp not in windows:
                    windows[timestamp] = {
                        "flow_count": 0,
                        "benign_flow_count": 0,
                        "attack_flow_count": 0,
                        "sums": {column: 0.0 for column in NUMERIC_COLUMNS},
                        "numeric_count": 0,
                    }

                entry = windows[timestamp]
                entry["flow_count"] += len(group)
                entry["benign_flow_count"] += int(
                    group["class_label"].eq("BENIGN").sum()
                )
                entry["attack_flow_count"] += int(
                    group["class_label"].eq("ATTACK").sum()
                )

                # Sum features that represent counts; average rate/size/duration
                # features across flow records in this second.
                for column in NUMERIC_COLUMNS:
                    values = group[column]
                    if column in {
                        "Total Fwd Packets",
                        "Total Backward Packets",
                        "SYN Flag Count",
                        "ACK Flag Count",
                        "RST Flag Count",
                    }:
                        entry["sums"][column] += float(values.sum())
                    else:
                        entry["sums"][column] += float(values.sum())

                entry["numeric_count"] += len(group)

        print(f"  Valid one-second windows collected: {len(windows):,}")

    if not windows:
        raise ValueError("No valid windows were produced.")

    records = []

    for timestamp in sorted(windows):
        entry = windows[timestamp]
        count = entry["numeric_count"]

        record = {
            "window_start": timestamp,
            "flow_count": entry["flow_count"],
            "benign_flow_count": entry["benign_flow_count"],
            "attack_flow_count": entry["attack_flow_count"],
            "label": (
                "ATTACK"
                if entry["attack_flow_count"] > 0
                else "BENIGN"
            ),
        }

        for source_column, output_column in NUMERIC_COLUMNS.items():
            value = entry["sums"][source_column]

            if source_column in {
                "Total Fwd Packets",
                "Total Backward Packets",
                "SYN Flag Count",
                "ACK Flag Count",
                "RST Flag Count",
            }:
                record[output_column] = value
            else:
                record[output_column] = value / count if count else 0.0

        records.append(record)

    result = pd.DataFrame(records)
    result = result.replace([np.inf, -np.inf], np.nan)
    result = result.dropna().sort_values("window_start")

    # Write to a new file. Existing datasets are not overwritten.
    result.to_csv(OUTPUT_FILE, index=False)

    print("\n========== DATASET SUMMARY ==========")
    print("Source files:", len(files))
    print("Rows scanned:", f"{total_rows:,}")
    print("Invalid rows skipped:", f"{invalid_rows:,}")
    print("Total one-second windows:", f"{len(result):,}")
    print("\nWindow labels:")
    print(result["label"].value_counts().to_string())
    print("\nMissing values:", int(result.isna().sum().sum()))
    print(
        "Timestamp range:",
        result["window_start"].min(),
        "to",
        result["window_start"].max(),
    )
    print("\nSaved dataset:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
