
from pathlib import Path
from collections import defaultdict

import pandas as pd
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
CHUNK_SIZE = 200_000

NUMERIC_COLUMNS = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
]

REQUIRED_COLUMNS = ["Timestamp", "Label"] + NUMERIC_COLUMNS


def find_column(columns, expected):
    for column in columns:
        if str(column).strip().lstrip("\ufeff") == expected:
            return column
    return None


def read_chunks(path):
    header = pd.read_csv(
        path, nrows=0, encoding="utf-8-sig"
    )

    mapping = {}

    for expected in REQUIRED_COLUMNS:
        actual = find_column(header.columns, expected)

        if actual is None:
            raise ValueError(
                f"{path.name}: missing column {expected}"
            )

        mapping[expected] = actual

    for chunk in pd.read_csv(
        path,
        usecols=list(mapping.values()),
        chunksize=CHUNK_SIZE,
        encoding="utf-8-sig",
        low_memory=False,
    ):
        yield chunk.rename(
            columns={
                actual: expected
                for expected, actual in mapping.items()
            }
        )


def main():
    files = sorted(RAW_DIR.glob("*.csv"))

    if not files:
        raise FileNotFoundError("No CSV files found.")

    combined = defaultdict(lambda: [0, 0])

    print("SOURCE FILE WINDOW ANALYSIS")

    for number, path in enumerate(files, start=1):
        print(f"\n[{number}/{len(files)}] {path.name}")

        windows = defaultdict(lambda: [0, 0])
        total_rows = 0
        valid_rows = 0

        for chunk in read_chunks(path):
            total_rows += len(chunk)

            chunk["Timestamp"] = pd.to_datetime(
                chunk["Timestamp"], errors="coerce"
            )

            chunk["Label"] = (
                chunk["Label"]
                .astype(str)
                .str.strip()
                .str.upper()
            )

            for column in NUMERIC_COLUMNS:
                chunk[column] = pd.to_numeric(
                    chunk[column], errors="coerce"
                )

            chunk[NUMERIC_COLUMNS] = chunk[
                NUMERIC_COLUMNS
            ].replace([np.inf, -np.inf], np.nan)

            valid = (
                chunk["Timestamp"].notna()
                & chunk["Label"].ne("")
                & chunk[NUMERIC_COLUMNS].notna().all(axis=1)
            )

            chunk = chunk.loc[valid].copy()
            valid_rows += len(chunk)

            if chunk.empty:
                continue

            chunk["window_start"] = (
                chunk["Timestamp"].dt.floor("s")
            )

            chunk["is_attack"] = (
                chunk["Label"] != "BENIGN"
            )

            grouped = chunk.groupby("window_start")[
                "is_attack"
            ].agg(["count", "sum"])

            for timestamp, row in grouped.iterrows():
                attack = int(row["sum"])
                benign = int(row["count"] - row["sum"])

                windows[timestamp][0] += benign
                windows[timestamp][1] += attack

                combined[timestamp][0] += benign
                combined[timestamp][1] += attack

        benign_only = sum(
            1 for b, a in windows.values()
            if b > 0 and a == 0
        )

        attack_only = sum(
            1 for b, a in windows.values()
            if a > 0 and b == 0
        )

        mixed = sum(
            1 for b, a in windows.values()
            if b > 0 and a > 0
        )

        print("Rows scanned:", f"{total_rows:,}")
        print("Valid rows:", f"{valid_rows:,}")
        print("Invalid rows:", f"{total_rows - valid_rows:,}")
        print("Unique one-second windows:", f"{len(windows):,}")
        print("BENIGN-only windows:", f"{benign_only:,}")
        print("ATTACK-only windows:", f"{attack_only:,}")
        print("Mixed windows:", f"{mixed:,}")

    benign_only = sum(
        1 for b, a in combined.values()
        if b > 0 and a == 0
    )

    attack_only = sum(
        1 for b, a in combined.values()
        if a > 0 and b == 0
    )

    mixed = sum(
        1 for b, a in combined.values()
        if b > 0 and a > 0
    )

    print("\n" + "=" * 60)
    print("COMBINED WINDOW ANALYSIS")
    print("Unique timestamps:", f"{len(combined):,}")
    print("BENIGN-only windows:", f"{benign_only:,}")
    print("ATTACK-only windows:", f"{attack_only:,}")
    print("Mixed windows:", f"{mixed:,}")
    print("Total windows:", f"{len(combined):,}")


if __name__ == "__main__":
    main()
