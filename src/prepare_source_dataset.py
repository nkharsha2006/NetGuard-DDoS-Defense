
from pathlib import Path
import pandas as pd

RAW_DIR = Path("data/raw")
OUTPUT = Path("data/processed/source_aware_dataset.csv")

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Packet Length Mean",
    "Packet Length Std",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "Flow IAT Mean",
    "Down/Up Ratio",
]

CHUNK_SIZE = 100_000

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

if OUTPUT.exists():
    OUTPUT.unlink()

files = sorted(RAW_DIR.rglob("*.csv"))

if not files:
    raise SystemExit("No CSV files found in data/raw/.")

first_write = True
total_rows = 0

for file_path in files:
    print(f"Reading {file_path.name}")

    for chunk in pd.read_csv(
        file_path,
        chunksize=CHUNK_SIZE,
        low_memory=False,
    ):
        chunk.columns = chunk.columns.str.strip()

        required = FEATURES + ["Label"]
        if not all(column in chunk.columns for column in required):
            print(f"Skipping {file_path.name}: required columns missing.")
            break

        chunk = chunk[required].copy()

        for column in FEATURES:
            chunk[column] = pd.to_numeric(
                chunk[column], errors="coerce"
            )

        chunk[FEATURES] = chunk[FEATURES].replace(
            [float("inf"), float("-inf")], float("nan")
        )

        chunk = chunk.dropna(subset=FEATURES)
        labels = chunk["Label"].astype(str).str.strip().str.upper()

        chunk["Label"] = labels.map(
            lambda value: "BENIGN" if value == "BENIGN" else "ATTACK"
        )
        chunk["SourceFile"] = file_path.name

        chunk.to_csv(
            OUTPUT,
            mode="w" if first_write else "a",
            header=first_write,
            index=False,
        )

        first_write = False
        total_rows += len(chunk)

    print(f"Rows written so far: {total_rows:,}")

if total_rows == 0:
    raise SystemExit("No valid rows were written.")

print(f"\nSaved {total_rows:,} rows to {OUTPUT}")

