
from pathlib import Path
import pandas as pd
import numpy as np

FILE = Path("data/processed/source_aware_dataset.csv")

FEATURES = [
    "Flow Bytes/s",
    "Packet Length Mean",
    "Packet Length Std",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "Flow IAT Mean",
    "Down/Up Ratio",
]

SOURCE = "UDPLag.csv"
CHUNK_SIZE = 250_000
SAMPLE_LIMIT = 10_000

samples = {"BENIGN": [], "ATTACK": []}
counts = {"BENIGN": 0, "ATTACK": 0}

for chunk in pd.read_csv(
    FILE,
    usecols=FEATURES + ["Label", "SourceFile"],
    chunksize=CHUNK_SIZE,
):
    chunk = chunk[chunk["SourceFile"] == SOURCE].copy()

    for label in ["BENIGN", "ATTACK"]:
        remaining = SAMPLE_LIMIT - counts[label]
        if remaining <= 0:
            continue

        part = chunk[chunk["Label"] == label]
        if part.empty:
            continue

        take = part.head(remaining)
        samples[label].append(take)
        counts[label] += len(take)

    if all(counts[label] >= SAMPLE_LIMIT for label in counts):
        break

for label in ["BENIGN", "ATTACK"]:
    print(f"\n{label}: {counts[label]:,} sampled records")

    if not samples[label]:
        print("No records available.")
        continue

    df = pd.concat(samples[label], ignore_index=True)

    for feature in FEATURES:
        values = pd.to_numeric(df[feature], errors="coerce")
        values = values.replace([np.inf, -np.inf], np.nan).dropna()

        zero_pct = (values == 0).mean() * 100 if len(values) else float("nan")
        median = values.median() if len(values) else float("nan")

        print(
            f"{feature:23} median={median:.5g}, "
            f"zero={zero_pct:.2f}%"
        )
