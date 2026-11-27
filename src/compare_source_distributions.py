
from pathlib import Path
import pandas as pd
import numpy as np

DATA_FILE = Path("data/processed/source_aware_dataset.csv")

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

SOURCES = ["Syn.csv", "TFTP.csv", "UDPLag.csv"]
SAMPLE_PER_SOURCE = 10_000
CHUNK_SIZE = 250_000

samples = {source: [] for source in SOURCES}
counts = {source: 0 for source in SOURCES}

for chunk in pd.read_csv(
    DATA_FILE,
    usecols=FEATURES + ["Label", "SourceFile"],
    chunksize=CHUNK_SIZE,
    low_memory=False,
):
    for source in SOURCES:
        if counts[source] >= SAMPLE_PER_SOURCE:
            continue

        subset = chunk[chunk["SourceFile"] == source]
        remaining = SAMPLE_PER_SOURCE - counts[source]

        if subset.empty:
            continue

        take = subset.sample(
            n=min(remaining, len(subset)),
            random_state=42,
        )

        samples[source].append(take)
        counts[source] += len(take)

print("Rows sampled:")
for source in SOURCES:
    print(f"{source}: {counts[source]:,}")

for feature in FEATURES:
    print(f"\n{feature}")

    for source in SOURCES:
        if not samples[source]:
            continue

        df = pd.concat(samples[source], ignore_index=True)
        values = pd.to_numeric(df[feature], errors="coerce")
        values = values.replace([np.inf, -np.inf], np.nan).dropna()

        if values.empty:
            print(f"  {source}: no valid values")
            continue

        print(
            f"  {source}: "
            f"median={values.median():.4g}, "
            f"p90={values.quantile(0.90):.4g}, "
            f"valid={len(values):,}"
        )
