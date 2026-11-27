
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
        remaining = SAMPLE_PER_SOURCE - counts[source]
        if remaining <= 0:
            continue

        subset = chunk[chunk["SourceFile"] == source]
        if subset.empty:
            continue

        take = subset.head(remaining).copy()
        samples[source].append(take)
        counts[source] += len(take)

print("Rows inspected:")
for source in SOURCES:
    print(f"{source}: {counts[source]:,}")

for source in SOURCES:
    if not samples[source]:
        continue

    df = pd.concat(samples[source], ignore_index=True)
    print(f"\n{'=' * 60}\nSOURCE: {source}")
    print("Labels:")
    print(df["Label"].value_counts().to_string())

    for feature in FEATURES:
        values = pd.to_numeric(df[feature], errors="coerce")
        finite = values[np.isfinite(values)]

        zero_pct = (finite == 0).mean() * 100 if len(finite) else float("nan")

        print(
            f"{feature:25} "
            f"zero={zero_pct:6.2f}%  "
            f"nonfinite={(~np.isfinite(values)).sum():,}"
        )
