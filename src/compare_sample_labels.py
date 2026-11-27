
from pathlib import Path
import pandas as pd
import numpy as np

FILE = Path("data/processed/diagnostic_sample.csv")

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

df = pd.read_csv(FILE)
df.columns = df.columns.str.strip()

for label in ["BENIGN", "ATTACK"]:
    subset = df[df["BinaryLabel"] == label]

    print(f"\n{'=' * 50}")
    print(f"{label}: {len(subset):,} rows")

    if subset.empty:
        print("No records found.")
        continue

    for feature in FEATURES:
        values = pd.to_numeric(subset[feature], errors="coerce")
        values = values.replace([np.inf, -np.inf], np.nan).dropna()

        zero_pct = (values == 0).mean() * 100 if len(values) else float("nan")

        print(
            f"{feature:23} "
            f"median={values.median():.5g}, "
            f"zero={zero_pct:.2f}%"
        )
