
from pathlib import Path
import pandas as pd

DATA_FILE = Path("data/processed/source_aware_dataset.csv")

label_totals = {}

for chunk in pd.read_csv(
    DATA_FILE,
    usecols=["SourceFile", "Label"],
    chunksize=500_000,
):
    summary = (
        chunk.groupby(["SourceFile", "Label"])
        .size()
    )

    for (source, label), count in summary.items():
        key = (source, label)
        label_totals[key] = label_totals.get(key, 0) + int(count)

print("\nLabel counts by source file")
print("=" * 65)

for (source, label), count in sorted(label_totals.items()):
    print(f"{source:25} {label:10} {count:>12,}")

print("\nDone.")

