
from pathlib import Path
import pandas as pd

path = Path("data/processed/ddos_balanced_dataset.csv")
df = pd.read_csv(path)

print("Total rows:", len(df))
print("Exact duplicate rows after the first occurrence:", df.duplicated().sum())

# Check whether the same feature values appear with different labels.
features = [column for column in df.columns if column != "Label"]

label_counts = df.groupby(features, dropna=False)["Label"].nunique()
conflicting_groups = label_counts[label_counts > 1]

print(
    "\nFeature combinations associated with both labels:",
    len(conflicting_groups),
)

# Show how many duplicate feature rows occur within each label.
for label, group in df.groupby("Label"):
    print(
        f"{label}: {len(group):,} rows, "
        f"{group.duplicated().sum():,} repeated complete rows"
    )

print("\nAnalysis complete. Original dataset was not modified.")

