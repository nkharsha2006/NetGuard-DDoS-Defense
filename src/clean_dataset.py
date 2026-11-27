
from pathlib import Path
import pandas as pd

SOURCE = Path("data/processed/ddos_balanced_dataset.csv")
OUTPUT = Path("data/processed/ddos_cleaned_experiment.csv")

df = pd.read_csv(SOURCE)
df.columns = df.columns.str.strip()

features = [col for col in df.columns if col != "Label"]

print("Original rows:", len(df))

# Remove exact duplicate rows, including their labels.
df = df.drop_duplicates()

print("After exact deduplication:", len(df))

# Find feature combinations that have more than one label.
label_counts = df.groupby(features, dropna=False)["Label"].nunique()
conflicting = label_counts[label_counts > 1].index

if len(conflicting):
    feature_index = pd.MultiIndex.from_frame(df[features])
    conflict_index = pd.MultiIndex.from_tuples(
        list(conflicting),
        names=features,
    )
    df = df.loc[~feature_index.isin(conflict_index)].copy()

print("After removing conflicting feature combinations:", len(df))
print("\nRemaining label counts:")
print(df["Label"].value_counts())

df.to_csv(OUTPUT, index=False)
print(f"\nSaved to: {OUTPUT}")
print("Original dataset remains unchanged.")

