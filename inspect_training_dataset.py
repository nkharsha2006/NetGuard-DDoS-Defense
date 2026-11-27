import pandas as pd
from pathlib import Path

path = Path("data/processed/combined_window_experiment.csv")

if not path.exists():
    print("Dataset not found:", path)
    raise SystemExit

df = pd.read_csv(path)

print("DATASET:", path)
print("=" * 60)

print("Rows:", len(df))
print("Columns:", len(df.columns))

print("\nCOLUMN NAMES:")
for column in df.columns:
    print("-", column)

print("\nDATA TYPES:")
print(df.dtypes)

print("\nCLASS DISTRIBUTION:")
for column in df.columns:
    if df[column].dtype == "object":
        print(column)
        print(df[column].value_counts(dropna=False))

print("\nFEATURE STATISTICS:")
print(df.describe().T.to_string())

print("\nFIRST 5 ROWS:")
print(df.head().to_string(index=False))
