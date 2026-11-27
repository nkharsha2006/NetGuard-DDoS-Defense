
from pathlib import Path
import pandas as pd

file_path = Path("data/processed/ddos_balanced_dataset.csv")

df = pd.read_csv(file_path)

print("Dataset shape:", df.shape)
print("\nLabel distribution:")
print(df["Label"].value_counts())

print("\nMissing values per column:")
print(df.isna().sum())

print("\nDuplicate rows:", df.duplicated().sum())

print("\nFirst five records:")
print(df.head().to_string(index=False))

