
from pathlib import Path
import pandas as pd

DATA_DIR = Path("data/raw")

csv_files = list(DATA_DIR.rglob("*.csv"))

if not csv_files:
    print("No CSV files found in data/raw/")
else:
    for file_path in csv_files:
        print("\n" + "=" * 55)
        print(f"FILE: {file_path.name}")

        label_counts = {}

        try:
            # Read the large CSV in chunks to save memory.
            for chunk in pd.read_csv(
                file_path,
                chunksize=100_000,
                low_memory=False
            ):
                chunk.columns = chunk.columns.str.strip()

                if "Label" not in chunk.columns:
                    print("No Label column found.")
                    label_counts = None
                    break

                counts = chunk["Label"].fillna("MISSING").value_counts()

                for label, count in counts.items():
                    label_counts[label] = (
                        label_counts.get(label, 0) + int(count)
                    )

            if label_counts is not None:
                print("Total rows per label:")
                for label, count in sorted(label_counts.items()):
                    print(f"  {label}: {count:,}")

        except Exception as error:
            print(f"Error reading file: {error}")
