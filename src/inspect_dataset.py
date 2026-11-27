
from pathlib import Path
import pandas as pd

DATA_DIR = Path("data/raw")

csv_files = list(DATA_DIR.rglob("*.csv"))

if not csv_files:
    print("No CSV files found!")
    print("Check that your files are inside data/raw.")
else:
    print(f"Found {len(csv_files)} CSV files.")

    for file_path in csv_files:
        print("\n" + "=" * 60)
        print(f"FILE: {file_path.name}")

        try:
            # Read only 5 rows; do not load the entire large file.
            df = pd.read_csv(
                file_path,
                nrows=5,
                low_memory=False
            )

            # Remove accidental spaces from column names.
            df.columns = df.columns.str.strip()

            print("\nColumns:")
            print(df.columns.tolist())

            if "Label" in df.columns:
                print("\nSample labels:")
                print(df["Label"].value_counts(dropna=False))
            else:
                print("\nNo Label column found.")

        except Exception as error:
            print(f"Could not inspect file: {error}")
