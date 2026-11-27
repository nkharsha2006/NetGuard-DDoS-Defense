from pathlib import Path
import pandas as pd

file = Path("data/raw/TFTP.csv")

print("FILE:", file.name)

header = pd.read_csv(
    file,
    nrows=0,
    encoding="utf-8-sig"
)

timestamp_column = next(
    (
        column for column in header.columns
        if str(column).strip().lstrip("\ufeff") == "Timestamp"
    ),
    None
)

if timestamp_column is None:
    raise ValueError("Timestamp column not found")

print("Timestamp column:", repr(timestamp_column))

minimum = None
maximum = None
total_rows = 0
invalid_rows = 0

for chunk in pd.read_csv(
    file,
    usecols=[timestamp_column],
    encoding="utf-8-sig",
    chunksize=100_000
):
    dates = pd.to_datetime(
        chunk[timestamp_column],
        errors="coerce"
    )

    total_rows += len(dates)
    invalid_rows += int(dates.isna().sum())

    chunk_min = dates.min()
    chunk_max = dates.max()

    if pd.notna(chunk_min):
        minimum = chunk_min if minimum is None else min(minimum, chunk_min)

    if pd.notna(chunk_max):
        maximum = chunk_max if maximum is None else max(maximum, chunk_max)

    print("Processed rows:", total_rows)

print("\nTFTP RESULTS")
print("Rows:", total_rows)
print("Start:", minimum)
print("End:", maximum)
print("Invalid timestamps:", invalid_rows)