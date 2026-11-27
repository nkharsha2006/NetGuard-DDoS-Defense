
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

PROCESSED_DIR = ROOT / "data" / "processed"
TRAINING_FILE = PROCESSED_DIR / "combined_window_experiment.csv"

CHUNK_SIZE = 200_000

EXCLUDED_FILES = {
    "combined_window_experiment.csv",
}


def find_timestamp_columns(columns):
    matches = []

    for column in columns:
        cleaned = str(column).strip().lstrip("\ufeff").lower()

        if cleaned in {
            "timestamp",
            "window_start",
            "window_start_time",
            "datetime",
        }:
            matches.append(column)

    return matches


def load_training_timestamps():
    df = pd.read_csv(
        TRAINING_FILE,
        usecols=["window_start"]
    )

    parsed = pd.to_datetime(
        df["window_start"],
        errors="coerce"
    ).dropna().dt.floor("s")

    return set(parsed)


def scan_timestamp_column(path, column):
    timestamps = set()
    invalid = 0
    rows = 0

    for chunk in pd.read_csv(
        path,
        usecols=[column],
        chunksize=CHUNK_SIZE,
        low_memory=False,
        encoding="utf-8-sig"
    ):
        rows += len(chunk)

        values = chunk.iloc[:, 0]

        parsed = pd.to_datetime(
            values,
            format="mixed",
            errors="coerce"
        )

        invalid += int(parsed.isna().sum())

        timestamps.update(
            parsed.dropna().dt.floor("s").tolist()
        )

    return timestamps, rows, invalid


def main():
    print("PROCESSED DATASET TIMESTAMP SOURCE AUDIT")
    print("=" * 75)

    training_times = load_training_timestamps()

    raw_times = set()

    for path in sorted(PROCESSED_DIR.glob("*.csv")):
        if path.name in EXCLUDED_FILES:
            continue

        print(f"\nInspecting: {path.name}")
        print("-" * 75)

        header = pd.read_csv(
            path,
            nrows=0,
            encoding="utf-8-sig"
        )

        timestamp_columns = find_timestamp_columns(
            header.columns
        )

        if not timestamp_columns:
            print("No recognized timestamp column.")
            continue

        for column in timestamp_columns:
            print("Timestamp column:", column)

            timestamps, rows, invalid = scan_timestamp_column(
                path,
                column
            )

            overlap = training_times & timestamps
            training_only = training_times - timestamps

            print("Rows scanned:", f"{rows:,}")
            print("Unique timestamps:", f"{len(timestamps):,}")
            print("Invalid timestamps:", f"{invalid:,}")
            print("Overlap with training:", f"{len(overlap):,}")
            print(
                "Training timestamps absent from this file:",
                f"{len(training_only):,}"
            )

            # Track the union of timestamps from other processed files.
            raw_times.update(timestamps)

    print("\nFINAL COMBINED COMPARISON")
    print("=" * 75)

    overlap = training_times & raw_times
    unexplained = training_times - raw_times

    print("Training timestamps:", f"{len(training_times):,}")
    print("Unique timestamps in other processed files:", f"{len(raw_times):,}")
    print("Training timestamps found in other files:", f"{len(overlap):,}")
    print("Training timestamps not found in other files:", f"{len(unexplained):,}")

    print("\nSAMPLE OF TRAINING-ONLY TIMESTAMPS")
    print("=" * 75)

    for timestamp in sorted(unexplained)[:20]:
        print(timestamp)

    print("\nAUDIT COMPLETE")


if __name__ == "__main__":
    main()
