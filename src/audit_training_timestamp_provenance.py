
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

RAW_DIR = ROOT / "data" / "raw"
TRAINING_FILE = (
    ROOT / "data" / "processed"
    / "combined_window_experiment.csv"
)

CHUNK_SIZE = 200_000


def find_timestamp_column(columns):
    """Find Timestamp while handling spaces and UTF-8 BOM."""
    for column in columns:
        cleaned = str(column).strip().lstrip("\ufeff")

        if cleaned == "Timestamp":
            return column

    raise ValueError(
        f"Timestamp column not found. Available columns: {list(columns)}"
    )


def load_training_timestamps():
    training = pd.read_csv(
        TRAINING_FILE,
        usecols=["window_start"]
    )

    timestamps = pd.to_datetime(
        training["window_start"],
        errors="coerce"
    ).dropna().dt.floor("s")

    return set(timestamps)


def audit_raw_files():
    default_times = set()
    mixed_times = set()

    default_invalid = 0
    mixed_invalid = 0
    total_rows = 0

    files = sorted(RAW_DIR.glob("*.csv"))

    if not files:
        raise FileNotFoundError(
            f"No raw CSV files found in {RAW_DIR}"
        )

    for path in files:
        print(f"\nReading: {path.name}")

        # Read headers first, then identify the real column name.
        header = pd.read_csv(
            path,
            nrows=0,
            encoding="utf-8-sig"
        )

        actual_timestamp_column = find_timestamp_column(
            header.columns
        )

        for chunk in pd.read_csv(
            path,
            usecols=[actual_timestamp_column],
            chunksize=CHUNK_SIZE,
            low_memory=False,
            encoding="utf-8-sig"
        ):
            total_rows += len(chunk)

            # Normalize the column name after reading.
            chunk.columns = [
                str(column).strip().lstrip("\ufeff")
                for column in chunk.columns
            ]

            raw_values = chunk["Timestamp"]

            # Same default parsing approach as the preparation script.
            default_parsed = pd.to_datetime(
                raw_values,
                errors="coerce"
            )

            # Explicit mixed-format parsing.
            mixed_parsed = pd.to_datetime(
                raw_values,
                format="mixed",
                errors="coerce"
            )

            default_invalid += int(default_parsed.isna().sum())
            mixed_invalid += int(mixed_parsed.isna().sum())

            default_times.update(
                default_parsed.dropna().dt.floor("s").tolist()
            )

            mixed_times.update(
                mixed_parsed.dropna().dt.floor("s").tolist()
            )

    return (
        default_times,
        mixed_times,
        default_invalid,
        mixed_invalid,
        total_rows
    )


def main():
    print("TIMESTAMP PARSING PROVENANCE AUDIT")
    print("=" * 70)

    if not TRAINING_FILE.exists():
        raise FileNotFoundError(
            f"Training dataset not found: {TRAINING_FILE}"
        )

    training_times = load_training_timestamps()

    (
        default_times,
        mixed_times,
        default_invalid,
        mixed_invalid,
        total_rows
    ) = audit_raw_files()

    default_extra = training_times - default_times
    mixed_extra = training_times - mixed_times

    default_only = default_times - mixed_times
    mixed_only = mixed_times - default_times

    explained_by_parsing = default_extra - mixed_extra
    unexplained_by_both = default_extra & mixed_extra

    print("\nROW AND PARSING SUMMARY")
    print("=" * 70)
    print("Raw rows scanned:", f"{total_rows:,}")
    print("Training timestamps:", f"{len(training_times):,}")
    print("Default parsed timestamps:", f"{len(default_times):,}")
    print("Mixed parsed timestamps:", f"{len(mixed_times):,}")
    print("Default invalid rows:", f"{default_invalid:,}")
    print("Mixed invalid rows:", f"{mixed_invalid:,}")

    print("\nTIMESTAMP DIFFERENCES")
    print("=" * 70)
    print("Training-only vs default:", len(default_extra))
    print("Training-only vs mixed:", len(mixed_extra))
    print("Default-only timestamps:", len(default_only))
    print("Mixed-only timestamps:", len(mixed_only))

    print("\nCHECK OF EXTRA TRAINING TIMESTAMPS")
    print("=" * 70)
    print(
        "Explained by parsing difference:",
        len(explained_by_parsing)
    )
    print(
        "Absent from both parsing methods:",
        len(unexplained_by_both)
    )

    print("\nSAMPLE: DEFAULT-ONLY TIMESTAMPS")
    print("=" * 70)

    for timestamp in sorted(default_only)[:20]:
        print(timestamp)

    print("\nSAMPLE: TRAINING TIMESTAMPS ABSENT FROM BOTH")
    print("=" * 70)

    for timestamp in sorted(unexplained_by_both)[:20]:
        print(timestamp)

    print("\nAUDIT COMPLETE")


if __name__ == "__main__":
    main()
