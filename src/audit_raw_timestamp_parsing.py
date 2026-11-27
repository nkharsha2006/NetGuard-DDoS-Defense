
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
TRAINING_FILE = (
    ROOT / "data" / "processed" /
    "combined_window_experiment.csv"
)

CHUNK_SIZE = 200_000


def parse_timestamps(series):
    try:
        return pd.to_datetime(
            series,
            format="mixed",
            errors="coerce"
        )
    except (ValueError, TypeError):
        return pd.to_datetime(
            series,
            errors="coerce"
        )


def main():
    print("RAW TIMESTAMP PARSING AUDIT")
    print("=" * 65)

    training = pd.read_csv(TRAINING_FILE)

    training_times = set(
        pd.to_datetime(
            training["window_start"],
            errors="coerce"
        ).dropna().dt.floor("s")
    )

    raw_times = set()

    for file_path in sorted(RAW_DIR.glob("*.csv")):
        print(f"\nFILE: {file_path.name}")

        total_rows = 0
        valid_rows = 0
        invalid_rows = 0
        file_times = set()
        invalid_samples = []

        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk.columns = [
                str(c).replace("\ufeff", "").strip()
                for c in chunk.columns
            ]

            timestamps = parse_timestamps(chunk["Timestamp"])

            total_rows += len(chunk)
            valid_rows += timestamps.notna().sum()
            invalid_rows += timestamps.isna().sum()

            valid = timestamps.dropna().dt.floor("s")

            file_times.update(valid.tolist())

            raw_values = chunk.loc[
                timestamps.isna(), "Timestamp"
            ]

            for value in raw_values.head(5):
                if len(invalid_samples) < 5:
                    invalid_samples.append(str(value))

        raw_times.update(file_times)

        print("Total rows:", total_rows)
        print("Valid timestamps:", valid_rows)
        print("Invalid timestamps:", invalid_rows)
        print("Unique valid timestamps:", len(file_times))

        if file_times:
            print("First timestamp:", min(file_times))
            print("Last timestamp:", max(file_times))

        if invalid_samples:
            print("Invalid timestamp examples:")
            for value in invalid_samples:
                print(" ", value)

    extra_after_parsing = sorted(
        training_times - raw_times
    )

    print("\n" + "=" * 65)
    print("FINAL COMPARISON")
    print("=" * 65)

    print("Training unique timestamps:", len(training_times))
    print("Raw unique timestamps:", len(raw_times))
    print("Still missing from raw data:", len(extra_after_parsing))

    if extra_after_parsing:
        print("\nFirst 10 still-missing timestamps:")
        for timestamp in extra_after_parsing[:10]:
            print(timestamp)

        print("\nLast 10 still-missing timestamps:")
        for timestamp in extra_after_parsing[-10:]:
            print(timestamp)

    print("\nAUDIT COMPLETE")


if __name__ == "__main__":
    main()
