from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
TRAINING_FILE = (
    ROOT / "data" / "processed" / "combined_window_experiment.csv"
)

CHUNK_SIZE = 200_000


def normalize_columns(df):
    df.columns = [
        str(column).replace("\ufeff", "").strip()
        for column in df.columns
    ]
    return df


def main():
    print("TRAINING VS RAW TIMESTAMP AUDIT")
    print("=" * 60)

    training = pd.read_csv(TRAINING_FILE)

    training["window_start"] = pd.to_datetime(
        training["window_start"],
        errors="coerce"
    )

    training_timestamps = set(
        training["window_start"].dropna().dt.floor("s")
    )

    print("Training CSV rows:", len(training))
    print("Training unique timestamps:", len(training_timestamps))

    raw_timestamps = set()

    files = sorted(RAW_DIR.glob("*.csv"))

    for index, file_path in enumerate(files, start=1):
        print(f"\n[{index}/{len(files)}] {file_path.name}")

        file_timestamps = set()
        scanned = 0
        valid = 0

        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk = normalize_columns(chunk)

            if "Timestamp" not in chunk.columns:
                raise ValueError(
                    f"Timestamp column missing in {file_path.name}"
                )

            scanned += len(chunk)

            timestamps = pd.to_datetime(
                chunk["Timestamp"],
                errors="coerce"
            )

            timestamps = timestamps.dropna().dt.floor("s")

            valid += len(timestamps)
            file_timestamps.update(timestamps.tolist())

        raw_timestamps.update(file_timestamps)

        print("Rows scanned:", scanned)
        print("Valid timestamps:", valid)
        print("Unique timestamps:", len(file_timestamps))

    print("\n" + "=" * 60)
    print("FINAL COMPARISON")
    print("=" * 60)

    training_only = training_timestamps - raw_timestamps
    raw_only = raw_timestamps - training_timestamps
    common = training_timestamps & raw_timestamps

    print("Raw unique timestamps:", len(raw_timestamps))
    print("Training unique timestamps:", len(training_timestamps))
    print("Common timestamps:", len(common))
    print("Training-only timestamps:", len(training_only))
    print("Raw-only timestamps:", len(raw_only))

    print("\nFirst 10 training-only timestamps:")
    for timestamp in sorted(training_only)[:10]:
        print(timestamp)

    print("\nFirst 10 raw-only timestamps:")
    for timestamp in sorted(raw_only)[:10]:
        print(timestamp)


if __name__ == "__main__":
    main()
