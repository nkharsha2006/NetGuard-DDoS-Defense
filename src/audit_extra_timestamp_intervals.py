
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

RAW_DIR = ROOT / "data" / "raw"
TRAINING_FILE = (
    ROOT / "data" / "processed" /
    "combined_window_experiment.csv"
)

CHUNK_SIZE = 200_000


def main():
    print("EXTRA TIMESTAMP INTERVAL AUDIT")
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
        print("Reading:", file_path.name)

        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk.columns = [
                str(c).replace("\ufeff", "").strip()
                for c in chunk.columns
            ]

            timestamps = pd.to_datetime(
                chunk["Timestamp"],
                format="mixed",
                errors="coerce"
            ).dropna().dt.floor("s")

            raw_times.update(timestamps.tolist())

    extra = sorted(training_times - raw_times)

    print("\nTOTALS")
    print("=" * 65)
    print("Training timestamps:", len(training_times))
    print("Raw timestamps:", len(raw_times))
    print("Extra timestamps:", len(extra))

    if not extra:
        print("No extra timestamps.")
        return

    print("\nEXACT CONSECUTIVE MISSING INTERVALS")
    print("=" * 65)

    start = extra[0]
    previous = extra[0]
    count = 1
    intervals = []

    for timestamp in extra[1:]:
        if timestamp - previous == pd.Timedelta(seconds=1):
            count += 1
        else:
            intervals.append((start, previous, count))
            start = timestamp
            count = 1

        previous = timestamp

    intervals.append((start, previous, count))

    for index, (first, last, total) in enumerate(intervals, 1):
        print(
            f"{index}. {first} --> {last} "
            f"| Seconds: {total}"
        )

    print("\nMISSING TIMESTAMPS BY MINUTE")
    print("=" * 65)

    extra_series = pd.Series(extra)

    print(
        extra_series.groupby(
            extra_series.dt.floor("min")
        ).size().to_string()
    )

    print("\nRAW TIMESTAMP MEMBERSHIP CHECK")
    print("=" * 65)

    samples = [
        "2018-12-01 12:23:13",
        "2018-12-01 12:23:14",
        "2018-12-01 12:36:56",
        "2018-12-01 12:36:57",
        "2018-12-01 13:04:45",
        "2018-12-01 13:04:46",
        "2018-12-01 13:34:26",
        "2018-12-01 13:34:27",
    ]

    for value in samples:
        timestamp = pd.Timestamp(value)

        print(
            timestamp,
            "| In raw:", timestamp in raw_times,
            "| In training:", timestamp in training_times,
            "| Extra:", timestamp in extra
        )

    print("\nAUDIT COMPLETE")


if __name__ == "__main__":
    main()

