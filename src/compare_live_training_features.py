
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATASET_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "combined_window_experiment.csv"
)

FEATURES = [
    "flow_count",
    "flow_duration_mean",
    "total_fwd_packets_sum",
    "total_backward_packets_sum",
    "flow_packets_per_second_mean",
    "flow_bytes_per_second_mean",
    "packet_length_mean",
    "syn_flag_count_sum",
    "ack_flag_count_sum",
    "rst_flag_count_sum",
]

LIVE_WINDOWS = [
    [1, 339.0312194824219, 3, 2, 14747.904360056258, 185823.59493670886, 17.0, 0, 5, 0],
    [1, 897526.9794464111, 8, 5, 14.484244259730573, 7722.330535707123, 503.07142857142856, 0, 13, 0],
    [5, 2633140.1348114014, 37, 35, 28.928851390314975, 2949.3420709724383, 183.27350490196076, 4, 66, 0],
    [3, 110727.071762762, 41, 64, 390.46822672682106, 114210.0019477097, 327.437908496732, 2, 100, 0],
    [1, 40037116.050720215, 10, 7, 0.42460600754719424, 12.688226578469099, 29.555555555555557, 0, 17, 0],
    [1, 26209156.99005127, 13, 19, 1.220947320516523, 112.97578175154453, 89.75757575757575, 0, 32, 0],
    [1, 20033082.962036133, 8, 6, 0.6988440085098645, 22.76234770574987, 32.0, 0, 14, 0],
    [1, 24592494.010925293, 7, 7, 0.5692793904424845, 22.852501244905447, 42.13333333333333, 0, 14, 0],
    [1, 20116031.885147095, 8, 6, 0.6959623090643966, 22.66848663809749, 32.0, 0, 14, 0],
    [3, 6250181.992848714, 27, 21, 97.38715659478656, 4942.302127534982, 185.8296296296296, 0, 44, 0],
    [1, 86709.02252197266, 1, 1, 23.065650399797626, 11.532825199898813, 0.6666666666666666, 0, 2, 0],
    [2, 265067.458152771, 2, 2, 7.549203278755368, 3.774601639377684, 0.6666666666666666, 0, 4, 0],
    [1, 15377.998352050781, 1, 1, 130.05593798449613, 65.02796899224806, 0.6666666666666666, 0, 2, 0],
]


def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Training dataset not found: {DATASET_PATH}"
        )

    print("Loading training dataset...")

    dataset = pd.read_csv(DATASET_PATH)

    # Normalize column names for case-insensitive matching.
    dataset.columns = [
        str(column).strip() for column in dataset.columns
    ]

    label_column = next(
        (
            column
            for column in dataset.columns
            if column.lower() == "label"
        ),
        None,
    )

    if label_column is None:
        print("\nAvailable dataset columns:")
        print(dataset.columns.tolist())
        raise ValueError(
            "Could not find a label column in the training dataset."
        )

    dataset = dataset.rename(columns={label_column: "Label"})

    required = FEATURES + ["Label"]

    missing = [
        column for column in required
        if column not in dataset.columns
    ]

    if missing:
        raise ValueError(
            f"Missing dataset columns: {missing}"
        )

    for column in FEATURES:
        dataset[column] = pd.to_numeric(
            dataset[column],
            errors="coerce",
        )

    dataset["Label"] = (
        dataset["Label"]
        .astype(str)
        .str.strip()
        .str.upper()
    )

    dataset = dataset.dropna(subset=FEATURES + ["Label"])

    print("\n========== DATASET CLASS COUNTS ==========")
    print(dataset["Label"].value_counts().to_string())

    classes = {
        label: dataset[dataset["Label"] == label]
        for label in ["BENIGN", "ATTACK"]
    }

    for label, class_data in classes.items():
        if class_data.empty:
            raise ValueError(
                f"No rows found for class: {label}"
            )

    print("\n========== CLASS-WISE FEATURE MEDIANS ==========")

    medians = pd.DataFrame({
        label: class_data[FEATURES].median()
        for label, class_data in classes.items()
    })

    print(medians.to_string())

    live = pd.DataFrame(
        LIVE_WINDOWS,
        columns=FEATURES,
    )

    print("\n========== LIVE WINDOWS: CLASS COMPARISON ==========")

    for index, live_row in live.iterrows():
        print(f"\nLIVE WINDOW {index + 1}")

        class_scores = {}

        for label, class_data in classes.items():
            inside_count = 0

            for feature in FEATURES:
                low = class_data[feature].quantile(0.01)
                high = class_data[feature].quantile(0.99)

                if low <= live_row[feature] <= high:
                    inside_count += 1

            class_scores[label] = inside_count

        print(
            "Features inside BENIGN 1%-99% ranges:",
            f"{class_scores['BENIGN']}/{len(FEATURES)}",
        )

        print(
            "Features inside ATTACK 1%-99% ranges:",
            f"{class_scores['ATTACK']}/{len(FEATURES)}",
        )

        print("\nFeature details:")

        for feature in FEATURES:
            value = live_row[feature]

            benign = classes["BENIGN"][feature]
            attack = classes["ATTACK"][feature]

            benign_pct = benign.le(value).mean() * 100
            attack_pct = attack.le(value).mean() * 100

            benign_low = benign.quantile(0.01)
            benign_high = benign.quantile(0.99)

            attack_low = attack.quantile(0.01)
            attack_high = attack.quantile(0.99)

            print(
                f"{feature:38} "
                f"Live={value:14.4f} | "
                f"BENIGN percentile={benign_pct:6.2f}% | "
                f"ATTACK percentile={attack_pct:6.2f}%"
            )

            print(
                f"{'':38} "
                f"BENIGN range=[{benign_low:.4f}, {benign_high:.4f}] | "
                f"ATTACK range=[{attack_low:.4f}, {attack_high:.4f}]"
            )

    print("\n========== DIAGNOSTIC COMPLETE ==========")
    print("No datasets or trained models were modified.")


if __name__ == "__main__":
    main()
