from pathlib import Path
import json
import sys

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
)

ROOT = Path(__file__).resolve().parents[1]

SSDP_FILE = Path(
    r"C:\Users\nkhar\OneDrive\Documents\class\sem 5\clg_project"
    r"\research papers\Review-0\data sets\CSV-01-12\01-12"
    r"\DrDoS_SSDP.csv"
)

TRAIN_FILE = ROOT / "data" / "processed" / "combined_window_experiment.csv"

RF_MODEL_FILE = ROOT / "models" / "random_forest_window.joblib"
SVC_MODEL_FILE = ROOT / "models" / "svc_window.joblib"

OUTPUT_FILE = ROOT / "data" / "processed" / "ssdp_unseen_evaluation.csv"
RESULT_FILE = ROOT / "results" / "ssdp_unseen_evaluation_results.json"

CHUNK_SIZE = 200_000

NUMERIC_COLUMNS = {
    "Flow Duration": "flow_duration_mean",
    "Total Fwd Packets": "total_fwd_packets_sum",
    "Total Backward Packets": "total_backward_packets_sum",
    "Flow Packets/s": "flow_packets_per_second_mean",
    "Flow Bytes/s": "flow_bytes_per_second_mean",
    "Packet Length Mean": "packet_length_mean",
    "SYN Flag Count": "syn_flag_count_sum",
    "ACK Flag Count": "ack_flag_count_sum",
    "RST Flag Count": "rst_flag_count_sum",
}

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

SUM_COLUMNS = {
    "Total Fwd Packets",
    "Total Backward Packets",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
}


def log1p_nonnegative(X):
    return np.log1p(np.maximum(X, 0))


sys.modules["__main__"].log1p_nonnegative = log1p_nonnegative


def find_column(columns, expected):
    for column in columns:
        cleaned = str(column).strip().lstrip("\ufeff")
        if cleaned == expected:
            return column
    return None


def load_model_bundle(path, expected_features):
    if not path.exists():
        raise FileNotFoundError(f"Model not found: {path}")

    bundle = joblib.load(path)

    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError(f"Unexpected model bundle format: {path}")

    model_features = bundle.get("feature_columns")

    if model_features != expected_features:
        raise ValueError(
            f"Feature mismatch in {path.name}\n"
            f"Expected: {expected_features}\n"
            f"Found: {model_features}"
        )

    return bundle["model"]


def build_ssdp_windows():
    if not SSDP_FILE.exists():
        raise FileNotFoundError(f"SSDP file not found: {SSDP_FILE}")

    header = pd.read_csv(
        SSDP_FILE,
        nrows=0,
        encoding="utf-8-sig",
    )

    required = ["Timestamp", "Label", *NUMERIC_COLUMNS.keys()]
    original_names = {}

    for expected in required:
        actual = find_column(header.columns, expected)

        if actual is None:
            raise ValueError(
                f"Required SSDP column missing: {expected}"
            )

        original_names[expected] = actual

    windows = {}
    total_rows = 0
    invalid_rows = 0

    for chunk_number, chunk in enumerate(
        pd.read_csv(
            SSDP_FILE,
            usecols=list(original_names.values()),
            chunksize=CHUNK_SIZE,
            low_memory=False,
            encoding="utf-8-sig",
        ),
        start=1,
    ):
        chunk = chunk.rename(
            columns={
                actual: expected
                for expected, actual in original_names.items()
            }
        )

        total_rows += len(chunk)

        chunk["Timestamp"] = pd.to_datetime(
            chunk["Timestamp"],
            errors="coerce",
        )

        chunk["Label"] = (
            chunk["Label"].astype(str).str.strip().str.upper()
        )

        for column in NUMERIC_COLUMNS:
            chunk[column] = pd.to_numeric(
                chunk[column],
                errors="coerce",
            )

        source_columns = list(NUMERIC_COLUMNS.keys())

        chunk[source_columns] = chunk[source_columns].replace(
            [np.inf, -np.inf],
            np.nan,
        )

        valid = (
            chunk["Timestamp"].notna()
            & chunk["Label"].ne("")
            & chunk[source_columns].notna().all(axis=1)
        )

        invalid_rows += int((~valid).sum())
        chunk = chunk.loc[valid].copy()

        if chunk.empty:
            print(f"Processed chunk {chunk_number}: no valid rows")
            continue

        chunk["window_start"] = chunk["Timestamp"].dt.floor("s")

        chunk["class_label"] = np.where(
            chunk["Label"].eq("BENIGN"),
            "BENIGN",
            "ATTACK",
        )

        for timestamp, group in chunk.groupby(
            "window_start",
            sort=False,
        ):
            if timestamp not in windows:
                windows[timestamp] = {
                    "flow_count": 0,
                    "benign_flow_count": 0,
                    "attack_flow_count": 0,
                    "sums": {
                        column: 0.0
                        for column in NUMERIC_COLUMNS
                    },
                }

            entry = windows[timestamp]

            entry["flow_count"] += len(group)

            entry["benign_flow_count"] += int(
                group["class_label"].eq("BENIGN").sum()
            )

            entry["attack_flow_count"] += int(
                group["class_label"].eq("ATTACK").sum()
            )

            for column in NUMERIC_COLUMNS:
                entry["sums"][column] += float(
                    group[column].sum()
                )

        print(
            f"Processed chunk {chunk_number}: "
            f"{total_rows:,} rows scanned, "
            f"{len(windows):,} windows collected"
        )

    records = []

    for timestamp in sorted(windows):
        entry = windows[timestamp]
        count = entry["flow_count"]

        record = {
            "window_start": timestamp,
            "flow_count": count,
            "benign_flow_count": entry["benign_flow_count"],
            "attack_flow_count": entry["attack_flow_count"],
            "label": (
                "ATTACK"
                if entry["attack_flow_count"] > 0
                else "BENIGN"
            ),
        }

        for source_column, output_column in NUMERIC_COLUMNS.items():
            value = entry["sums"][source_column]

            if source_column in SUM_COLUMNS:
                record[output_column] = value
            else:
                record[output_column] = value / count

        records.append(record)

    result = pd.DataFrame(records)

    if result.empty:
        raise ValueError("No valid SSDP windows were produced.")

    result = result.replace([np.inf, -np.inf], np.nan)
    result = result.dropna().sort_values("window_start")

    print("\nSSDP aggregation summary")
    print("Rows scanned:", f"{total_rows:,}")
    print("Invalid rows:", f"{invalid_rows:,}")
    print("SSDP windows:", f"{len(result):,}")
    print("Labels:")
    print(result["label"].value_counts().to_string())

    return result


def main():
    if OUTPUT_FILE.exists() or RESULT_FILE.exists():
        raise FileExistsError(
            "An evaluation output already exists. "
            "Inspect it before deciding whether to overwrite."
        )

    for path in [TRAIN_FILE, RF_MODEL_FILE, SVC_MODEL_FILE]:
        if not path.exists():
            raise FileNotFoundError(f"Required file missing: {path}")

    print("Loading existing training timestamps...")

    training_timestamps = pd.to_datetime(
        pd.read_csv(
            TRAIN_FILE,
            usecols=["window_start"],
        )["window_start"],
        errors="coerce",
    )

    training_timestamps = set(training_timestamps.dropna())

    print(
        "Current training CSV timestamps:",
        f"{len(training_timestamps):,}",
    )

    print("\nBuilding SSDP one-second windows...")
    dataset = build_ssdp_windows()

    overlap = dataset["window_start"].isin(training_timestamps)

    overlap_count = int(overlap.sum())

    print("\nTimestamp overlap with current training CSV:", overlap_count)

    dataset = dataset.loc[~overlap].copy()

    if dataset.empty:
        raise ValueError(
            "No SSDP windows remain after timestamp overlap exclusion."
        )

    print("Evaluation windows after exclusion:", f"{len(dataset):,}")

    X = dataset[FEATURES].copy()
    y = dataset["label"].copy()

    if y.nunique() < 2:
        raise ValueError(
            "SSDP evaluation requires both BENIGN and ATTACK windows. "
            f"Found: {y.value_counts().to_dict()}"
        )

    print("\nLoading existing Random Forest...")
    rf_model = load_model_bundle(RF_MODEL_FILE, FEATURES)

    print("Loading existing SVC...")
    svc_model = load_model_bundle(SVC_MODEL_FILE, FEATURES)

    results = {
        "evaluation_source": SSDP_FILE.name,
        "training_dataset": str(TRAIN_FILE),
        "evaluation_windows": len(dataset),
        "excluded_current_timestamp_overlaps": overlap_count,
        "evaluation_label_counts": {
            str(k): int(v)
            for k, v in y.value_counts().items()
        },
        "models": {},
        "historical_training_independence": (
            "Not fully verified: historical training used 19,031 "
            "windows, while the current CSV has 16,810. "
            "The exact historical training timestamps are unavailable."
        ),
    }

    for model_name, model in [
        ("Random Forest", rf_model),
        ("SVC", svc_model),
    ]:
        print(f"\n========== {model_name} ==========")

        predictions = model.predict(X)

        report = classification_report(
            y,
            predictions,
            labels=["BENIGN", "ATTACK"],
            output_dict=True,
            zero_division=0,
        )

        matrix = confusion_matrix(
            y,
            predictions,
            labels=["BENIGN", "ATTACK"],
        )

        accuracy = accuracy_score(y, predictions)
        balanced = balanced_accuracy_score(y, predictions)

        print(f"Accuracy: {accuracy:.4f}")
        print(f"Balanced accuracy: {balanced:.4f}")

        print("\nClassification report:")
        print(
            classification_report(
                y,
                predictions,
                labels=["BENIGN", "ATTACK"],
                zero_division=0,
            )
        )

        print("Confusion matrix (rows=true, columns=predicted):")
        print(matrix)

        results["models"][model_name] = {
            "accuracy": float(accuracy),
            "balanced_accuracy": float(balanced),
            "classification_report": report,
            "confusion_matrix_labels": ["BENIGN", "ATTACK"],
            "confusion_matrix": matrix.tolist(),
        }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)

    dataset.to_csv(OUTPUT_FILE, index=False)

    with RESULT_FILE.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print("\n========== EVALUATION COMPLETE ==========")
    print("Evaluation dataset:", OUTPUT_FILE)
    print("Evaluation results:", RESULT_FILE)
    print("Existing models were loaded, not retrained.")


if __name__ == "__main__":
    main()
