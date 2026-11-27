
from pathlib import Path
import hashlib
import time
import json

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)


ROOT = Path(__file__).resolve().parents[1]

DATASET_PATH = (
    ROOT / "data" / "processed" / "combined_window_experiment.csv"
)

REPORT_PATH = (
    ROOT / "results" / "prediction_consistency_audit.json"
)

MODEL_PATHS = {
    "Random Forest": ROOT / "models" / "random_forest_final.joblib",
    "SVC": ROOT / "models" / "svc_final.joblib",
    "Decision Tree": ROOT / "models" / "decision_tree_final.joblib",
    "XGBoost": ROOT / "models" / "xgboost_final.joblib",
}

LABELS = ["BENIGN", "ATTACK"]
REPEATS = 300


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def calculate_metrics(y_true, predictions):
    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=LABELS,
    ).ravel()

    return {
        "accuracy": float(
            accuracy_score(y_true, predictions)
        ),
        "balanced_accuracy": float(
            balanced_accuracy_score(y_true, predictions)
        ),
        "attack_precision": float(
            precision_score(
                y_true,
                predictions,
                pos_label="ATTACK",
                zero_division=0,
            )
        ),
        "attack_recall": float(
            recall_score(
                y_true,
                predictions,
                pos_label="ATTACK",
                zero_division=0,
            )
        ),
        "attack_f1": float(
            f1_score(
                y_true,
                predictions,
                pos_label="ATTACK",
                zero_division=0,
            )
        ),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
    }


def normalize_predictions(model_predictions, name, bundle):
    predictions = np.asarray(model_predictions)

    if name == "XGBoost":
        mapping = bundle["label_mapping"]
        reverse_mapping = {
            value: key
            for key, value in mapping.items()
        }

        return np.asarray([
            reverse_mapping.get(int(value), "UNKNOWN")
            for value in predictions
        ])

    return predictions.astype(str)


def get_attack_probabilities(model, X):
    probabilities = model.predict_proba(X)
    classes = list(model.classes_)

    if "ATTACK" in classes:
        attack_index = classes.index("ATTACK")
    elif 1 in classes:
        attack_index = classes.index(1)
    else:
        raise ValueError(
            f"Cannot locate ATTACK class: {classes}"
        )

    return probabilities[:, attack_index]


def measure_single_window_latency(model, sample, name):
    # Warm-up calls are excluded from timing.
    model.predict(sample)
    model.predict_proba(sample)

    predict_times = []
    probability_times = []

    for _ in range(REPEATS):
        start = time.perf_counter()
        model.predict(sample)
        predict_times.append(
            (time.perf_counter() - start) * 1000
        )

        start = time.perf_counter()
        model.predict_proba(sample)
        probability_times.append(
            (time.perf_counter() - start) * 1000
        )

    return {
        "repetitions": REPEATS,
        "predict_median_ms": float(
            np.median(predict_times)
        ),
        "predict_p95_ms": float(
            np.percentile(predict_times, 95)
        ),
        "predict_proba_median_ms": float(
            np.median(probability_times)
        ),
        "predict_proba_p95_ms": float(
            np.percentile(probability_times, 95)
        ),
    }


def main():
    if REPORT_PATH.exists():
        raise FileExistsError(
            f"Report already exists: {REPORT_PATH}"
        )

    print("\nPREDICTION CONSISTENCY AUDIT")
    print("=" * 70)

    dataset_hash = sha256_file(DATASET_PATH)

    print("Dataset SHA256:", dataset_hash)

    df = pd.read_csv(DATASET_PATH)

    df["window_start"] = pd.to_datetime(
        df["window_start"],
        errors="raise",
    )

    df = df.sort_values(
        "window_start"
    ).reset_index(drop=True)

    split_index = int(len(df) * 0.80)

    test_df = df.iloc[split_index:].copy()

    y_test = test_df["label"].astype(str).to_numpy()

    print("Total windows:", len(df))
    print("Test windows:", len(test_df))

    results = {}

    for name, path in MODEL_PATHS.items():
        print("\n" + "=" * 70)
        print("MODEL:", name)
        print("=" * 70)

        if not path.exists():
            raise FileNotFoundError(path)

        bundle = joblib.load(path)

        if bundle["dataset_sha256"] != dataset_hash:
            raise ValueError(
                f"{name}: dataset hash mismatch."
            )

        feature_columns = bundle["feature_columns"]

        X_test = test_df[feature_columns].astype(float)

        model = bundle["model"]

        # Direct model predictions.
        start = time.perf_counter()
        raw_predictions = model.predict(X_test)
        direct_batch_seconds = time.perf_counter() - start

        direct_predictions = normalize_predictions(
            raw_predictions,
            name,
            bundle,
        )

        direct_metrics = calculate_metrics(
            y_test,
            direct_predictions,
        )

        # Probability predictions using threshold 0.5.
        start = time.perf_counter()
        attack_probabilities = get_attack_probabilities(
            model,
            X_test,
        )
        probability_batch_seconds = (
            time.perf_counter() - start
        )

        probability_predictions = np.where(
            attack_probabilities >= 0.5,
            "ATTACK",
            "BENIGN",
        )

        probability_metrics = calculate_metrics(
            y_test,
            probability_predictions,
        )

        # Check how often the two methods disagree.
        disagreements = int(
            np.sum(
                direct_predictions != probability_predictions
            )
        )

        latency = measure_single_window_latency(
            model,
            X_test.iloc[[0]],
            name,
        )

        results[name] = {
            "direct_prediction": {
                **direct_metrics,
                "batch_prediction_seconds": float(
                    direct_batch_seconds
                ),
                "batch_latency_ms_per_window": float(
                    direct_batch_seconds / len(X_test) * 1000
                ),
            },
            "probability_threshold_0_5": {
                **probability_metrics,
                "batch_prediction_seconds": float(
                    probability_batch_seconds
                ),
                "batch_latency_ms_per_window": float(
                    probability_batch_seconds / len(X_test) * 1000
                ),
            },
            "prediction_disagreements": disagreements,
            "single_window_latency": latency,
        }

        print("\nDIRECT PREDICTION")
        print(
            f"Accuracy: "
            f"{direct_metrics['accuracy'] * 100:.2f}%"
        )
        print(
            f"Precision: "
            f"{direct_metrics['attack_precision'] * 100:.2f}%"
        )
        print(
            f"Recall: "
            f"{direct_metrics['attack_recall'] * 100:.2f}%"
        )
        print(
            f"F1: "
            f"{direct_metrics['attack_f1'] * 100:.2f}%"
        )

        print("\nPROBABILITY THRESHOLD 0.5")
        print(
            f"Accuracy: "
            f"{probability_metrics['accuracy'] * 100:.2f}%"
        )
        print(
            f"Precision: "
            f"{probability_metrics['attack_precision'] * 100:.2f}%"
        )
        print(
            f"Recall: "
            f"{probability_metrics['attack_recall'] * 100:.2f}%"
        )
        print(
            f"F1: "
            f"{probability_metrics['attack_f1'] * 100:.2f}%"
        )

        print(
            "\nPrediction disagreements:",
            disagreements,
        )

        print("\nSINGLE-WINDOW LATENCY")
        print(
            "Direct predict median:",
            round(latency["predict_median_ms"], 6),
            "ms",
        )
        print(
            "Probability median:",
            round(
                latency["predict_proba_median_ms"],
                6,
            ),
            "ms",
        )

    report = {
        "project": "DDoS Protection System",
        "dataset_sha256": dataset_hash,
        "test_windows": len(test_df),
        "latency_repetitions": REPEATS,
        "models": results,
        "notes": [
            "Direct predictions use each estimator's predict method.",
            "Probability predictions use predict_proba with threshold 0.5.",
            "Single-window timings use repeated calls on one test window.",
            "Batch timings are measured separately.",
            "No saved models or datasets were modified.",
        ],
    }

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with open(
        REPORT_PATH,
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(report, file, indent=4)

    print("\n" + "=" * 70)
    print("PREDICTION CONSISTENCY AUDIT COMPLETED")
    print("=" * 70)
    print("Report:", REPORT_PATH)
    print("Saved models were not modified.")
    print("Original dataset was not modified.")


if __name__ == "__main__":
    main()
