
from pathlib import Path
import hashlib
import json
import time
import warnings

import joblib
import numpy as np
import pandas as pd

from sklearn.base import clone
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


ROOT = Path(__file__).resolve().parents[1]

DATASET_PATH = ROOT / "data" / "processed" / "combined_window_experiment.csv"
MODEL_DIR = ROOT / "models"
REPORT_PATH = ROOT / "results" / "final_ensemble_comparison.json"

MODEL_NAMES = [
    "Random Forest",
    "SVC",
    "Decision Tree",
    "XGBoost",
]

MODEL_FILES = {
    "Random Forest": MODEL_DIR / "random_forest_final.joblib",
    "SVC": MODEL_DIR / "svc_final.joblib",
    "Decision Tree": MODEL_DIR / "decision_tree_final.joblib",
    "XGBoost": MODEL_DIR / "xgboost_final.joblib",
}

EXPECTED_LABELS = ["BENIGN", "ATTACK"]
RANDOM_STATE = 42


def calculate_sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def load_and_validate_dataset():
    print("\nLoading dataset...")

    if not DATASET_PATH.exists():
        raise FileNotFoundError(DATASET_PATH)

    df = pd.read_csv(DATASET_PATH)

    required = [
        "window_start",
        "label",
    ]

    for column in required:
        if column not in df.columns:
            raise ValueError(f"Missing required column: {column}")

    df["window_start"] = pd.to_datetime(
        df["window_start"],
        errors="coerce",
    )

    if df["window_start"].isna().any():
        raise ValueError("Invalid timestamps found.")

    df = df.sort_values("window_start").reset_index(drop=True)

    if df["window_start"].duplicated().any():
        raise ValueError("Duplicate timestamps found.")

    if set(df["label"].unique()) != set(EXPECTED_LABELS):
        raise ValueError("Unexpected dataset labels.")

    dataset_hash = calculate_sha256(DATASET_PATH)

    print("Dataset rows:", len(df))
    print("Dataset SHA256:", dataset_hash)

    return df, dataset_hash


def load_final_models(dataset_hash):
    print("\nLoading saved final models...")

    bundles = {}

    for name, path in MODEL_FILES.items():
        if not path.exists():
            raise FileNotFoundError(path)

        bundle = joblib.load(path)

        if not isinstance(bundle, dict):
            raise ValueError(f"{name}: invalid model bundle.")

        if bundle["dataset_sha256"] != dataset_hash:
            raise ValueError(
                f"{name}: dataset SHA256 does not match."
            )

        if name != "XGBoost":
            if bundle["target_labels"] != EXPECTED_LABELS:
                raise ValueError(
                    f"{name}: unexpected target labels."
                )

        bundles[name] = bundle

        print(f"{name}: loaded and verified.")

    feature_columns = bundles["Random Forest"]["feature_columns"]

    for name, bundle in bundles.items():
        if bundle["feature_columns"] != feature_columns:
            raise ValueError(
                f"{name}: feature columns do not match."
            )

    print("All four model bundles verified.")

    return bundles, feature_columns


def positive_class_probability(model, X):
    probabilities = model.predict_proba(X)

    classes = list(model.classes_)

    if "ATTACK" in classes:
        positive_index = classes.index("ATTACK")
    elif 1 in classes:
        positive_index = classes.index(1)
    else:
        raise ValueError(
            f"Cannot identify ATTACK class. Classes: {classes}"
        )

    return probabilities[:, positive_index]


def calculate_metrics(y_true, y_probability):
    predictions = np.where(
        y_probability >= 0.5,
        "ATTACK",
        "BENIGN",
    )

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=EXPECTED_LABELS,
    ).ravel()

    return {
        "accuracy": float(accuracy_score(y_true, predictions)),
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
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
        "classification_report": classification_report(
            y_true,
            predictions,
            labels=EXPECTED_LABELS,
            output_dict=True,
            zero_division=0,
        ),
    }


def train_validation_copies(
    bundles,
    X_fit,
    y_fit,
    X_validation,
    y_validation,
):
    print("\nTraining temporary validation models...")

    validation_probabilities = {}
    validation_metrics = {}

    for name in MODEL_NAMES:
        print(f"\nValidation model: {name}")

        temporary_model = clone(bundles[name]["model"])

        if name == "XGBoost":
            mapping = bundles[name]["label_mapping"]

            y_fit_encoded = y_fit.map(mapping)

            if y_fit_encoded.isna().any():
                raise ValueError("Invalid XGBoost training labels.")

            temporary_model.fit(
                X_fit,
                y_fit_encoded.astype(int),
            )
        else:
            temporary_model.fit(X_fit, y_fit)

        probabilities = positive_class_probability(
            temporary_model,
            X_validation,
        )

        validation_probabilities[name] = probabilities

        metrics = calculate_metrics(
            y_validation,
            probabilities,
        )

        validation_metrics[name] = metrics

        print(
            f"Validation balanced accuracy: "
            f"{metrics['balanced_accuracy'] * 100:.2f}%"
        )

        print(
            f"Validation attack F1: "
            f"{metrics['attack_f1'] * 100:.2f}%"
        )

    return validation_probabilities, validation_metrics


def main():
    if REPORT_PATH.exists():
        raise FileExistsError(
            f"Report already exists: {REPORT_PATH}\n"
            "Existing report will not be overwritten."
        )

    warnings.filterwarnings(
        "ignore",
        category=FutureWarning,
        module="sklearn",
    )

    df, dataset_hash = load_and_validate_dataset()

    bundles, feature_columns = load_final_models(dataset_hash)

    missing_features = [
        feature
        for feature in feature_columns
        if feature not in df.columns
    ]

    if missing_features:
        raise ValueError(
            f"Dataset is missing features: {missing_features}"
        )

    X = df[feature_columns].astype(float)
    y = df["label"].astype(str)

    if not np.isfinite(X.to_numpy()).all():
        raise ValueError("Non-finite feature values found.")

    if (X < 0).any().any():
        raise ValueError("Negative feature values found.")

    # Reproduce the original chronological 80/20 split.
    original_split = int(len(df) * 0.80)

    X_training = X.iloc[:original_split].reset_index(drop=True)
    y_training = y.iloc[:original_split].reset_index(drop=True)

    X_test = X.iloc[original_split:].reset_index(drop=True)
    y_test = y.iloc[original_split:].reset_index(drop=True)

    # Split the original training period into fitting and validation.
    validation_split = int(len(X_training) * 0.80)

    X_fit = X_training.iloc[:validation_split]
    y_fit = y_training.iloc[:validation_split]

    X_validation = X_training.iloc[validation_split:]
    y_validation = y_training.iloc[validation_split:]

    print("\nDATA SPLIT")
    print("=" * 60)
    print("Temporary fitting windows:", len(X_fit))
    print("Validation windows:", len(X_validation))
    print("Untouched test windows:", len(X_test))

    print("\nValidation period:")
    print(
        df.iloc[validation_split:original_split]["window_start"].min(),
        "to",
        df.iloc[validation_split:original_split]["window_start"].max(),
    )

    print("\nFinal test period:")
    print(
        df.iloc[original_split:]["window_start"].min(),
        "to",
        df.iloc[original_split:]["window_start"].max(),
    )

    # Learn weights using temporary models and validation data only.
    validation_probabilities, validation_metrics = (
        train_validation_copies(
            bundles,
            X_fit,
            y_fit,
            X_validation,
            y_validation,
        )
    )

    # Balanced accuracy determines normalized model weights.
    raw_weights = {
        name: validation_metrics[name]["balanced_accuracy"]
        for name in MODEL_NAMES
    }

    weight_total = sum(raw_weights.values())

    if weight_total <= 0:
        raise ValueError("Invalid ensemble weights.")

    weights = {
        name: raw_weights[name] / weight_total
        for name in MODEL_NAMES
    }

    print("\nVALIDATION-DERIVED WEIGHTS")
    print("=" * 60)

    for name in MODEL_NAMES:
        print(f"{name}: {weights[name]:.4f}")

    # Load the already-trained final models and evaluate on test data.
    print("\nEvaluating saved final models on untouched test data...")

    test_probabilities = {}
    individual_results = {}

    for name in MODEL_NAMES:
        model = bundles[name]["model"]

        start = time.perf_counter()

        probabilities = positive_class_probability(
            model,
            X_test,
        )

        elapsed = time.perf_counter() - start

        test_probabilities[name] = probabilities

        metrics = calculate_metrics(
            y_test,
            probabilities,
        )

        metrics["prediction_seconds"] = float(elapsed)
        metrics["latency_ms_per_window"] = float(
            elapsed / len(X_test) * 1000
        )

        individual_results[name] = metrics

    # Majority voting: each model gets one vote.
    hard_votes = np.column_stack([
        (test_probabilities[name] >= 0.5).astype(int)
        for name in MODEL_NAMES
    ])

    vote_counts = hard_votes.sum(axis=1)

    average_probability = np.column_stack([
        test_probabilities[name]
        for name in MODEL_NAMES
    ]).mean(axis=1)

    majority_probability = np.where(
        vote_counts > 2,
        1.0,
        np.where(
            vote_counts < 2,
            0.0,
            average_probability,
        ),
    )

    # Weighted soft voting using validation-derived weights.
    weighted_probability = sum(
        weights[name] * test_probabilities[name]
        for name in MODEL_NAMES
    )

    majority_result = calculate_metrics(
        y_test,
        majority_probability,
    )

    weighted_result = calculate_metrics(
        y_test,
        weighted_probability,
    )

    # Record ensemble prediction timing.
    majority_result["prediction_seconds"] = None
    majority_result["latency_ms_per_window"] = None

    weighted_result["prediction_seconds"] = None
    weighted_result["latency_ms_per_window"] = None

    ensemble_results = {
        "Majority Voting": majority_result,
        "Weighted Soft Voting": weighted_result,
    }

    print("\nFINAL TEST RESULTS")
    print("=" * 75)

    print(
        f"{'MODEL':<24}"
        f"{'ACCURACY':>11}"
        f"{'PRECISION':>12}"
        f"{'RECALL':>11}"
        f"{'F1':>10}"
        f"{'FP':>8}"
        f"{'FN':>8}"
    )

    all_results = {
        **individual_results,
        **ensemble_results,
    }

    for name, metrics in all_results.items():
        print(
            f"{name:<24}"
            f"{metrics['accuracy'] * 100:>10.2f}%"
            f"{metrics['attack_precision'] * 100:>11.2f}%"
            f"{metrics['attack_recall'] * 100:>10.2f}%"
            f"{metrics['attack_f1'] * 100:>9.2f}%"
            f"{metrics['false_positives']:>8}"
            f"{metrics['false_negatives']:>8}"
        )

    print("\nENSEMBLE CONFUSION MATRICES")

    for name, metrics in ensemble_results.items():
        print(f"\n{name}")
        print(metrics["confusion_matrix"])

    report = {
        "project": "DDoS Protection System",
        "dataset_sha256": dataset_hash,
        "dataset": str(DATASET_PATH),
        "method": {
            "original_split": "Chronological 80/20",
            "validation_split": (
                "Chronological 80/20 inside original training period"
            ),
            "ensemble_weight_method": (
                "Normalized validation balanced accuracy"
            ),
            "decision_threshold": 0.5,
            "test_set_used_for_weight_selection": False,
        },
        "window_counts": {
            "temporary_fit": len(X_fit),
            "validation": len(X_validation),
            "final_test": len(X_test),
        },
        "validation_metrics": validation_metrics,
        "ensemble_weights": weights,
        "individual_test_results": individual_results,
        "ensemble_test_results": ensemble_results,
        "notes": [
            "Temporary validation models were fitted only on the "
            "earlier portion of the original training period.",
            "Saved final models were evaluated on the original "
            "untouched chronological test period.",
            "Majority voting uses four hard predictions; a 2-2 tie "
            "is resolved using the average probability.",
            "Weighted soft voting uses validation balanced accuracy "
            "to calculate normalized model weights.",
            "These results do not establish generalization across "
            "independent datasets or attack captures.",
        ],
    }

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with open(REPORT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n" + "=" * 75)
    print("ENSEMBLE TESTING COMPLETED")
    print("=" * 75)

    print("Report saved:", REPORT_PATH)
    print("Existing models were not modified.")
    print("Original dataset was not modified.")


if __name__ == "__main__":
    main()
