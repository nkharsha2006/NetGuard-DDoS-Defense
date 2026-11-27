
from pathlib import Path
import hashlib
import json

import joblib
import numpy as np
import pandas as pd

from sklearn.base import clone
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)


ROOT = Path(__file__).resolve().parents[1]

DATASET = ROOT / "data" / "processed" / "combined_window_experiment.csv"
RESULT = ROOT / "results" / "threshold_optimization.json"

MODEL_FILES = {
    "Random Forest": ROOT / "models" / "random_forest_final.joblib",
    "SVC": ROOT / "models" / "svc_final.joblib",
    "Decision Tree": ROOT / "models" / "decision_tree_final.joblib",
    "XGBoost": ROOT / "models" / "xgboost_final.joblib",
}

NAMES = list(MODEL_FILES)
LABELS = ["BENIGN", "ATTACK"]
PRECISION_TARGET = 0.95
THRESHOLDS = np.round(np.arange(0.05, 0.951, 0.01), 2)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def attack_probability(model, X):
    probabilities = model.predict_proba(X)
    classes = list(model.classes_)

    if "ATTACK" in classes:
        index = classes.index("ATTACK")
    elif 1 in classes:
        index = classes.index(1)
    else:
        raise ValueError(f"Cannot identify ATTACK class: {classes}")

    return probabilities[:, index]


def metrics(y_true, probabilities, threshold):
    predictions = np.where(
        probabilities >= threshold, "ATTACK", "BENIGN"
    )

    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=LABELS
    ).ravel()

    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, predictions)),
        "balanced_accuracy": float(
            balanced_accuracy_score(y_true, predictions)
        ),
        "precision": float(
            precision_score(
                y_true, predictions, pos_label="ATTACK",
                zero_division=0
            )
        ),
        "recall": float(
            recall_score(
                y_true, predictions, pos_label="ATTACK",
                zero_division=0
            )
        ),
        "f1": float(
            f1_score(
                y_true, predictions, pos_label="ATTACK",
                zero_division=0
            )
        ),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
    }


def choose_thresholds(y_true, probabilities):
    candidates = [
        metrics(y_true, probabilities, t)
        for t in THRESHOLDS
    ]

    # Highest F1; on ties prefer higher precision.
    best_f1 = max(
        candidates,
        key=lambda m: (m["f1"], m["precision"])
    )

    # Among thresholds meeting the precision target,
    # select the one with the highest recall.
    eligible = [
        m for m in candidates
        if m["precision"] >= PRECISION_TARGET
    ]

    best_constrained = None

    if eligible:
        best_constrained = max(
            eligible,
            key=lambda m: (
                m["recall"],
                m["f1"],
                m["precision"],
            )
        )

    return {
        "best_f1": best_f1,
        "best_recall_at_precision_target": best_constrained,
    }


def main():
    if RESULT.exists():
        raise FileExistsError(
            f"Report already exists: {RESULT}. "
            "It will not be overwritten."
        )

    dataset_hash = sha256_file(DATASET)

    df = pd.read_csv(DATASET)
    df["window_start"] = pd.to_datetime(
        df["window_start"], errors="raise"
    )
    df = df.sort_values("window_start").reset_index(drop=True)

    if df["window_start"].duplicated().any():
        raise ValueError("Duplicate timestamps detected.")

    if set(df["label"].unique()) != set(LABELS):
        raise ValueError("Unexpected labels detected.")

    split = int(len(df) * 0.80)
    training = df.iloc[:split].reset_index(drop=True)
    test = df.iloc[split:].reset_index(drop=True)

    validation_split = int(len(training) * 0.80)

    fit = training.iloc[:validation_split]
    validation = training.iloc[validation_split:]

    y_fit = fit["label"].astype(str).to_numpy()
    y_validation = validation["label"].astype(str).to_numpy()
    y_test = test["label"].astype(str).to_numpy()

    bundles = {}
    feature_columns = None

    for name, path in MODEL_FILES.items():
        bundle = joblib.load(path)

        if bundle["dataset_sha256"] != dataset_hash:
            raise ValueError(f"{name}: dataset hash mismatch.")

        if feature_columns is None:
            feature_columns = bundle["feature_columns"]
        elif bundle["feature_columns"] != feature_columns:
            raise ValueError(f"{name}: feature mismatch.")

        bundles[name] = bundle

    X_fit = fit[feature_columns].astype(float)
    X_validation = validation[feature_columns].astype(float)
    X_test = test[feature_columns].astype(float)

    if not np.isfinite(X_fit.to_numpy()).all():
        raise ValueError("Invalid fitting features.")

    if not np.isfinite(X_validation.to_numpy()).all():
        raise ValueError("Invalid validation features.")

    if not np.isfinite(X_test.to_numpy()).all():
        raise ValueError("Invalid test features.")

    print("\nCHRONOLOGICAL DATA SPLIT")
    print("=" * 65)
    print("Temporary fitting windows:", len(fit))
    print("Validation windows:", len(validation))
    print("Untouched test windows:", len(test))
    print("Dataset SHA256:", dataset_hash)

    validation_probabilities = {}
    validation_metrics = {}

    # Fit temporary copies on the earlier training segment.
    for name in NAMES:
        print(f"\nTraining temporary model: {name}")

        model = clone(bundles[name]["model"])

        if name == "XGBoost":
            mapping = bundles[name]["label_mapping"]
            encoded = pd.Series(y_fit).map(mapping)

            if encoded.isna().any():
                raise ValueError("Invalid XGBoost label mapping.")

            model.fit(X_fit, encoded.astype(int))
        else:
            model.fit(X_fit, y_fit)

        probabilities = attack_probability(
            model, X_validation
        )

        validation_probabilities[name] = probabilities

        validation_metrics[name] = metrics(
            y_validation, probabilities, 0.5
        )

        print(
            f"Validation F1 at 0.5: "
            f"{validation_metrics[name]['f1'] * 100:.2f}%"
        )

    # Calculate ensemble weights from validation balanced accuracy.
    raw_weights = {
        name: validation_metrics[name]["balanced_accuracy"]
        for name in NAMES
    }

    total_weight = sum(raw_weights.values())

    weights = {
        name: raw_weights[name] / total_weight
        for name in NAMES
    }

    validation_ensemble = sum(
        weights[name] * validation_probabilities[name]
        for name in NAMES
    )

    validation_probabilities["Weighted Soft Voting"] = (
        validation_ensemble
    )

    print("\nVALIDATION-DERIVED ENSEMBLE WEIGHTS")
    for name, weight in weights.items():
        print(f"{name}: {weight:.4f}")

    # Select thresholds using validation probabilities only.
    selections = {}

    for name, probabilities in validation_probabilities.items():
        selections[name] = choose_thresholds(
            y_validation, probabilities
        )

    # Evaluate saved final models on the untouched test set.
    print("\nFINAL TEST EVALUATION")
    print("=" * 65)

    test_probabilities = {}

    for name in NAMES:
        bundle = bundles[name]
        model = bundle["model"]

        test_probabilities[name] = attack_probability(
            model, X_test
        )

    test_probabilities["Weighted Soft Voting"] = sum(
        weights[name] * test_probabilities[name]
        for name in NAMES
    )

    test_results = {}

    for name, probabilities in test_probabilities.items():
        print(f"\n{name}")

        selected = selections[name]

        test_results[name] = {
            "baseline_0_5": metrics(
                y_test, probabilities, 0.5
            ),
            "best_f1_threshold": None,
            "precision_constrained_threshold": None,
        }

        best_f1_threshold = selected["best_f1"]["threshold"]

        test_results[name]["best_f1_threshold"] = metrics(
            y_test, probabilities, best_f1_threshold
        )

        print(
            "Best validation F1 threshold:",
            best_f1_threshold,
        )

        constrained = selected[
            "best_recall_at_precision_target"
        ]

        if constrained is not None:
            threshold = constrained["threshold"]

            test_results[name][
                "precision_constrained_threshold"
            ] = metrics(y_test, probabilities, threshold)

            print(
                "Best validation threshold at "
                f"{PRECISION_TARGET:.0%} precision:",
                threshold,
            )
        else:
            print(
                "No validation threshold met the precision target."
            )

        print(
            "Test F1 at best-F1 threshold:",
            round(
                test_results[name]["best_f1_threshold"]["f1"] * 100,
                2,
            ),
            "%",
        )

    report = {
        "project": "DDoS Protection System",
        "dataset_sha256": dataset_hash,
        "method": {
            "original_split": "Chronological 80/20",
            "validation_split": (
                "Chronological 80/20 inside training period"
            ),
            "threshold_candidates": THRESHOLDS.tolist(),
            "threshold_selection": [
                "Maximum validation F1",
                f"Maximum validation recall with precision >= "
                f"{PRECISION_TARGET:.0%}",
            ],
            "precision_target": PRECISION_TARGET,
            "test_used_for_threshold_selection": False,
        },
        "window_counts": {
            "temporary_fit": len(fit),
            "validation": len(validation),
            "untouched_test": len(test),
        },
        "ensemble_weights": weights,
        "validation_baseline_metrics": validation_metrics,
        "validation_threshold_selections": selections,
        "test_results": test_results,
        "notes": [
            "Temporary models were fitted only on the earlier "
            "training segment.",
            "Thresholds were selected using validation data only.",
            "Saved final models were evaluated on the untouched "
            "chronological test segment.",
            "The weighted ensemble uses validation-derived weights.",
            "Threshold results require further independent capture "
            "testing before operational deployment.",
        ],
    }

    RESULT.parent.mkdir(parents=True, exist_ok=True)

    with open(RESULT, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n" + "=" * 65)
    print("THRESHOLD OPTIMIZATION COMPLETED")
    print("Report:", RESULT)
    print("Original models and dataset were not modified.")


if __name__ == "__main__":
    main()
