
from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import SVC


ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / "data" / "processed" / "combined_window_experiment.csv"
MODEL_DIR = ROOT / "models"
RESULT_DIR = ROOT / "results"

TEST_FRACTION = 0.20
RANDOM_STATE = 42

# Exclude timestamps, target labels, and counts used to create the label.
# These columns would leak the answer into the model.
EXCLUDED_COLUMNS = {
    "window_start",
    "label",
    "benign_flow_count",
    "attack_flow_count",
}


def log1p_nonnegative(X):
    """Reduce feature skew for SVC while preserving nonnegative values."""
    X = np.asarray(X, dtype=float)
    if not np.isfinite(X).all():
        raise ValueError("Feature matrix contains non-finite values.")
    if (X < 0).any():
        raise ValueError(
            "Negative feature values found; inspect data before log1p."
        )
    return np.log1p(X)


def evaluate_model(name, model, X_train, y_train, X_test, y_test):
    print(f"\n{'=' * 60}")
    print(f"Training {name}")
    print("=" * 60)

    start = time.perf_counter()
    model.fit(X_train, y_train)
    training_seconds = time.perf_counter() - start

    start = time.perf_counter()
    predictions = model.predict(X_test)
    prediction_seconds = time.perf_counter() - start

    labels = ["BENIGN", "ATTACK"]
    matrix = confusion_matrix(y_test, predictions, labels=labels)

    metrics = {
        "model": name,
        "training_seconds": round(training_seconds, 3),
        "prediction_seconds": round(prediction_seconds, 3),
        "accuracy": float(accuracy_score(y_test, predictions)),
        "balanced_accuracy": float(
            balanced_accuracy_score(y_test, predictions)
        ),
        "precision_attack": float(
            precision_score(
                y_test, predictions, pos_label="ATTACK", zero_division=0
            )
        ),
        "recall_attack": float(
            recall_score(
                y_test, predictions, pos_label="ATTACK", zero_division=0
            )
        ),
        "f1_attack": float(
            f1_score(
                y_test, predictions, pos_label="ATTACK", zero_division=0
            )
        ),
        "confusion_matrix_labels": labels,
        "confusion_matrix": matrix.tolist(),
        "classification_report": classification_report(
            y_test,
            predictions,
            labels=labels,
            output_dict=True,
            zero_division=0,
        ),
    }

    print(f"Training time: {training_seconds:.2f} seconds")
    print(f"Prediction time: {prediction_seconds:.2f} seconds")
    print(f"Accuracy: {metrics['accuracy']:.4f}")
    print(f"Balanced accuracy: {metrics['balanced_accuracy']:.4f}")
    print(f"Attack precision: {metrics['precision_attack']:.4f}")
    print(f"Attack recall: {metrics['recall_attack']:.4f}")
    print(f"Attack F1-score: {metrics['f1_attack']:.4f}")

    print("\nConfusion matrix (rows=actual, columns=predicted)")
    print("Labels:", labels)
    print(matrix)

    print("\nClassification report:")
    print(
        classification_report(
            y_test, predictions, labels=labels, zero_division=0
        )
    )

    return metrics


def main():
    if not DATA_FILE.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATA_FILE}\n"
            "Run src/prepare_combined_window_dataset.py first."
        )

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULT_DIR.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(DATA_FILE, parse_dates=["window_start"])
    df = df.sort_values("window_start").reset_index(drop=True)

    if df["window_start"].duplicated().any():
        raise ValueError("Duplicate timestamps found. Resolve them first.")

    if df["label"].isna().any():
        raise ValueError("Missing target labels found.")

    if df["label"].nunique() != 2:
        raise ValueError("Expected both BENIGN and ATTACK labels.")

    feature_columns = [
        column for column in df.columns
        if column not in EXCLUDED_COLUMNS
    ]

    X = df[feature_columns].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    if X.isna().any().any():
        raise ValueError(
            "Missing or infinite model features found. "
            "Clean the dataset before training."
        )

    y = df["label"].astype(str).str.strip().str.upper()

    if not set(y.unique()).issubset({"BENIGN", "ATTACK"}):
        raise ValueError(f"Unexpected target labels: {y.unique()}")

    split_index = int(len(df) * (1 - TEST_FRACTION))

    X_train = X.iloc[:split_index]
    X_test = X.iloc[split_index:]
    y_train = y.iloc[:split_index]
    y_test = y.iloc[split_index:]

    if y_train.nunique() < 2 or y_test.nunique() < 2:
        raise ValueError(
            "Both chronological partitions must contain both classes."
        )

    print("DATASET")
    print("Rows:", len(df))
    print("Features:", feature_columns)
    print("Training rows:", len(X_train))
    print("Training labels:\n", y_train.value_counts().to_string())
    print("Testing rows:", len(X_test))
    print("Testing labels:\n", y_test.value_counts().to_string())
    print(
        "Training period:",
        df["window_start"].iloc[0],
        "to",
        df["window_start"].iloc[split_index - 1],
    )
    print(
        "Testing period:",
        df["window_start"].iloc[split_index],
        "to",
        df["window_start"].iloc[-1],
    )

    # Random Forest: no scaling required.
    random_forest = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    # SVC: log-transform skewed nonnegative features, then scale.
    # The scaler is fitted only on training data through the pipeline.
    svc = Pipeline(
        steps=[
            (
                "log_transform",
                FunctionTransformer(
                    log1p_nonnegative,
                    validate=False,
                    feature_names_out="one-to-one",
                ),
            ),
            ("scaler", StandardScaler()),
            (
                "classifier",
                SVC(
                    kernel="rbf",
                    C=1.0,
                    class_weight="balanced",
                    cache_size=1000,
                ),
            ),
        ]
    )

    results = {}

    models = [
        (
            "Random Forest",
            random_forest,
            MODEL_DIR / "random_forest_window.joblib",
        ),
        (
            "SVC",
            svc,
            MODEL_DIR / "svc_window.joblib",
        ),
    ]

    for name, model, model_path in models:
        metrics = evaluate_model(
            name, model, X_train, y_train, X_test, y_test
        )
        results[name] = metrics

        # Save model and its exact feature order.
        joblib.dump(
            {
                "model": model,
                "feature_columns": feature_columns,
                "target_labels": ["BENIGN", "ATTACK"],
                "dataset": str(DATA_FILE.relative_to(ROOT)),
                "split_method": "chronological 80/20",
            },
            model_path,
        )
        print("Saved model:", model_path)

    result_path = RESULT_DIR / "window_model_comparison.json"
    with result_path.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=2)

    print("\nMODEL COMPARISON")
    for name, metrics in results.items():
        print(
            f"{name}: "
            f"balanced_accuracy={metrics['balanced_accuracy']:.4f}, "
            f"attack_precision={metrics['precision_attack']:.4f}, "
            f"attack_recall={metrics['recall_attack']:.4f}, "
            f"attack_f1={metrics['f1_attack']:.4f}"
        )

    print("\nResults saved:", result_path)
    print("\nTraining complete. Live integration has NOT been changed.")


if __name__ == "__main__":
    main()
