
from pathlib import Path
import json
import sys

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


# Required to load the saved SVC preprocessing pipeline.
# Keep this function at module level.
def log1p_nonnegative(X):
    X = np.asarray(X, dtype=float)

    if not np.isfinite(X).all():
        raise ValueError("Non-finite feature values found.")

    if (X < 0).any():
        raise ValueError("Negative feature values found.")

    return np.log1p(X)


ROOT = Path(__file__).resolve().parent
MODEL_DIR = ROOT / "models"
RESULT_FILE = ROOT / "results" / "window_model_comparison.json"
DATA_FILE = ROOT / "data" / "processed" / "combined_window_experiment.csv"

MODEL_FILES = {
    "Random Forest": MODEL_DIR / "random_forest_window.joblib",
    "SVC": MODEL_DIR / "svc_window.joblib",
}

EXCLUDED_COLUMNS = {
    "window_start",
    "label",
    "benign_flow_count",
    "attack_flow_count",
}


def load_model(path):
    """Load a saved model and its metadata."""
    artifact = joblib.load(path)

    if isinstance(artifact, dict) and "model" in artifact:
        return (
            artifact["model"],
            artifact.get("feature_columns", []),
            artifact.get("dataset", "Not recorded"),
            artifact.get("split_method", "Not recorded"),
        )

    return artifact, [], "Not recorded", "Not recorded"


def show_saved_models():
    print("\n" + "=" * 65)
    print("DEMO 5: SAVED MACHINE-LEARNING MODELS")
    print("=" * 65)

    for name, path in MODEL_FILES.items():
        print(f"\n{name}")

        if not path.exists():
            print(f"  Model file not found: {path}")
            continue

        try:
            model, features, dataset, split = load_model(path)

            print(f"  File       : {path.relative_to(ROOT)}")
            print(f"  Size       : {path.stat().st_size:,} bytes")
            print(f"  Class      : {type(model).__name__}")
            print(f"  Features   : {len(features)}")
            print(f"  Dataset    : {dataset}")
            print(f"  Train/test : {split}")

            if features:
                print("  Input columns:")
                for feature in features:
                    print(f"    - {feature}")

        except Exception as error:
            print(f"  ERROR loading model: {error}")


def show_recorded_metrics():
    print("\n" + "=" * 65)
    print("SAVED MODEL EVALUATION RESULTS")
    print("=" * 65)

    if not RESULT_FILE.exists():
        print(f"Evaluation report not found: {RESULT_FILE}")
        return

    try:
        with RESULT_FILE.open("r", encoding="utf-8") as file:
            results = json.load(file)

        metric_names = [
            "accuracy",
            "balanced_accuracy",
            "precision_attack",
            "recall_attack",
            "f1_attack",
        ]

        for name, metrics in results.items():
            print(f"\n{name}")

            for metric in metric_names:
                if metric in metrics:
                    value = metrics[metric]
                    print(
                        f"  {metric:22}: "
                        f"{value:.4f} ({value * 100:.2f}%)"
                    )

            for key in ("training_seconds", "prediction_seconds"):
                if key in metrics:
                    print(f"  {key:22}: {metrics[key]} seconds")

            if "confusion_matrix" in metrics:
                print("  Confusion matrix (rows=actual, columns=predicted)")
                print("  Labels:", metrics.get("confusion_matrix_labels"))
                print(np.array(metrics["confusion_matrix"]))

    except Exception as error:
        print(f"Could not read evaluation report: {error}")


def demonstrate_predictions():
    print("\n" + "=" * 65)
    print("HOLD-OUT PREDICTION DEMONSTRATION")
    print("=" * 65)

    if not DATA_FILE.exists():
        print(f"Dataset not found: {DATA_FILE}")
        return

    df = pd.read_csv(DATA_FILE, parse_dates=["window_start"])
    df = df.sort_values("window_start").reset_index(drop=True)

    if "label" not in df.columns:
        print("Dataset has no label column.")
        return

    feature_columns = [
        column for column in df.columns
        if column not in EXCLUDED_COLUMNS
    ]

    split_index = int(len(df) * 0.80)

    if split_index <= 0 or split_index >= len(df):
        print("Not enough rows for an 80/20 split.")
        return

    test_df = df.iloc[split_index:].copy()
    X_test = test_df[feature_columns].apply(
        pd.to_numeric, errors="coerce"
    )
    X_test = X_test.replace([np.inf, -np.inf], np.nan)

    if X_test.isna().any().any():
        print("Test dataset has missing or infinite feature values.")
        return

    y_test = test_df["label"].astype(str).str.strip().str.upper()

    print(f"Dataset rows : {len(df)}")
    print(f"Test rows    : {len(test_df)}")
    print(
        f"Test period  : {test_df['window_start'].iloc[0]} "
        f"to {test_df['window_start'].iloc[-1]}"
    )

    for name, path in MODEL_FILES.items():
        if not path.exists():
            continue

        try:
            model, saved_features, _, _ = load_model(path)

            if saved_features and list(saved_features) != feature_columns:
                print(f"\n{name}: feature mismatch; skipped.")
                continue

            predictions = model.predict(X_test)

            print(f"\n--- {name} ---")
            print(f"Accuracy          : {accuracy_score(y_test, predictions):.4f}")
            print(
                "Balanced accuracy : "
                f"{balanced_accuracy_score(y_test, predictions):.4f}"
            )
            print(
                "Attack precision  : "
                f"{precision_score(y_test, predictions, pos_label='ATTACK', zero_division=0):.4f}"
            )
            print(
                "Attack recall     : "
                f"{recall_score(y_test, predictions, pos_label='ATTACK', zero_division=0):.4f}"
            )
            print(
                "Attack F1-score   : "
                f"{f1_score(y_test, predictions, pos_label='ATTACK', zero_division=0):.4f}"
            )

            print("\nConfusion matrix (BENIGN, ATTACK):")
            print(
                confusion_matrix(
                    y_test,
                    predictions,
                    labels=["BENIGN", "ATTACK"],
                )
            )

            print("\nFirst 10 predictions:")
            preview = pd.DataFrame({
                "Actual": y_test.iloc[:10].to_numpy(),
                "Predicted": predictions[:10],
            })
            print(preview.to_string(index=False))

        except Exception as error:
            print(f"\n{name}: demonstration failed: {error}")


def main():
    print("DDoS PROTECTION SYSTEM — ML DEMONSTRATION")
    print("Loading existing models; no retraining will occur.")

    show_saved_models()
    show_recorded_metrics()
    demonstrate_predictions()

    print("\n" + "=" * 65)
    print("DEMO 5 FINISHED")
    print("Evaluation applies to the dataset used for this demonstration.")
    print("It does not establish performance on live cloud traffic.")
    print("=" * 65)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\n[ERROR] {error}")
        sys.exit(1)
