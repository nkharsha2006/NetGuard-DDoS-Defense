
from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from xgboost import XGBClassifier


# ============================================================
# PROJECT PATHS
# ============================================================

ROOT_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = ROOT_DIR / "data" / "processed" / "combined_window_experiment.csv"
MODEL_DIR = ROOT_DIR / "models"
RESULT_DIR = ROOT_DIR / "results"

RF_MODEL_FILE = MODEL_DIR / "random_forest_window.joblib"
SVC_MODEL_FILE = MODEL_DIR / "svc_window.joblib"

ORIGINAL_REPORT_FILE = RESULT_DIR / "window_model_comparison.json"

DT_MODEL_FILE = MODEL_DIR / "decision_tree_window.joblib"
XGB_MODEL_FILE = MODEL_DIR / "xgboost_window.joblib"

NEW_REPORT_FILE = RESULT_DIR / "four_model_comparison.json"


# ============================================================
# CONFIGURATION
# ============================================================

TEST_FRACTION = 0.20
RANDOM_STATE = 42

FEATURE_COLUMNS = [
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

TARGET_COLUMN = "label"
TARGET_LABELS = ["BENIGN", "ATTACK"]


# ============================================================
# SVC COMPATIBILITY FUNCTION
# This function is also required when loading the old SVC model,
# because its original pipeline used this function.
# ============================================================

def log1p_nonnegative(X):
    values = np.asarray(X, dtype=float)

    if not np.isfinite(values).all():
        raise ValueError("Input contains NaN or infinite values.")

    if (values < 0).any():
        raise ValueError("Input contains negative values.")

    return np.log1p(values)


# ============================================================
# METRIC CALCULATION
# ============================================================

def evaluate_model(name, model, X_test, y_test, training_seconds):
    start_time = time.perf_counter()
    predictions = model.predict(X_test)
    prediction_seconds = time.perf_counter() - start_time

    predictions = np.asarray(predictions).astype(str)
    y_test = np.asarray(y_test).astype(str)

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=TARGET_LABELS,
    )

    tn, fp, fn, tp = matrix.ravel()

    result = {
        "model": name,
        "training_seconds": round(float(training_seconds), 6),
        "prediction_seconds": round(float(prediction_seconds), 6),
        "accuracy": float(accuracy_score(y_test, predictions)),
        "balanced_accuracy": float(
            balanced_accuracy_score(y_test, predictions)
        ),
        "precision_attack": float(
            precision_score(
                y_test,
                predictions,
                pos_label="ATTACK",
                zero_division=0,
            )
        ),
        "recall_attack": float(
            recall_score(
                y_test,
                predictions,
                pos_label="ATTACK",
                zero_division=0,
            )
        ),
        "f1_attack": float(
            f1_score(
                y_test,
                predictions,
                pos_label="ATTACK",
                zero_division=0,
            )
        ),
        "false_positive_rate": float(
            fp / (fp + tn) if (fp + tn) else 0.0
        ),
        "confusion_matrix_labels": TARGET_LABELS,
        "confusion_matrix": matrix.tolist(),
        "classification_report": classification_report(
            y_test,
            predictions,
            labels=TARGET_LABELS,
            output_dict=True,
            zero_division=0,
        ),
    }

    print(f"\n{'=' * 55}")
    print(name)
    print("=" * 55)
    print(f"Accuracy:           {result['accuracy'] * 100:.2f}%")
    print(f"Balanced accuracy:  {result['balanced_accuracy'] * 100:.2f}%")
    print(f"Attack precision:   {result['precision_attack'] * 100:.2f}%")
    print(f"Attack recall:      {result['recall_attack'] * 100:.2f}%")
    print(f"Attack F1-score:    {result['f1_attack'] * 100:.2f}%")
    print(f"False positive rate:{result['false_positive_rate'] * 100:.2f}%")
    print(f"Training time:      {result['training_seconds']:.4f} seconds")
    print(f"Prediction time:    {result['prediction_seconds']:.4f} seconds")
    print("\nConfusion matrix:")
    print(matrix)

    return result


# ============================================================
# LOAD AND VALIDATE DATASET
# ============================================================

def load_dataset():
    print("\nLoading dataset...")

    if not DATA_FILE.exists():
        raise FileNotFoundError(f"Dataset not found: {DATA_FILE}")

    df = pd.read_csv(DATA_FILE, parse_dates=["window_start"])

    required_columns = (
        ["window_start", TARGET_COLUMN] + FEATURE_COLUMNS
    )

    missing = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(f"Missing dataset columns: {missing}")

    df = df.sort_values("window_start").reset_index(drop=True)

    if df["window_start"].isna().any():
        raise ValueError("Dataset contains invalid timestamps.")

    df[TARGET_COLUMN] = (
        df[TARGET_COLUMN].astype(str).str.strip().str.upper()
    )

    if not set(df[TARGET_COLUMN].unique()).issubset(set(TARGET_LABELS)):
        raise ValueError(
            f"Unexpected labels: {df[TARGET_COLUMN].unique().tolist()}"
        )

    X = df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise")
    y = df[TARGET_COLUMN]

    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Features contain NaN or infinite values.")

    if (X.to_numpy(dtype=float) < 0).any():
        raise ValueError("Features contain negative values.")

    split_index = int(len(df) * (1 - TEST_FRACTION))

    if split_index <= 0 or split_index >= len(df):
        raise ValueError("Invalid chronological train/test split.")

    X_train = X.iloc[:split_index].copy()
    X_test = X.iloc[split_index:].copy()

    y_train = y.iloc[:split_index].copy()
    y_test = y.iloc[split_index:].copy()

    print(f"Total windows: {len(df)}")
    print(f"Training windows: {len(X_train)}")
    print(f"Testing windows: {len(X_test)}")
    print(f"Features: {len(FEATURE_COLUMNS)}")
    print(f"Training period: {df['window_start'].iloc[0]} to "
          f"{df['window_start'].iloc[split_index - 1]}")
    print(f"Testing period: {df['window_start'].iloc[split_index]} to "
          f"{df['window_start'].iloc[-1]}")

    print("\nTraining label distribution:")
    print(y_train.value_counts())

    print("\nTesting label distribution:")
    print(y_test.value_counts())

    return X_train, X_test, y_train, y_test


# ============================================================
# LOAD EXISTING RANDOM FOREST AND SVC
# ============================================================

def load_existing_model(path, expected_features):
    if not path.exists():
        raise FileNotFoundError(f"Existing model not found: {path}")

    bundle = joblib.load(path)

    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError(f"Unexpected model bundle format: {path}")

    saved_features = bundle.get("feature_columns")

    if saved_features != expected_features:
        raise ValueError(
            f"Feature mismatch in {path.name}.\n"
            f"Saved: {saved_features}\n"
            f"Expected: {expected_features}"
        )

    return bundle["model"]


# ============================================================
# MAIN
# ============================================================

def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULT_DIR.mkdir(parents=True, exist_ok=True)

    # Protect existing files and previous results.
    if DT_MODEL_FILE.exists():
        raise FileExistsError(
            f"{DT_MODEL_FILE.name} already exists. "
            "Back it up or rename it before running again."
        )

    if XGB_MODEL_FILE.exists():
        raise FileExistsError(
            f"{XGB_MODEL_FILE.name} already exists. "
            "Back it up or rename it before running again."
        )

    if NEW_REPORT_FILE.exists():
        raise FileExistsError(
            f"{NEW_REPORT_FILE.name} already exists. "
            "Back it up or rename it before running again."
        )

    if not ORIGINAL_REPORT_FILE.exists():
        raise FileNotFoundError(
            f"Original comparison report not found: "
            f"{ORIGINAL_REPORT_FILE}"
        )

    with open(ORIGINAL_REPORT_FILE, "r", encoding="utf-8") as file:
        original_results = json.load(file)

    if "Random Forest" not in original_results or "SVC" not in original_results:
        raise ValueError(
            "Original report must contain Random Forest and SVC results."
        )

    X_train, X_test, y_train, y_test = load_dataset()

    print("\nLoading previously trained models...")

    rf_model = load_existing_model(RF_MODEL_FILE, FEATURE_COLUMNS)
    svc_model = load_existing_model(SVC_MODEL_FILE, FEATURE_COLUMNS)

    print("Random Forest loaded successfully.")
    print("SVC loaded successfully.")

    results = {}

    # --------------------------------------------------------
    # 1. EXISTING RANDOM FOREST
    # --------------------------------------------------------

    print("\nEvaluating existing Random Forest...")

    results["Random Forest"] = evaluate_model(
        "Random Forest",
        rf_model,
        X_test,
        y_test,
        original_results["Random Forest"]["training_seconds"],
    )

    # --------------------------------------------------------
    # 2. EXISTING SVC
    # --------------------------------------------------------

    print("\nEvaluating existing SVC...")

    results["SVC"] = evaluate_model(
        "SVC",
        svc_model,
        X_test,
        y_test,
        original_results["SVC"]["training_seconds"],
    )

    # --------------------------------------------------------
    # 3. NEW DECISION TREE
    # --------------------------------------------------------

    print("\nTraining Decision Tree...")

    decision_tree = DecisionTreeClassifier(
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )

    start_time = time.perf_counter()
    decision_tree.fit(X_train, y_train)
    dt_training_seconds = time.perf_counter() - start_time

    results["Decision Tree"] = evaluate_model(
        "Decision Tree",
        decision_tree,
        X_test,
        y_test,
        dt_training_seconds,
    )

    joblib.dump(
        {
            "model": decision_tree,
            "feature_columns": FEATURE_COLUMNS,
            "target_labels": TARGET_LABELS,
            "dataset": str(DATA_FILE),
            "split_method": "chronological 80/20",
        },
        DT_MODEL_FILE,
    )

    print(f"\nDecision Tree saved: {DT_MODEL_FILE}")

    # --------------------------------------------------------
    # 4. NEW XGBOOST
    # --------------------------------------------------------

    print("\nTraining XGBoost...")

    y_train_numeric = y_train.map({
        "BENIGN": 0,
        "ATTACK": 1,
    })

    negative_count = int((y_train_numeric == 0).sum())
    positive_count = int((y_train_numeric == 1).sum())

    if positive_count == 0 or negative_count == 0:
        raise ValueError("Training data must contain both classes.")

    scale_pos_weight = negative_count / positive_count

    xgb_model = XGBClassifier(
        objective="binary:logistic",
        eval_metric="logloss",
        n_estimators=300,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        scale_pos_weight=scale_pos_weight,
        tree_method="hist",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    start_time = time.perf_counter()
    xgb_model.fit(X_train, y_train_numeric)
    xgb_training_seconds = time.perf_counter() - start_time

    # Convert XGBoost's numeric predictions back to project labels.
    class XGBoostLabelAdapter:
        def __init__(self, fitted_model):
            self.fitted_model = fitted_model

        def predict(self, X):
            numeric_predictions = self.fitted_model.predict(X)
            return np.where(
                numeric_predictions == 1,
                "ATTACK",
                "BENIGN",
            )

    xgb_adapter = XGBoostLabelAdapter(xgb_model)

    results["XGBoost"] = evaluate_model(
        "XGBoost",
        xgb_adapter,
        X_test,
        y_test,
        xgb_training_seconds,
    )

    joblib.dump(
        {
            "model": xgb_model,
            "feature_columns": FEATURE_COLUMNS,
            "target_labels": TARGET_LABELS,
            "label_mapping": {
                "BENIGN": 0,
                "ATTACK": 1,
            },
            "dataset": str(DATA_FILE),
            "split_method": "chronological 80/20",
        },
        XGB_MODEL_FILE,
    )

    print(f"\nXGBoost saved: {XGB_MODEL_FILE}")

    # --------------------------------------------------------
    # SAVE FOUR-MODEL COMPARISON
    # --------------------------------------------------------

    report = {
        "dataset": str(DATA_FILE),
        "total_windows": len(X_train) + len(X_test),
        "training_windows": len(X_train),
        "testing_windows": len(X_test),
        "features": FEATURE_COLUMNS,
        "split_method": "chronological 80/20",
        "models": results,
    }

    with open(NEW_REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n" + "=" * 60)
    print("FOUR-MODEL COMPARISON COMPLETED")
    print("=" * 60)

    print("\nFinal accuracy comparison:")

    for name, result in results.items():
        print(
            f"{name:15s}: "
            f"{result['accuracy'] * 100:.2f}% accuracy | "
            f"{result['f1_attack'] * 100:.2f}% attack F1"
        )

    print("\nNew model files:")
    print(DT_MODEL_FILE)
    print(XGB_MODEL_FILE)

    print("\nNew comparison report:")
    print(NEW_REPORT_FILE)

    print("\nOriginal models, datasets, and comparison report were not overwritten.")


if __name__ == "__main__":
    main()
