
from pathlib import Path
import hashlib
import json
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import SVC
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
# PROJECT CONFIGURATION
# ============================================================

ROOT_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = (
    ROOT_DIR / "data" / "processed" /
    "combined_window_experiment.csv"
)

MODEL_DIR = ROOT_DIR / "models"
RESULT_DIR = ROOT_DIR / "results"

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

MODEL_PATHS = {
    "Random Forest": MODEL_DIR / "random_forest_final.joblib",
    "SVC": MODEL_DIR / "svc_final.joblib",
    "Decision Tree": MODEL_DIR / "decision_tree_final.joblib",
    "XGBoost": MODEL_DIR / "xgboost_final.joblib",
}

REPORT_FILE = RESULT_DIR / "final_four_model_comparison.json"


# ============================================================
# DATASET HASH
# ============================================================

def calculate_sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


# ============================================================
# LOAD AND VALIDATE DATA
# ============================================================

def load_dataset():
    print("\nLoading current dataset...")

    if not DATA_FILE.exists():
        raise FileNotFoundError(DATA_FILE)

    df = pd.read_csv(DATA_FILE)

    required_columns = (
        ["window_start", TARGET_COLUMN] + FEATURE_COLUMNS
    )

    missing = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    df["window_start"] = pd.to_datetime(
        df["window_start"],
        errors="coerce"
    )

    if df["window_start"].isna().any():
        raise ValueError("Invalid timestamps found.")

    df[TARGET_COLUMN] = (
        df[TARGET_COLUMN]
        .astype(str)
        .str.strip()
        .str.upper()
    )

    unexpected = (
        set(df[TARGET_COLUMN].unique())
        - set(TARGET_LABELS)
    )

    if unexpected:
        raise ValueError(f"Unexpected labels: {unexpected}")

    df = df.sort_values(
        "window_start",
        kind="mergesort"
    ).reset_index(drop=True)

    if df["window_start"].duplicated().any():
        raise ValueError(
            "Duplicate one-second window timestamps found."
        )

    X = df[FEATURE_COLUMNS].apply(
        pd.to_numeric,
        errors="raise"
    )

    y = df[TARGET_COLUMN].copy()

    values = X.to_numpy(dtype=float)

    if not np.isfinite(values).all():
        raise ValueError("NaN or infinite feature values found.")

    if (values < 0).any():
        raise ValueError("Negative feature values found.")

    if set(y.unique()) != set(TARGET_LABELS):
        raise ValueError("Both BENIGN and ATTACK classes are required.")

    split_index = int(len(df) * (1 - TEST_FRACTION))

    if split_index <= 0 or split_index >= len(df):
        raise ValueError("Invalid chronological split.")

    X_train = X.iloc[:split_index].copy()
    X_test = X.iloc[split_index:].copy()

    y_train = y.iloc[:split_index].copy()
    y_test = y.iloc[split_index:].copy()

    if set(y_train.unique()) != set(TARGET_LABELS):
        raise ValueError(
            "Training partition must contain both classes."
        )

    if set(y_test.unique()) != set(TARGET_LABELS):
        raise ValueError(
            "Testing partition must contain both classes."
        )

    metadata = {
        "dataset": str(DATA_FILE),
        "dataset_sha256": calculate_sha256(DATA_FILE),
        "total_windows": len(df),
        "training_windows": len(X_train),
        "testing_windows": len(X_test),
        "split_method": "chronological 80/20",
        "split_index": split_index,
        "training_start": str(df["window_start"].iloc[0]),
        "training_end": str(
            df["window_start"].iloc[split_index - 1]
        ),
        "testing_start": str(
            df["window_start"].iloc[split_index]
        ),
        "testing_end": str(df["window_start"].iloc[-1]),
        "training_label_distribution": {
            str(k): int(v)
            for k, v in y_train.value_counts().items()
        },
        "testing_label_distribution": {
            str(k): int(v)
            for k, v in y_test.value_counts().items()
        },
        "features": FEATURE_COLUMNS,
    }

    print("\nDataset validation successful.")
    print("Total windows:", len(df))
    print("Training windows:", len(X_train))
    print("Testing windows:", len(X_test))

    print("\nTraining labels:")
    print(y_train.value_counts())

    print("\nTesting labels:")
    print(y_test.value_counts())

    print("\nTraining period:")
    print(metadata["training_start"], "to", metadata["training_end"])

    print("\nTesting period:")
    print(metadata["testing_start"], "to", metadata["testing_end"])

    print("\nDataset SHA256:", metadata["dataset_sha256"])

    return X_train, X_test, y_train, y_test, metadata


# ============================================================
# METRICS
# ============================================================

def evaluate_predictions(name, y_true, predictions):
    y_true = np.asarray(y_true).astype(str)
    predictions = np.asarray(predictions).astype(str)

    matrix = confusion_matrix(
        y_true,
        predictions,
        labels=TARGET_LABELS
    )

    tn, fp, fn, tp = matrix.ravel()

    return {
        "accuracy": float(
            accuracy_score(y_true, predictions)
        ),
        "balanced_accuracy": float(
            balanced_accuracy_score(y_true, predictions)
        ),
        "precision_attack": float(
            precision_score(
                y_true,
                predictions,
                pos_label="ATTACK",
                zero_division=0
            )
        ),
        "recall_attack": float(
            recall_score(
                y_true,
                predictions,
                pos_label="ATTACK",
                zero_division=0
            )
        ),
        "f1_attack": float(
            f1_score(
                y_true,
                predictions,
                pos_label="ATTACK",
                zero_division=0
            )
        ),
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
        "false_positive_rate": float(
            fp / (fp + tn) if (fp + tn) else 0.0
        ),
        "confusion_matrix_labels": TARGET_LABELS,
        "confusion_matrix": matrix.tolist(),
        "classification_report": classification_report(
            y_true,
            predictions,
            labels=TARGET_LABELS,
            output_dict=True,
            zero_division=0
        ),
    }


def evaluate_model(name, model, X_train, X_test, y_train, y_test):
    print("\n" + "=" * 65)
    print("EVALUATING:", name)
    print("=" * 65)

    # Training performance
    start = time.perf_counter()
    train_predictions = model.predict(X_train)
    train_prediction_seconds = time.perf_counter() - start

    # Testing performance
    start = time.perf_counter()
    test_predictions = model.predict(X_test)
    test_prediction_seconds = time.perf_counter() - start

    train_metrics = evaluate_predictions(
        name, y_train, train_predictions
    )

    test_metrics = evaluate_predictions(
        name, y_test, test_predictions
    )

    result = {
        "model": name,
        "training_metrics": train_metrics,
        "testing_metrics": test_metrics,
        "training_prediction_seconds": float(
            train_prediction_seconds
        ),
        "testing_prediction_seconds": float(
            test_prediction_seconds
        ),
        "testing_latency_ms_per_window": float(
            test_prediction_seconds / len(X_test) * 1000
        ),
    }

    print(
        f"Training accuracy: "
        f"{train_metrics['accuracy'] * 100:.2f}%"
    )

    print(
        f"Testing accuracy: "
        f"{test_metrics['accuracy'] * 100:.2f}%"
    )

    print(
        f"Testing balanced accuracy: "
        f"{test_metrics['balanced_accuracy'] * 100:.2f}%"
    )

    print(
        f"Attack precision: "
        f"{test_metrics['precision_attack'] * 100:.2f}%"
    )

    print(
        f"Attack recall: "
        f"{test_metrics['recall_attack'] * 100:.2f}%"
    )

    print(
        f"Attack F1: "
        f"{test_metrics['f1_attack'] * 100:.2f}%"
    )

    print("False positives:", test_metrics["false_positive"])
    print("False negatives:", test_metrics["false_negative"])

    print("\nTesting confusion matrix:")
    print(test_metrics["confusion_matrix"])

    return result


# ============================================================
# MODEL TRAINING
# ============================================================

def train_model(name, model, X_train, y_train):
    print("\n" + "=" * 65)
    print("TRAINING:", name)
    print("=" * 65)

    start = time.perf_counter()

    model.fit(X_train, y_train)

    training_seconds = time.perf_counter() - start

    print(
        f"{name} training completed in "
        f"{training_seconds:.3f} seconds."
    )

    return model, training_seconds


# ============================================================
# MAIN
# ============================================================

def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULT_DIR.mkdir(parents=True, exist_ok=True)

    # Protect all existing and planned output files.
    existing = [
        str(path)
        for path in list(MODEL_PATHS.values()) + [REPORT_FILE]
        if path.exists()
    ]

    if existing:
        raise FileExistsError(
            "The following output files already exist. "
            "Nothing was overwritten:\n" + "\n".join(existing)
        )

    X_train, X_test, y_train, y_test, metadata = load_dataset()

    # --------------------------------------------------------
    # RANDOM FOREST
    # --------------------------------------------------------

    rf_model = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    rf_model, rf_training_seconds = train_model(
        "Random Forest",
        rf_model,
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # SVC
    # --------------------------------------------------------

    # NumPy log1p is used instead of a custom function.
    # This avoids the old __main__ pickle compatibility issue.

    svc_model = Pipeline([
        (
            "log_transform",
            FunctionTransformer(
                func=np.log1p,
                feature_names_out="one-to-one"
            )
        ),
        ("scaler", StandardScaler()),
        (
            "classifier",
            SVC(
                kernel="rbf",
                C=1.0,
                gamma="scale",
                class_weight="balanced",
                cache_size=1000,
                probability=True,
                random_state=RANDOM_STATE
            )
        )
    ])

    svc_model, svc_training_seconds = train_model(
        "SVC",
        svc_model,
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # DECISION TREE
    # --------------------------------------------------------

    dt_model = DecisionTreeClassifier(
        criterion="gini",
        class_weight="balanced",
        max_depth=None,
        min_samples_leaf=1,
        min_samples_split=2,
        random_state=RANDOM_STATE
    )

    dt_model, dt_training_seconds = train_model(
        "Decision Tree",
        dt_model,
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # XGBOOST
    # --------------------------------------------------------

    negative_count = int((y_train == "BENIGN").sum())
    positive_count = int((y_train == "ATTACK").sum())

    if negative_count == 0 or positive_count == 0:
        raise ValueError("XGBoost requires both training classes.")

    scale_pos_weight = negative_count / positive_count

    print("\nCalculated XGBoost scale_pos_weight:")
    print(scale_pos_weight)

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

    y_train_numeric = y_train.map({
        "BENIGN": 0,
        "ATTACK": 1
    })

    xgb_model, xgb_training_seconds = train_model(
        "XGBoost",
        xgb_model,
        X_train,
        y_train_numeric
    )

    # --------------------------------------------------------
    # EVALUATION
    # --------------------------------------------------------

    results = {}

    models = [
        (
            "Random Forest",
            rf_model,
            rf_training_seconds
        ),
        (
            "SVC",
            svc_model,
            svc_training_seconds
        ),
        (
            "Decision Tree",
            dt_model,
            dt_training_seconds
        ),
    ]

    for name, model, training_seconds in models:
        result = evaluate_model(
            name,
            model,
            X_train,
            X_test,
            y_train,
            y_test
        )

        result["training_seconds"] = float(training_seconds)
        results[name] = result

    # XGBoost uses numeric labels internally.
    # Convert predictions back to project labels.

    print("\n" + "=" * 65)
    print("EVALUATING: XGBoost")
    print("=" * 65)

    start = time.perf_counter()
    xgb_train_numeric = xgb_model.predict(X_train)
    xgb_train_prediction_seconds = time.perf_counter() - start

    start = time.perf_counter()
    xgb_test_numeric = xgb_model.predict(X_test)
    xgb_test_prediction_seconds = time.perf_counter() - start

    xgb_train_predictions = np.where(
        xgb_train_numeric == 1,
        "ATTACK",
        "BENIGN"
    )

    xgb_test_predictions = np.where(
        xgb_test_numeric == 1,
        "ATTACK",
        "BENIGN"
    )

    xgb_train_metrics = evaluate_predictions(
        "XGBoost",
        y_train,
        xgb_train_predictions
    )

    xgb_test_metrics = evaluate_predictions(
        "XGBoost",
        y_test,
        xgb_test_predictions
    )

    results["XGBoost"] = {
        "model": "XGBoost",
        "training_metrics": xgb_train_metrics,
        "testing_metrics": xgb_test_metrics,
        "training_seconds": float(xgb_training_seconds),
        "training_prediction_seconds": float(
            xgb_train_prediction_seconds
        ),
        "testing_prediction_seconds": float(
            xgb_test_prediction_seconds
        ),
        "testing_latency_ms_per_window": float(
            xgb_test_prediction_seconds / len(X_test) * 1000
        ),
    }

    print(
        f"Training accuracy: "
        f"{xgb_train_metrics['accuracy'] * 100:.2f}%"
    )

    print(
        f"Testing accuracy: "
        f"{xgb_test_metrics['accuracy'] * 100:.2f}%"
    )

    print(
        f"Balanced accuracy: "
        f"{xgb_test_metrics['balanced_accuracy'] * 100:.2f}%"
    )

    print(
        f"Attack precision: "
        f"{xgb_test_metrics['precision_attack'] * 100:.2f}%"
    )

    print(
        f"Attack recall: "
        f"{xgb_test_metrics['recall_attack'] * 100:.2f}%"
    )

    print(
        f"Attack F1: "
        f"{xgb_test_metrics['f1_attack'] * 100:.2f}%"
    )

    print("False positives:", xgb_test_metrics["false_positive"])
    print("False negatives:", xgb_test_metrics["false_negative"])
    print("Testing confusion matrix:")
    print(xgb_test_metrics["confusion_matrix"])

    # --------------------------------------------------------
    # SAVE MODELS
    # --------------------------------------------------------

    model_objects = {
        "Random Forest": rf_model,
        "SVC": svc_model,
        "Decision Tree": dt_model,
        "XGBoost": xgb_model,
    }

    for name, model in model_objects.items():
        bundle = {
            "model": model,
            "feature_columns": FEATURE_COLUMNS,
            "target_labels": TARGET_LABELS,
            "dataset": str(DATA_FILE),
            "dataset_sha256": metadata["dataset_sha256"],
            "split_method": metadata["split_method"],
            "random_state": RANDOM_STATE,
        }

        if name == "XGBoost":
            bundle["label_mapping"] = {
                "BENIGN": 0,
                "ATTACK": 1
            }

        joblib.dump(bundle, MODEL_PATHS[name])

        print(
            f"\nSaved {name}: {MODEL_PATHS[name]}"
        )

    # --------------------------------------------------------
    # SAVE REPORT
    # --------------------------------------------------------

    report = {
        "project": "DDoS Protection System",
        "metadata": metadata,
        "models": results,
        "model_files": {
            name: str(path)
            for name, path in MODEL_PATHS.items()
        },
        "notes": [
            "All four models were trained from scratch.",
            "All models used identical chronological training and test partitions.",
            "SVC uses NumPy log1p and StandardScaler.",
            "XGBoost uses the current training split class ratio.",
            "Chronological evaluation does not establish independence from source or capture period."
        ]
    }

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    # --------------------------------------------------------
    # FINAL COMPARISON
    # --------------------------------------------------------

    print("\n" + "=" * 75)
    print("FINAL FOUR-MODEL TRAINING COMPLETED")
    print("=" * 75)

    print(
        f"{'MODEL':<18}"
        f"{'ACCURACY':>12}"
        f"{'PRECISION':>12}"
        f"{'RECALL':>12}"
        f"{'F1':>12}"
        f"{'FP':>8}"
        f"{'FN':>8}"
    )

    for name, result in results.items():
        metrics = result["testing_metrics"]

        print(
            f"{name:<18}"
            f"{metrics['accuracy'] * 100:>11.2f}%"
            f"{metrics['precision_attack'] * 100:>11.2f}%"
            f"{metrics['recall_attack'] * 100:>11.2f}%"
            f"{metrics['f1_attack'] * 100:>11.2f}%"
            f"{metrics['false_positive']:>8}"
            f"{metrics['false_negative']:>8}"
        )

    print("\nAll four models saved.")
    print("Comparison report:", REPORT_FILE)
    print("\nExisting models and datasets were not overwritten.")


if __name__ == "__main__":
    main()
