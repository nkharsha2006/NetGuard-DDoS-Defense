
"""
ML Inference Engine
DDoS Protection System for Cloud-Based Infrastructure

Loads the trained Random Forest and SVC models and
predicts BENIGN or ATTACK from live-flow feature dictionaries.
"""

from pathlib import Path
import sys

import joblib
import numpy as np
import pandas as pd


# Required because the saved SVC pipeline references this
# function through the original __main__ module.
def log1p_nonnegative(X):
    """Apply log1p to finite, nonnegative feature values."""
    X = np.asarray(X, dtype=float)

    if not np.isfinite(X).all():
        raise ValueError("Feature matrix contains non-finite values.")

    if (X < 0).any():
        raise ValueError("Negative feature values found.")

    return np.log1p(X)


# Make the function available to joblib while loading
# the previously saved SVC model.
sys.modules["__main__"].log1p_nonnegative = log1p_nonnegative


ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = ROOT / "models"

MODEL_FEATURES = [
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


class MLInferenceEngine:
    """Load trained models and perform DDoS predictions."""

    def __init__(self):
        self.models = {}

        self.model_paths = {
            "Random Forest": MODEL_DIR / "random_forest_window.joblib",
            "SVC": MODEL_DIR / "svc_window.joblib",
        }

        self.load_models()

    def load_models(self):
        """Load and validate both saved model bundles."""

        for model_name, model_path in self.model_paths.items():

            if not model_path.exists():
                raise FileNotFoundError(
                    f"{model_name} model not found: {model_path}"
                )

            bundle = joblib.load(model_path)

            if not isinstance(bundle, dict):
                raise ValueError(
                    f"Invalid model bundle for {model_name}"
                )

            if "model" not in bundle:
                raise ValueError(
                    f"'model' missing in {model_name} bundle"
                )

            saved_features = bundle.get("feature_columns")

            if saved_features != MODEL_FEATURES:
                raise ValueError(
                    f"Feature mismatch in {model_name} model.\n"
                    f"Expected: {MODEL_FEATURES}\n"
                    f"Found: {saved_features}"
                )

            self.models[model_name] = {
                "model": bundle["model"],
                "feature_columns": saved_features,
            }

            print(f"[LOADED] {model_name}")
            print(f"         File: {model_path.name}")
            print(f"         Features: {len(saved_features)}")

    def prepare_features(self, features):
        """Validate and arrange input features in training order."""

        missing = [
            name for name in MODEL_FEATURES
            if name not in features
        ]

        if missing:
            raise ValueError(
                f"Missing ML features: {missing}"
            )

        values = []

        for name in MODEL_FEATURES:
            value = float(features[name])

            if not np.isfinite(value):
                raise ValueError(
                    f"Non-finite value in feature: {name}"
                )

            if value < 0:
                raise ValueError(
                    f"Negative value in feature: {name}"
                )

            values.append(value)

        return pd.DataFrame(
            [values],
            columns=MODEL_FEATURES,
        )

    def predict(self, features):
        """Run prediction using both trained models."""

        input_data = self.prepare_features(features)

        results = {}

        for model_name, model_info in self.models.items():

            model = model_info["model"]

            prediction = model.predict(input_data)[0]

            # Both saved models should return BENIGN or ATTACK.
            prediction = str(prediction)

            if prediction not in ("BENIGN", "ATTACK"):
                raise ValueError(
                    f"Unexpected prediction from {model_name}: "
                    f"{prediction}"
                )

            results[model_name] = {
                "prediction": prediction,
                "status": (
                    "DDoS DETECTED"
                    if prediction == "ATTACK"
                    else "NORMAL TRAFFIC"
                ),
            }

        return results


def main():
    """Run a model-loading and inference smoke test."""

    print("\n========================================")
    print("       ML INFERENCE ENGINE TEST")
    print("========================================\n")

    engine = MLInferenceEngine()

    # Synthetic input for testing model inference.
    # This is not captured network traffic.
    sample_features = {
        "flow_count": 10,
        "flow_duration_mean": 500000.0,
        "total_fwd_packets_sum": 100,
        "total_backward_packets_sum": 80,
        "flow_packets_per_second_mean": 20.0,
        "flow_bytes_per_second_mean": 5000.0,
        "packet_length_mean": 250.0,
        "syn_flag_count_sum": 10,
        "ack_flag_count_sum": 80,
        "rst_flag_count_sum": 0,
    }

    print("\nRunning synthetic feature test...\n")

    results = engine.predict(sample_features)

    for model_name, result in results.items():
        print(f"{model_name}")
        print(f"Prediction : {result['prediction']}")
        print(f"Status     : {result['status']}")
        print("----------------------------------------")

    print("\nML inference test completed.")


if __name__ == "__main__":
    main()

