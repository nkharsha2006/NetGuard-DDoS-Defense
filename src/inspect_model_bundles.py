
from pathlib import Path

import joblib
import numpy as np


# IMPORTANT:
# The saved SVC pipeline references this function as
# __main__.log1p_nonnegative.
# Keep this function at the top level of this script.
def log1p_nonnegative(X):
    """Original preprocessing function used during SVC training."""
    X = np.asarray(X, dtype=float)

    if not np.isfinite(X).all():
        raise ValueError("Feature matrix contains non-finite values.")

    if (X < 0).any():
        raise ValueError(
            "Negative feature values found; inspect data before log1p."
        )

    return np.log1p(X)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "models"

MODEL_FILES = [
    "random_forest_window.joblib",
    "svc_window.joblib",
    "decision_tree_window.joblib",
    "xgboost_window.joblib",
]


def inspect_model(filename):
    model_path = MODEL_DIR / filename

    print("\n" + "=" * 70)
    print(f"MODEL: {filename}")
    print("=" * 70)

    if not model_path.exists():
        print("[ERROR] Model file not found.")
        return

    try:
        bundle = joblib.load(model_path)

        if isinstance(bundle, dict):
            print("Bundle type: Dictionary")
            print("Bundle keys:", list(bundle.keys()))

            model = bundle.get("model")

            print("\nFeature columns:")
            features = bundle.get("feature_columns")

            if features is not None:
                for index, feature in enumerate(features, start=1):
                    print(f"{index}. {feature}")
            else:
                print("[NOT FOUND] feature_columns")

            print("\nTarget labels:")
            print(bundle.get("target_labels", "[NOT FOUND]"))

            if "label_mapping" in bundle:
                print("Label mapping:", bundle["label_mapping"])

            print("\nDataset:")
            print(bundle.get("dataset", "[NOT FOUND]"))

            print("\nSplit method:")
            print(bundle.get("split_method", "[NOT FOUND]"))

        else:
            print("Bundle type:", type(bundle).__name__)
            model = bundle

        print("\nModel object:")

        if model is None:
            print("[NOT FOUND] model")
            return

        print("Model class:", type(model).__name__)

        if hasattr(model, "named_steps"):
            print("\nPipeline steps:")

            for step_name, step_object in model.named_steps.items():
                print(f"  {step_name}: {type(step_object).__name__}")

        if hasattr(model, "n_features_in_"):
            print(
                "\nExpected input feature count:",
                model.n_features_in_
            )

        if hasattr(model, "classes_"):
            print("Model classes:", model.classes_)

        print("\n[PASS] Model loaded successfully.")

    except Exception as error:
        print("[ERROR] Could not inspect model.")
        print(type(error).__name__, ":", error)


def main():
    for filename in MODEL_FILES:
        inspect_model(filename)

    print("\n" + "=" * 70)
    print("INSPECTION COMPLETED")
    print("No model files were modified.")
    print("=" * 70)


if __name__ == "__main__":
    main()
