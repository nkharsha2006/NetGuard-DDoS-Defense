
from pathlib import Path
import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = ROOT / "models" / "random_forest_window.joblib"

EXPECTED_FEATURES = [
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


def main():
    print("\n========================================")
    print(" RANDOM FOREST FEATURE IMPORTANCE AUDIT")
    print("========================================")

    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model not found: {MODEL_PATH}")

    bundle = joblib.load(MODEL_PATH)

    model = bundle["model"]
    features = bundle["feature_columns"]

    if features != EXPECTED_FEATURES:
        raise ValueError("Model feature order does not match expected features.")

    if not hasattr(model, "feature_importances_"):
        raise TypeError("Loaded model does not expose feature_importances_.")

    importance = pd.DataFrame({
        "Feature": features,
        "Importance": model.feature_importances_,
    })

    importance = importance.sort_values(
        by="Importance",
        ascending=False,
    )

    print("\nFeature importance (highest to lowest):\n")
    print(importance.to_string(
        index=False,
        formatters={"Importance": "{:.6f}".format},
    ))

    print("\nTotal importance:", model.feature_importances_.sum())

    print("\nAudit completed. The saved model was not modified.")


if __name__ == "__main__":
    main()
