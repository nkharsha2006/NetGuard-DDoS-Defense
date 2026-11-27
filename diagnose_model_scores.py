import sys
sys.path.insert(0, "src")

from ml_inference import MLInferenceEngine

engine = MLInferenceEngine()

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

X = engine.prepare_features(sample_features)

for name, info in engine.models.items():
    model = info["model"]

    print("\nMODEL:", name)
    print("Prediction:", model.predict(X)[0])

    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(X)[0]
        print("Probabilities:", dict(zip(model.classes_, probabilities)))

    if hasattr(model, "decision_function"):
        print("Decision score:", model.decision_function(X)[0])
