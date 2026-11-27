import sys
sys.path.insert(0, "src")

from ml_inference import MLInferenceEngine

engine = MLInferenceEngine()

scenarios = {
    "NORMAL_BROWSING": {
        "flow_count": 3,
        "flow_duration_mean": 111904.0,
        "total_fwd_packets_sum": 12,
        "total_backward_packets_sum": 6,
        "flow_packets_per_second_mean": 2028.0,
        "flow_bytes_per_second_mean": 5725.0,
        "packet_length_mean": 14.06,
        "syn_flag_count_sum": 0,
        "ack_flag_count_sum": 0,
        "rst_flag_count_sum": 0,
    },
    "ATTACK_LIKE": {
        "flow_count": 1000,
        "flow_duration_mean": 50000.0,
        "total_fwd_packets_sum": 20000,
        "total_backward_packets_sum": 100,
        "flow_packets_per_second_mean": 500000.0,
        "flow_bytes_per_second_mean": 100000000.0,
        "packet_length_mean": 400.0,
        "syn_flag_count_sum": 100,
        "ack_flag_count_sum": 0,
        "rst_flag_count_sum": 0,
    },
    "BORDERLINE": {
        "flow_count": 8,
        "flow_duration_mean": 100000.0,
        "total_fwd_packets_sum": 40,
        "total_backward_packets_sum": 15,
        "flow_packets_per_second_mean": 15000.0,
        "flow_bytes_per_second_mean": 40000.0,
        "packet_length_mean": 80.0,
        "syn_flag_count_sum": 1,
        "ack_flag_count_sum": 1,
        "rst_flag_count_sum": 0,
    },
}

for scenario, features in scenarios.items():
    X = engine.prepare_features(features)

    print("\n" + "=" * 45)
    print("SCENARIO:", scenario)
    print("=" * 45)

    for name, info in engine.models.items():
        model = info["model"]
        prediction = model.predict(X)[0]

        print("\nMODEL:", name)
        print("Prediction:", prediction)

        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(X)[0]
            print("Probabilities:", dict(zip(model.classes_, probabilities)))

        if hasattr(model, "decision_function"):
            print("Decision score:", model.decision_function(X)[0])

print("\nThree-scenario diagnostic completed.")
