
from pathlib import Path
from src.database import TrafficDatabase

TEST_DB = Path("data/ml_timestamp_test.db")

if TEST_DB.exists():
    TEST_DB.unlink()

db = TrafficDatabase(TEST_DB)

features = {
    "window_start": "2026-11-03 06:45:34",
    "window_seconds": 1.0,
    "flow_count": 10,
    "flow_duration_mean": 2.5,
    "total_fwd_packets_sum": 100,
    "total_backward_packets_sum": 80,
    "flow_packets_per_second_mean": 12.5,
    "flow_bytes_per_second_mean": 1500.0,
    "packet_length_mean": 120.0,
    "syn_flag_count_sum": 5,
    "ack_flag_count_sum": 20,
    "rst_flag_count_sum": 0,
}

results = {
    "Random Forest": {
        "prediction": "ATTACK",
        "status": "success",
        "attack_probability": 0.95,
    },
    "SVC": {
        "prediction": "ATTACK",
        "status": "success",
        "decision_score": 1.25,
        "decision_score_favors": "ATTACK",
    },
}

try:
    record_id = db.insert_ml_prediction(
        features=features,
        results=results,
        description="Formatted timestamp insertion test",
        combined_prediction="ATTACK",
    )

    saved = db.get_recent_ml_predictions(limit=1)[0]

    print("Insertion successful")
    print("Record ID:", record_id)
    print("Stored timestamp:", saved["window_start"])
    print("Flow count:", saved["flow_count"])
    print("Random Forest:", saved["random_forest_prediction"])
    print("SVC:", saved["svc_prediction"])
    print("Combined prediction:", saved["combined_prediction"])
    print("Models agree:", saved["models_agree"])

finally:
    db.close()
