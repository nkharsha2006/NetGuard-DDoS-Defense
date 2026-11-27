from pathlib import Path
from tempfile import TemporaryDirectory

from src.database import TrafficDatabase

features = {
    "window_start": 1793700000.0,
    "window_seconds": 1.0,
    "flow_count": 10,
    "flow_duration_mean": 50000.0,
    "total_fwd_packets_sum": 100,
    "total_backward_packets_sum": 80,
    "flow_packets_per_second_mean": 20.0,
    "flow_bytes_per_second_mean": 15000.0,
    "packet_length_mean": 750.0,
    "syn_flag_count_sum": 10,
    "ack_flag_count_sum": 80,
    "rst_flag_count_sum": 0,
}

results = {
    "Random Forest": {
        "prediction": "ATTACK",
        "status": "SUCCESS",
        "attack_probability": 0.95,
    },
    "SVC": {
        "prediction": "ATTACK",
        "status": "SUCCESS",
        "decision_score": 1.25,
        "decision_score_favors": "ATTACK",
    },
}

with TemporaryDirectory() as temp_dir:
    db_path = Path(temp_dir) / "ml_test.db"
    db = TrafficDatabase(db_path)

    record_id = db.insert_ml_prediction(
        features=features,
        results=results,
        description="Database logging test",
        combined_prediction="ATTACK",
    )

    saved = db.get_recent_ml_predictions(limit=1)[0]

    print("Inserted record ID:", record_id)
    print("Saved flow count:", saved["flow_count"])
    print("Random Forest:", saved["random_forest_prediction"])
    print("SVC:", saved["svc_prediction"])
    print("Combined prediction:", saved["combined_prediction"])
    print("Models agree:", saved["models_agree"])

    db.close()
