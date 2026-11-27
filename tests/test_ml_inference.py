"""
Unit tests for Machine Learning Inference Engine.
Covers:
- Loading saved Random Forest and SVC model bundles
- Exact feature ordering and count
- Class label verification ('ATTACK', 'BENIGN')
- Prediction probabilities for Random Forest
- Decision score direction for SVC
- Input validation (missing features, negative features, non-finite values)
- Synthetic attack and benign scenarios
"""

import math
import pytest
import numpy as np

from src.ml_inference import MLInferenceEngine, MODEL_FEATURES


@pytest.fixture(scope="module")
def ml_engine():
    return MLInferenceEngine()


def test_models_loaded_and_features_ordered(ml_engine):
    assert "Random Forest" in ml_engine.models
    assert "SVC" in ml_engine.models

    for name in ["Random Forest", "SVC"]:
        features = ml_engine.models[name]["feature_columns"]
        assert features == MODEL_FEATURES
        assert len(features) == 10

        model = ml_engine.models[name]["model"]
        classes = list(model.classes_)
        assert classes == ["ATTACK", "BENIGN"]


def test_prepare_features_validation(ml_engine):
    # Valid sample
    valid = {f: 10.0 for f in MODEL_FEATURES}
    df = ml_engine.prepare_features(valid)
    assert df.shape == (1, 10)
    assert list(df.columns) == MODEL_FEATURES

    # Missing feature
    missing = {f: 10.0 for f in MODEL_FEATURES if f != "flow_count"}
    with pytest.raises(ValueError, match="Missing ML features"):
        ml_engine.prepare_features(missing)

    # Negative feature
    negative = dict(valid)
    negative["flow_count"] = -1.0
    with pytest.raises(ValueError, match="Negative value"):
        ml_engine.prepare_features(negative)

    # Non-finite feature
    non_finite = dict(valid)
    non_finite["flow_duration_mean"] = float("nan")
    with pytest.raises(ValueError, match="Non-finite value"):
        ml_engine.prepare_features(non_finite)


def test_synthetic_attack_scenario(ml_engine):
    # Distinct high-volume DDoS pattern
    attack_features = {
        "flow_count": 1000.0,
        "flow_duration_mean": 50000.0,
        "total_fwd_packets_sum": 20000.0,
        "total_backward_packets_sum": 100.0,
        "flow_packets_per_second_mean": 500000.0,
        "flow_bytes_per_second_mean": 100000000.0,
        "packet_length_mean": 400.0,
        "syn_flag_count_sum": 100.0,
        "ack_flag_count_sum": 0.0,
        "rst_flag_count_sum": 0.0,
    }

    results = ml_engine.predict(attack_features)

    assert results["Random Forest"]["prediction"] == "ATTACK"
    assert results["Random Forest"]["attack_probability"] > 0.90
    assert results["SVC"]["prediction"] == "ATTACK"
    assert results["SVC"]["decision_score"] < 0  # Negative favors ATTACK


def test_classify_window_low_volume_gating(ml_engine):
    # Low-volume idle keepalive (5 packets total)
    low_volume_features = {
        "flow_count": 1.0,
        "flow_duration_mean": 300.0,
        "total_fwd_packets_sum": 3.0,
        "total_backward_packets_sum": 2.0,
        "flow_packets_per_second_mean": 15000.0,
        "flow_bytes_per_second_mean": 200000.0,
        "packet_length_mean": 20.0,
        "syn_flag_count_sum": 0.0,
        "ack_flag_count_sum": 5.0,
        "rst_flag_count_sum": 0.0,
    }

    result = ml_engine.classify_window(low_volume_features, min_ddos_packets=50)

    assert result["prediction"] == "BENIGN"
    assert result["is_gated"] is True
    assert result["confidence"] == 1.0


def test_classify_window_high_volume_attack(ml_engine):
    # Massive flood attack
    attack_features = {
        "flow_count": 5000.0,
        "flow_duration_mean": 100.0,
        "total_fwd_packets_sum": 10000.0,
        "total_backward_packets_sum": 0.0,
        "flow_packets_per_second_mean": 200000.0,
        "flow_bytes_per_second_mean": 150000000.0,
        "packet_length_mean": 1200.0,
        "syn_flag_count_sum": 0.0,
        "ack_flag_count_sum": 0.0,
        "rst_flag_count_sum": 0.0,
    }

    result = ml_engine.classify_window(attack_features, min_ddos_packets=50)

    assert result["prediction"] == "ATTACK"
    assert result["is_gated"] is False
    assert result["confidence"] > 0.90

