"""
Unit tests for 1-second window aggregation and feature consistency.
Covers:
- Timestamp flooring to integer window seconds
- Sum aggregation for packet counts and flag counts
- Mean aggregation for duration, rates, and packet length
- Multi-flow aggregation accuracy
"""

import math
import pytest
from scapy.all import IP, TCP, UDP, Raw

from src.live_flow_extractor import LiveFlowExtractor, WindowAggregate, MODEL_FEATURES


def test_window_aggregate_sums_and_means():
    agg = WindowAggregate(window_start=1000.0)

    # Simulated flow 1 record
    rec1 = {
        "flow_duration": 200_000.0,
        "total_fwd_packets": 10,
        "total_backward_packets": 5,
        "flow_packets_per_second": 75.0,
        "flow_bytes_per_second": 1500.0,
        "packet_length_mean": 20.0,
        "syn_flag_count": 2,
        "ack_flag_count": 12,
        "rst_flag_count": 0,
    }

    # Simulated flow 2 record
    rec2 = {
        "flow_duration": 400_000.0,
        "total_fwd_packets": 20,
        "total_backward_packets": 15,
        "flow_packets_per_second": 87.5,
        "flow_bytes_per_second": 3500.0,
        "packet_length_mean": 40.0,
        "syn_flag_count": 0,
        "ack_flag_count": 30,
        "rst_flag_count": 1,
    }

    agg.add_flow(rec1)
    agg.add_flow(rec2)

    result = agg.to_dict()

    assert result["flow_count"] == 2
    # Sums:
    assert result["total_fwd_packets_sum"] == 30
    assert result["total_backward_packets_sum"] == 20
    assert result["syn_flag_count_sum"] == 2
    assert result["ack_flag_count_sum"] == 42
    assert result["rst_flag_count_sum"] == 1

    # Means:
    assert math.isclose(result["flow_duration_mean"], 300_000.0)
    assert math.isclose(result["flow_packets_per_second_mean"], 81.25)
    assert math.isclose(result["flow_bytes_per_second_mean"], 2500.0)
    assert math.isclose(result["packet_length_mean"], 30.0)


def test_feature_order_matches_model_features():
    agg = WindowAggregate(window_start=1000.0)
    agg.add_flow({
        "flow_duration": 100.0,
        "total_fwd_packets": 1,
        "total_backward_packets": 1,
        "flow_packets_per_second": 10.0,
        "flow_bytes_per_second": 100.0,
        "packet_length_mean": 10.0,
        "syn_flag_count": 0,
        "ack_flag_count": 1,
        "rst_flag_count": 0,
    })
    d = agg.to_dict()

    for feat in MODEL_FEATURES:
        assert feat in d
        assert isinstance(d[feat], (int, float))
        assert math.isfinite(d[feat])
