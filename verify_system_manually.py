"""
Manual Verification & Stress Test Tool
DDoS Protection System for Cloud-Based Infrastructure

Allows manual, safe testing of both normal network traffic and simulated DDoS attacks
without requiring external network tools or risking host instability.
"""

import sys
import time
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.ml_inference import MLInferenceEngine
from src.detection import ThresholdDetector


def run_manual_test_suite():
    print("\n" + "=" * 78)
    print("      DDoS PROTECTION SYSTEM — MANUAL VERIFICATION & DIAGNOSTIC SUITE")
    print("=" * 78)
    print("Testing ML Inference Engine and Threshold Detector against live traffic scenarios...")

    ml_engine = MLInferenceEngine()
    threshold_detector = ThresholdDetector(
        packet_rate_threshold=500.0,
        byte_rate_threshold=1_000_000.0,
        minimum_tcp_packets=50,
        minimum_syn_packets=50,
        syn_ratio_threshold=0.80,
    )

    test_scenarios = [
        {
            "name": "Scenario 1: Idle Background Traffic (Keepalive)",
            "description": "2 packets exchanged in background (NTP/DNS keepalive)",
            "expected_decision": "BENIGN",
            "ml_features": {
                "flow_count": 1.0,
                "flow_duration_mean": 200000.0,
                "total_fwd_packets_sum": 1.0,
                "total_backward_packets_sum": 1.0,
                "flow_packets_per_second_mean": 10.0,
                "flow_bytes_per_second_mean": 100.0,
                "packet_length_mean": 10.0,
                "syn_flag_count_sum": 0.0,
                "ack_flag_count_sum": 2.0,
                "rst_flag_count_sum": 0.0,
            },
            "threshold_features": {
                "packets_per_second": 2.0,
                "bytes_per_second": 200.0,
                "tcp_count": 2,
                "syn_count": 0,
                "unique_source_ips": 1,
            }
        },
        {
            "name": "Scenario 2: Normal Web Browsing (Opening YouTube / Website)",
            "description": "85 packets, bidirectional flow with standard ACK acknowledgments",
            "expected_decision": "BENIGN",
            "ml_features": {
                "flow_count": 8.0,
                "flow_duration_mean": 500000.0,
                "total_fwd_packets_sum": 38.0,
                "total_backward_packets_sum": 47.0,
                "flow_packets_per_second_mean": 170.0,
                "flow_bytes_per_second_mean": 45000.0,
                "packet_length_mean": 420.0,
                "syn_flag_count_sum": 4.0,
                "ack_flag_count_sum": 75.0,
                "rst_flag_count_sum": 0.0,
            },
            "threshold_features": {
                "packets_per_second": 85.0,
                "bytes_per_second": 45000.0,
                "tcp_count": 85,
                "syn_count": 4,
                "unique_source_ips": 3,
            }
        },
        {
            "name": "Scenario 3: Legitimate Heavy File Download (High Volume Normal)",
            "description": "650 packets/s incoming video/file data with standard TCP ACKs",
            "expected_decision": "BENIGN",
            "ml_features": {
                "flow_count": 3.0,
                "flow_duration_mean": 950000.0,
                "total_fwd_packets_sum": 150.0,
                "total_backward_packets_sum": 500.0,
                "flow_packets_per_second_mean": 650.0,
                "flow_bytes_per_second_mean": 750000.0,
                "packet_length_mean": 1150.0,
                "syn_flag_count_sum": 0.0,
                "ack_flag_count_sum": 620.0,
                "rst_flag_count_sum": 0.0,
            },
            "threshold_features": {
                "packets_per_second": 650.0,
                "bytes_per_second": 750000.0,
                "tcp_count": 650,
                "syn_count": 0,
                "unique_source_ips": 1,
            }
        },
        {
            "name": "Scenario 4: High-Volume SYN Flood Attack (DDoS)",
            "description": "3,000 SYN packets sent with spoofed IPs, 0 ACKs returned",
            "expected_decision": "ATTACK",
            "ml_features": {
                "flow_count": 3000.0,
                "flow_duration_mean": 100.0,
                "total_fwd_packets_sum": 3000.0,
                "total_backward_packets_sum": 0.0,
                "flow_packets_per_second_mean": 50000.0,
                "flow_bytes_per_second_mean": 0.0,
                "packet_length_mean": 0.0,
                "syn_flag_count_sum": 3000.0,
                "ack_flag_count_sum": 0.0,
                "rst_flag_count_sum": 0.0,
            },
            "threshold_features": {
                "packets_per_second": 3000.0,
                "bytes_per_second": 180000.0,
                "tcp_count": 3000,
                "syn_count": 3000,
                "unique_source_ips": 250,
            }
        },
        {
            "name": "Scenario 5: UDP Reflection & Amplification Flood (DDoS)",
            "description": "10,000 UDP packets/s with oversized 1,200-byte payloads",
            "expected_decision": "ATTACK",
            "ml_features": {
                "flow_count": 10000.0,
                "flow_duration_mean": 150.0,
                "total_fwd_packets_sum": 10000.0,
                "total_backward_packets_sum": 0.0,
                "flow_packets_per_second_mean": 150000.0,
                "flow_bytes_per_second_mean": 120000000.0,
                "packet_length_mean": 1200.0,
                "syn_flag_count_sum": 0.0,
                "ack_flag_count_sum": 0.0,
                "rst_flag_count_sum": 0.0,
            },
            "threshold_features": {
                "packets_per_second": 10000.0,
                "bytes_per_second": 12000000.0,
                "tcp_count": 0,
                "syn_count": 0,
                "unique_source_ips": 50,
            }
        },
    ]

    print("\n" + "-" * 78)
    for idx, scenario in enumerate(test_scenarios, start=1):
        print(f"\n[{idx}/5] {scenario['name']}")
        print(f"     Details  : {scenario['description']}")
        print(f"     Expected : {scenario['expected_decision']}")

        # 1. Threshold Detection
        threshold_res = threshold_detector.analyze(scenario["threshold_features"])
        is_suspicious = threshold_res["status"] == "SUSPICIOUS"
        threshold_text = f"ALERT ({', '.join(threshold_res['alerts'])})" if is_suspicious else "NORMAL"

        # 2. ML Ensemble Classification
        ml_res = ml_engine.classify_window(scenario["ml_features"], min_ddos_packets=50)
        ml_decision = ml_res["prediction"]
        confidence = ml_res["confidence"] * 100

        # Status match check
        success = (ml_decision == scenario["expected_decision"])
        verdict = "PASSED (CORRECT)" if success else "FAILED"

        print(f"     -> Threshold Detector : {threshold_text}")
        print(f"     -> ML Ensemble Engine : {ml_decision} (Confidence: {confidence:.1f}%) | {ml_res['status']}")
        print(f"     -> Overall Verdict    : {verdict}")

    print("\n" + "=" * 78)
    print(" All manual verification scenarios evaluated.")
    print("=" * 78)


if __name__ == "__main__":
    run_manual_test_suite()
