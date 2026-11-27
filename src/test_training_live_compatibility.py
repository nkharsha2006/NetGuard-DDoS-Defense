
"""
Training vs Live Feature Compatibility Test

Validates:
1. Feature names and order.
2. Bidirectional TCP and UDP flow extraction.
3. Payload-byte rate calculations.
4. CICFlowMeter-inspired first-packet adjustment.
5. One-second window aggregation.
6. Single-packet zero-duration flow rejection.
7. Multi-packet zero-duration flow rejection.
8. Invalid flows do not contaminate valid ML windows.

This is a synthetic validation.
It does not prove exact CICFlowMeter equivalence.
"""

import math
import sys
from pathlib import Path

from scapy.all import IP, TCP, UDP, Raw

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.live_flow_extractor import LiveFlowExtractor, MODEL_FEATURES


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


def create_tcp_packet(
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    flags,
    timestamp,
    payload=b"",
):
    packet = (
        IP(src=source_ip, dst=destination_ip)
        / TCP(
            sport=source_port,
            dport=destination_port,
            flags=flags,
        )
    )

    if payload:
        packet = packet / Raw(load=payload)

    packet.time = timestamp
    return packet


def create_udp_packet(
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    timestamp,
    payload=b"",
):
    packet = (
        IP(src=source_ip, dst=destination_ip)
        / UDP(
            sport=source_port,
            dport=destination_port,
        )
    )

    if payload:
        packet = packet / Raw(load=payload)

    packet.time = timestamp
    return packet


def create_extractor():
    return LiveFlowExtractor(
        window_seconds=1.0,
        tcp_idle_timeout=30.0,
        udp_idle_timeout=2.0,
        active_timeout=120.0,
    )


def assert_close(actual, expected, feature):
    if not math.isclose(
        actual,
        expected,
        rel_tol=1e-6,
        abs_tol=1e-6,
    ):
        raise AssertionError(
            f"{feature}: expected {expected}, got {actual}"
        )


def test_synthetic_training_live_compatibility():

    assert MODEL_FEATURES == EXPECTED_FEATURES

    extractor = create_extractor()

    packets = [
        # TCP flow: 2 forward packets, 1 backward packet.
        create_tcp_packet(
            "10.0.0.1",
            "10.0.0.2",
            12345,
            80,
            "S",
            1000.1,
        ),

        create_tcp_packet(
            "10.0.0.2",
            "10.0.0.1",
            80,
            12345,
            "SA",
            1000.2,
        ),

        create_tcp_packet(
            "10.0.0.1",
            "10.0.0.2",
            12345,
            80,
            "PA",
            1000.3,
            b"hello",
        ),

        # UDP flow: 1 forward packet, 1 backward packet.
        create_udp_packet(
            "10.0.0.3",
            "10.0.0.4",
            5000,
            53,
            1000.15,
            b"test",
        ),

        create_udp_packet(
            "10.0.0.4",
            "10.0.0.3",
            53,
            5000,
            1000.25,
            b"ok",
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    windows = extractor.close()

    assert len(windows) == 1

    result = windows[0]

    tcp_duration = 1000.3 - 1000.1
    tcp_packet_count = 3
    tcp_payload_bytes = 5

    tcp_packets_per_second = (
        tcp_packet_count / tcp_duration
    )

    tcp_bytes_per_second = (
        tcp_payload_bytes / tcp_duration
    )

    tcp_packet_length_mean = (
        tcp_payload_bytes + 0
    ) / (tcp_packet_count + 1)

    udp_duration = 1000.25 - 1000.15
    udp_packet_count = 2
    udp_payload_bytes = 4 + 2

    udp_packets_per_second = (
        udp_packet_count / udp_duration
    )

    udp_bytes_per_second = (
        udp_payload_bytes / udp_duration
    )

    udp_packet_length_mean = (
        udp_payload_bytes + 4
    ) / (udp_packet_count + 1)

    expected = {
        "flow_count": 2,

        "flow_duration_mean": (
            tcp_duration + udp_duration
        ) * 1_000_000 / 2,

        "total_fwd_packets_sum": 3,

        "total_backward_packets_sum": 2,

        "flow_packets_per_second_mean": (
            tcp_packets_per_second
            + udp_packets_per_second
        ) / 2,

        "flow_bytes_per_second_mean": (
            tcp_bytes_per_second
            + udp_bytes_per_second
        ) / 2,

        "packet_length_mean": (
            tcp_packet_length_mean
            + udp_packet_length_mean
        ) / 2,

        "syn_flag_count_sum": 2,

        "ack_flag_count_sum": 2,

        "rst_flag_count_sum": 0,
    }

    for feature in EXPECTED_FEATURES:
        assert_close(
            float(result[feature]),
            float(expected[feature]),
            feature,
        )

    for feature in EXPECTED_FEATURES:
        assert math.isfinite(float(result[feature]))

    print("[PASS] Feature names and order match")
    print("[PASS] Bidirectional TCP and UDP flows")
    print("[PASS] Payload-byte rate calculations")
    print("[PASS] First-packet adjustment")
    print("[PASS] One-second aggregation")
    print("[PASS] All ten feature values match expected values")


def test_single_packet_zero_duration_flow_is_discarded():

    extractor = create_extractor()

    packet = create_udp_packet(
        "10.1.0.1",
        "10.1.0.2",
        5001,
        53,
        2000.1,
        b"single",
    )

    extractor.add_packet(packet)

    windows = extractor.close()
    stats = extractor.get_statistics()

    assert windows == []

    assert stats["zero_duration_flows"] == 1
    assert stats["single_packet_zero_duration_flows"] == 1
    assert stats["multi_packet_zero_duration_flows"] == 0
    assert stats["flows_discarded_invalid"] == 1
    assert stats["flows_completed"] == 1
    assert stats["windows_emitted"] == 0

    assert stats["active_flows"] == 0
    assert stats["pending_windows"] == 0

    print("[PASS] Single-packet zero-duration flow discarded")


def test_multi_packet_zero_duration_flow_is_discarded():

    extractor = create_extractor()

    packets = [
        create_udp_packet(
            "10.2.0.1",
            "10.2.0.2",
            5002,
            53,
            3000.1,
            b"first",
        ),

        create_udp_packet(
            "10.2.0.1",
            "10.2.0.2",
            5002,
            53,
            3000.1,
            b"second",
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    windows = extractor.close()
    stats = extractor.get_statistics()

    assert windows == []

    assert stats["zero_duration_flows"] == 1
    assert stats["single_packet_zero_duration_flows"] == 0
    assert stats["multi_packet_zero_duration_flows"] == 1
    assert stats["flows_discarded_invalid"] == 1
    assert stats["flows_completed"] == 1
    assert stats["windows_emitted"] == 0

    assert stats["active_flows"] == 0
    assert stats["pending_windows"] == 0

    print("[PASS] Multi-packet zero-duration flow discarded")


def test_invalid_flows_do_not_contaminate_valid_window():

    extractor = create_extractor()

    packets = [
        # Invalid single-packet flow.
        create_udp_packet(
            "10.3.0.1",
            "10.3.0.2",
            5003,
            53,
            4000.1,
            b"single",
        ),

        # Invalid multi-packet flow: identical timestamps.
        create_udp_packet(
            "10.3.0.3",
            "10.3.0.4",
            5004,
            53,
            4000.1,
            b"first",
        ),

        create_udp_packet(
            "10.3.0.3",
            "10.3.0.4",
            5004,
            53,
            4000.1,
            b"second",
        ),

        # Valid flow: two packets with a positive duration.
        create_udp_packet(
            "10.3.0.5",
            "10.3.0.6",
            5005,
            53,
            4000.1,
            b"valid",
        ),

        create_udp_packet(
            "10.3.0.5",
            "10.3.0.6",
            5005,
            53,
            4000.3,
            b"flow",
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    windows = extractor.close()
    stats = extractor.get_statistics()

    assert len(windows) == 1

    result = windows[0]

    # Only the valid flow should contribute to the window.
    assert result["flow_count"] == 1
    assert result["total_fwd_packets_sum"] == 2
    assert result["total_backward_packets_sum"] == 0

    for feature in EXPECTED_FEATURES:
        assert math.isfinite(float(result[feature]))

    assert stats["zero_duration_flows"] == 2
    assert stats["single_packet_zero_duration_flows"] == 1
    assert stats["multi_packet_zero_duration_flows"] == 1

    assert stats["flows_discarded_invalid"] == 2
    assert stats["flows_completed"] == 3
    assert stats["windows_emitted"] == 1

    assert stats["active_flows"] == 0
    assert stats["pending_windows"] == 0

    print("[PASS] Invalid flows do not contaminate valid ML windows")


def run_all_checks():

    test_synthetic_training_live_compatibility()
    test_single_packet_zero_duration_flow_is_discarded()
    test_multi_packet_zero_duration_flow_is_discarded()
    test_invalid_flows_do_not_contaminate_valid_window()

    print("\nSYNTHETIC COMPATIBILITY RESULTS")
    print("=" * 55)
    print("All training/live compatibility checks passed.")
    print(
        "Exact CICFlowMeter equivalence still requires "
        "same-PCAP validation."
    )
    print("=" * 55)


if __name__ == "__main__":
    run_all_checks()
