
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


def make_tcp_packet(
    src, dst, sport, dport, flags, timestamp, payload=b""
):
    packet = (
        IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags=flags)
    )

    if payload:
        packet = packet / Raw(load=payload)

    packet.time = timestamp
    return packet


def make_udp_packet(
    src, dst, sport, dport, timestamp, payload=b""
):
    packet = (
        IP(src=src, dst=dst)
        / UDP(sport=sport, dport=dport)
    )

    if payload:
        packet = packet / Raw(load=payload)

    packet.time = timestamp
    return packet


def test_feature_names():
    assert MODEL_FEATURES == EXPECTED_FEATURES


def test_tcp_flow():
    extractor = LiveFlowExtractor()

    packets = [
        make_tcp_packet(
            "192.168.1.10", "192.168.1.20",
            1234, 80, "S", 1000.0
        ),
        make_tcp_packet(
            "192.168.1.20", "192.168.1.10",
            80, 1234, "SA", 1000.1
        ),
        make_tcp_packet(
            "192.168.1.10", "192.168.1.20",
            1234, 80, "A", 1000.2
        ),
        make_tcp_packet(
            "192.168.1.20", "192.168.1.10",
            80, 1234, "RA", 1000.3
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    output = extractor.close()

    assert len(output) == 1

    result = output[0]

    assert result["flow_count"] == 1
    assert result["total_fwd_packets_sum"] == 2
    assert result["total_backward_packets_sum"] == 2
    assert result["syn_flag_count_sum"] == 2
    assert result["ack_flag_count_sum"] == 3
    assert result["rst_flag_count_sum"] == 1
    assert abs(result["flow_duration_mean"] - 300000) < 1


def test_udp_flow():
    extractor = LiveFlowExtractor()

    packets = [
        make_udp_packet(
            "192.168.1.10", "192.168.1.20",
            5000, 53, 2000.0
        ),
        make_udp_packet(
            "192.168.1.20", "192.168.1.10",
            53, 5000, 2000.1
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    output = extractor.close()

    assert len(output) == 1

    result = output[0]

    assert result["flow_count"] == 1
    assert result["total_fwd_packets_sum"] == 1
    assert result["total_backward_packets_sum"] == 1
    assert abs(result["flow_duration_mean"] - 100000) < 1


def test_zero_duration_flow_is_discarded():
    extractor = LiveFlowExtractor()

    packet = make_tcp_packet(
        "10.0.0.1", "10.0.0.2",
        1111, 80, "S", 3000.0
    )

    extractor.add_packet(packet)
    output = extractor.close()

    assert output == []

    stats = extractor.get_statistics()

    assert stats["flows_started"] == 1
    assert stats["flows_completed"] == 1
    assert stats["flows_discarded_invalid"] == 1
    assert stats["windows_emitted"] == 0


def test_multiple_flows():
    extractor = LiveFlowExtractor()

    packets = [
        make_tcp_packet(
            "10.0.0.1", "10.0.0.2",
            1001, 80, "S", 4000.0
        ),
        make_tcp_packet(
            "10.0.0.1", "10.0.0.2",
            1001, 80, "RA", 4000.1
        ),
        make_udp_packet(
            "10.0.0.3", "10.0.0.4",
            2001, 53, 4000.2
        ),
        make_udp_packet(
            "10.0.0.4", "10.0.0.3",
            53, 2001, 4000.3
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    output = extractor.close()

    assert len(output) == 1

    result = output[0]

    assert result["flow_count"] == 2
    assert result["total_fwd_packets_sum"] == 3
    assert result["total_backward_packets_sum"] == 1


def test_statistics_for_discarded_flow():
    extractor = LiveFlowExtractor()

    packet = make_tcp_packet(
        "10.0.0.1", "10.0.0.2",
        1234, 80, "S", 5000.0
    )

    extractor.add_packet(packet)
    extractor.close()

    stats = extractor.get_statistics()

    assert stats["packets_processed"] == 1
    assert stats["flows_started"] == 1
    assert stats["flows_completed"] == 1
    assert stats["flows_discarded_invalid"] == 1
    assert stats["windows_emitted"] == 0
    assert stats["active_flows"] == 0
    assert stats["pending_windows"] == 0


def test_tcp_payload_bytes():
    extractor = LiveFlowExtractor()

    packets = [
        make_tcp_packet(
            "10.0.0.1", "10.0.0.2",
            1234, 80, "S", 6000.0
        ),
        make_tcp_packet(
            "10.0.0.1", "10.0.0.2",
            1234, 80, "PA", 6000.1, b"HELLO"
        ),
        make_tcp_packet(
            "10.0.0.2", "10.0.0.1",
            80, 1234, "A", 6000.2, b"OK"
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    output = extractor.close()

    assert len(output) == 1

    result = output[0]

    # 5 + 2 payload bytes, divided by 0.2 seconds.
    assert abs(
        result["flow_bytes_per_second_mean"] - 35.0
    ) < 1e-6

    assert result["total_fwd_packets_sum"] == 2
    assert result["total_backward_packets_sum"] == 1


def test_tcp_fin_requires_both_directions():
    extractor = LiveFlowExtractor()

    packets = [
        make_tcp_packet(
            "10.0.0.1", "10.0.0.2",
            1234, 80, "FA", 7000.0
        ),
    ]

    extractor.add_packet(packets[0])

    # One FIN is not sufficient to close the TCP flow.
    assert extractor.get_statistics()["active_flows"] == 1

    reverse_fin = make_tcp_packet(
        "10.0.0.2", "10.0.0.1",
        80, 1234, "FA", 7000.1
    )

    extractor.add_packet(reverse_fin)

    assert extractor.get_statistics()["active_flows"] == 0

    output = extractor.close()

    assert len(output) == 1
    assert output[0]["flow_count"] == 1


def test_feature_values_are_finite():
    extractor = LiveFlowExtractor()

    packets = [
        make_udp_packet(
            "10.0.0.1", "10.0.0.2",
            1234, 53, 8000.0, b"query"
        ),
        make_udp_packet(
            "10.0.0.2", "10.0.0.1",
            53, 1234, 8000.2, b"reply"
        ),
    ]

    for packet in packets:
        extractor.add_packet(packet)

    output = extractor.close()

    assert len(output) == 1

    for feature in EXPECTED_FEATURES:
        assert isinstance(output[0][feature], (int, float))
        assert __import__("math").isfinite(
            output[0][feature]
        )


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
