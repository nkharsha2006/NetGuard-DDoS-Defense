"""
Automated unit and regression tests for bidirectional flow extraction.
Covers:
- TCP flow extraction
- UDP flow extraction
- Forward and backward direction determination
- TCP flag counting (SYN, ACK, RST)
- First-packet duplication in packet length calculation
- Flow duration calculation
- Flow expiration (idle and active timeouts)
- Discarding zero-duration flows
- Regression: Rejection of non-TCP/UDP packets (ICMP, IGMP)
"""

import math
import pytest
from scapy.all import IP, TCP, UDP, ICMP, Raw

from src.live_flow_extractor import LiveFlowExtractor, MODEL_FEATURES


def make_tcp(src, dst, sport, dport, flags, time_val, payload=b""):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    if payload:
        pkt = pkt / Raw(load=payload)
    pkt.time = time_val
    return pkt


def make_udp(src, dst, sport, dport, time_val, payload=b""):
    pkt = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    if payload:
        pkt = pkt / Raw(load=payload)
    pkt.time = time_val
    return pkt


def make_icmp(src, dst, time_val):
    pkt = IP(src=src, dst=dst) / ICMP()
    pkt.time = time_val
    return pkt


def test_tcp_flow_extraction_and_direction():
    extractor = LiveFlowExtractor()

    # Flow 1: 10.0.0.1:1000 -> 10.0.0.2:80 (SYN)
    # Forward endpoint should be 10.0.0.1:1000
    p1 = make_tcp("10.0.0.1", "10.0.0.2", 1000, 80, "S", 100.0)
    # Flow 1 reverse: 10.0.0.2:80 -> 10.0.0.1:1000 (SYN-ACK)
    p2 = make_tcp("10.0.0.2", "10.0.0.1", 80, 1000, "SA", 100.1)
    # Flow 1 forward: 10.0.0.1:1000 -> 10.0.0.2:80 (ACK + 10 bytes payload)
    p3 = make_tcp("10.0.0.1", "10.0.0.2", 1000, 80, "A", 100.2, payload=b"1234567890")
    # Flow 1 reverse: 10.0.0.2:80 -> 10.0.0.1:1000 (RST-ACK)
    p4 = make_tcp("10.0.0.2", "10.0.0.1", 80, 1000, "RA", 100.3)

    for p in [p1, p2, p3, p4]:
        extractor.add_packet(p)

    windows = extractor.close()
    assert len(windows) == 1
    w = windows[0]

    assert w["flow_count"] == 1
    assert w["total_fwd_packets_sum"] == 2
    assert w["total_backward_packets_sum"] == 2
    assert w["syn_flag_count_sum"] == 2
    assert w["ack_flag_count_sum"] == 3
    assert w["rst_flag_count_sum"] == 1
    # Duration: 100.3 - 100.0 = 0.3s = 300,000 microseconds
    assert math.isclose(w["flow_duration_mean"], 300000.0, rel_tol=1e-5)


def test_udp_flow_extraction():
    extractor = LiveFlowExtractor()

    # UDP request: 192.168.1.5:53000 -> 8.8.8.8:53 (40 bytes payload)
    p1 = make_udp("192.168.1.5", "8.8.8.8", 53000, 53, 200.0, payload=b"A" * 40)
    # UDP response: 8.8.8.8:53 -> 192.168.1.5:53000 (80 bytes payload)
    p2 = make_udp("8.8.8.8", "192.168.1.5", 53, 53000, 200.05, payload=b"B" * 80)

    extractor.add_packet(p1)
    extractor.add_packet(p2)

    windows = extractor.close()
    assert len(windows) == 1
    w = windows[0]

    assert w["flow_count"] == 1
    assert w["total_fwd_packets_sum"] == 1
    assert w["total_backward_packets_sum"] == 1
    assert math.isclose(w["flow_duration_mean"], 50000.0, rel_tol=1e-5)
    # pps: 2 packets / 0.05s = 40.0
    assert math.isclose(w["flow_packets_per_second_mean"], 40.0, rel_tol=1e-5)
    # bps: 120 bytes / 0.05s = 2400.0
    assert math.isclose(w["flow_bytes_per_second_mean"], 2400.0, rel_tol=1e-5)


def test_packet_length_mean_double_addition_formula():
    """Verify CICFlowMeter's first-packet double-addition artifact in packet length mean."""
    extractor = LiveFlowExtractor()

    # Packet 1 (fwd): 100 bytes payload
    p1 = make_tcp("1.1.1.1", "2.2.2.2", 100, 200, "PA", 300.0, payload=b"x" * 100)
    # Packet 2 (bwd): 200 bytes payload
    p2 = make_tcp("2.2.2.2", "1.1.1.1", 200, 100, "PA", 300.1, payload=b"y" * 200)

    extractor.add_packet(p1)
    extractor.add_packet(p2)

    windows = extractor.close()
    assert len(windows) == 1
    w = windows[0]

    # Total payload = 300. First packet = 100.
    # Expected: (300 + 100) / (2 + 1) = 400 / 3 = 133.33333333333334
    expected_mean = (100 + 200 + 100) / (2 + 1)
    assert math.isclose(w["packet_length_mean"], expected_mean, rel_tol=1e-6)


def test_zero_duration_flows_discarded():
    """Single packet flows (duration = 0) must be discarded to prevent inf rates."""
    extractor = LiveFlowExtractor()

    # Single TCP SYN packet
    p1 = make_tcp("10.0.0.1", "10.0.0.2", 5000, 80, "S", 400.0)
    extractor.add_packet(p1)

    windows = extractor.close()
    assert len(windows) == 0  # No valid flows to emit

    stats = extractor.get_statistics()
    assert stats["flows_started"] == 1
    assert stats["flows_completed"] == 1
    assert stats["flows_discarded_invalid"] == 1
    assert stats["single_packet_zero_duration_flows"] == 1
    assert stats["windows_emitted"] == 0


def test_icmp_and_non_tcp_udp_rejection_regression():
    """Regression test: ICMP packets must be ignored and not create dummy flows."""
    extractor = LiveFlowExtractor()

    # Send 5 ICMP echo requests
    for i in range(5):
        pkt = make_icmp("192.168.1.1", "192.168.1.2", 500.0 + i * 0.1)
        extractor.add_packet(pkt)

    windows = extractor.close()
    assert len(windows) == 0

    stats = extractor.get_statistics()
    assert stats["packets_ignored"] == 5
    assert stats["flows_started"] == 0
    assert stats["active_flows"] == 0


def test_idle_timeout_expiration():
    """Flows exceeding idle timeout must be expired and finalized."""
    extractor = LiveFlowExtractor(window_seconds=1.0, tcp_idle_timeout=5.0, udp_idle_timeout=5.0)

    # Packet 1 at t=600.0
    p1 = make_tcp("10.0.0.1", "10.0.0.2", 1234, 80, "S", 600.0)
    # Packet 2 at t=600.1
    p2 = make_tcp("10.0.0.2", "10.0.0.1", 80, 1234, "SA", 600.1)

    extractor.add_packet(p1)
    extractor.add_packet(p2)
    assert extractor.get_statistics()["active_flows"] == 1

    # At t=605.2 (idle duration > 5.0s), flow should expire
    windows = extractor.flush(now=605.2)
    assert len(windows) == 1
    assert windows[0]["flow_count"] == 1
    assert extractor.get_statistics()["active_flows"] == 0
