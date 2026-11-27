
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent),
)

from scapy.all import IP, IPv6, TCP, UDP

from source_tracker import SourceTracker


PROTECTED_IP = "192.168.1.10"
SOURCE_IP = "192.168.1.20"


def make_tcp_packet(
    source=SOURCE_IP,
    destination=PROTECTED_IP,
    destination_port=80,
):
    return (
        IP(src=source, dst=destination)
        / TCP(sport=50000, dport=destination_port)
    )


def make_udp_packet():
    return (
        IP(src=SOURCE_IP, dst=PROTECTED_IP)
        / UDP(sport=50000, dport=53)
    )


def test_protected_destination_filter():
    tracker = SourceTracker(
        protected_ips=[PROTECTED_IP]
    )

    packet = make_tcp_packet(
        destination="192.168.1.99"
    )

    result = tracker.add_packet(
        packet,
        timestamp=1000.0,
    )

    assert result is None
    assert tracker.get_source_count() == 0


def test_default_add_packet_returns_statistics():
    tracker = SourceTracker(
        protected_ips=[PROTECTED_IP]
    )

    result = tracker.add_packet(
        make_tcp_packet(),
        timestamp=1000.0,
    )

    assert result is not None
    assert result["source_ip"] == SOURCE_IP
    assert result["network_packets"] == 1
    assert result["web_packets"] == 1
    assert result["protocol_packets"]["TCP"] == 1


def test_fast_mode_updates_counters_without_aggregation():
    tracker = SourceTracker(
        protected_ips=[PROTECTED_IP]
    )

    # If fast mode tries to calculate statistics, this test fails.
    tracker.get_source_stats = lambda *args, **kwargs: (
        (_ for _ in ()).throw(
            AssertionError("Unexpected statistics aggregation")
        )
    )

    result = tracker.add_packet(
        make_tcp_packet(),
        timestamp=1000.0,
        return_stats=False,
    )

    assert result is None
    assert tracker.get_source_count() == 1

    state = tracker.sources[SOURCE_IP]
    assert state.buckets[1000].packets == 1
    assert state.buckets[1000].web_packets == 1


def test_ssh_and_udp_tracking():
    tracker = SourceTracker(
        protected_ips=[PROTECTED_IP]
    )

    tracker.add_packet(
        make_tcp_packet(destination_port=22),
        timestamp=1000.0,
        return_stats=False,
    )

    tracker.add_packet(
        make_udp_packet(),
        timestamp=1000.0,
        return_stats=False,
    )

    stats = tracker.get_source_stats(
        SOURCE_IP,
        current_time=1000.0,
    )

    assert stats["network_packets"] == 2
    assert stats["ssh_packets"] == 1
    assert stats["protocol_packets"]["TCP"] == 1
    assert stats["protocol_packets"]["UDP"] == 1


def test_rolling_window_expiration():
    tracker = SourceTracker(
        protected_ips=[PROTECTED_IP],
        window_seconds=2,
    )

    tracker.add_packet(
        make_tcp_packet(),
        timestamp=1000.0,
        return_stats=False,
    )

    tracker.add_packet(
        make_tcp_packet(),
        timestamp=1003.0,
        return_stats=False,
    )

    stats = tracker.get_source_stats(
        SOURCE_IP,
        current_time=1003.0,
    )

    assert stats is not None
    assert stats["network_packets"] == 1
    assert stats["web_packets"] == 1


def test_ipv6_tracking():
    tracker = SourceTracker(
        protected_ips=["2001:db8::10"]
    )

    packet = (
        IPv6(
            src="2001:db8::20",
            dst="2001:db8::10",
        )
        / TCP(sport=50000, dport=443)
    )

    result = tracker.add_packet(
        packet,
        timestamp=1000.0,
    )

    assert result is not None
    assert result["source_ip"] == "2001:db8::20"
    assert result["web_packets"] == 1


def test_maximum_source_limit():
    tracker = SourceTracker(
        protected_ips=[PROTECTED_IP],
        max_sources=2,
    )

    tracker.add_packet(
        make_tcp_packet(source="192.168.1.20"),
        timestamp=1000.0,
        return_stats=False,
    )

    tracker.add_packet(
        make_tcp_packet(source="192.168.1.21"),
        timestamp=1001.0,
        return_stats=False,
    )

    tracker.add_packet(
        make_tcp_packet(source="192.168.1.22"),
        timestamp=1002.0,
        return_stats=False,
    )

    assert tracker.get_source_count() == 2
    assert "192.168.1.22" in tracker.sources
    assert "192.168.1.20" not in tracker.sources


if __name__ == "__main__":
    tests = [
        test_protected_destination_filter,
        test_default_add_packet_returns_statistics,
        test_fast_mode_updates_counters_without_aggregation,
        test_ssh_and_udp_tracking,
        test_rolling_window_expiration,
        test_ipv6_tracking,
        test_maximum_source_limit,
    ]

    for test in tests:
        test()
        print(f"PASSED: {test.__name__}")

    print("\nAll SourceTracker tests passed!")
