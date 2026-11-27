
from scapy.all import IP, TCP, UDP

from src.source_tracker import SourceTracker
from src.mitigation import MitigationManager


PROTECTED_SERVER_IP = "10.0.0.15"


def send_test_traffic(
    tracker,
    source_ip,
    destination_port,
    protocol,
    packet_count,
    start_time,
):
    """Generate synthetic packets and collect the latest source statistics."""

    latest_stats = None

    for index in range(packet_count):
        timestamp = start_time + (index * 0.001)

        if protocol == "TCP":
            packet = (
                IP(src=source_ip, dst=PROTECTED_SERVER_IP)
                / TCP(dport=destination_port)
            )
        elif protocol == "UDP":
            packet = (
                IP(src=source_ip, dst=PROTECTED_SERVER_IP)
                / UDP(dport=destination_port)
            )
        else:
            raise ValueError("Unsupported test protocol")

        latest_stats = tracker.add_packet(
            packet,
            timestamp=timestamp,
        )

    return latest_stats


def main():
    print("\n========== SOURCE + MITIGATION INTEGRATION TEST ==========\n")

    tracker = SourceTracker(
        protected_ips=[PROTECTED_SERVER_IP],
        window_seconds=10,
    )

    manager = MitigationManager(
        web_packets_per_second_threshold=100,
        network_packets_per_second_threshold=300,
        protected_ips=[PROTECTED_SERVER_IP],
    )

    # Test 1: High web traffic.
    web_stats = send_test_traffic(
        tracker=tracker,
        source_ip="192.0.2.10",
        destination_port=443,
        protocol="TCP",
        packet_count=150,
        start_time=1000.0,
    )

    web_result = manager.evaluate_source(web_stats)

    print("TEST 1: HIGH WEB TRAFFIC")
    print("Source:", web_result["source_ip"])
    print("Web rate:", web_result["evidence"]["web_packets_per_second"])
    print("Action:", web_result["action"])
    print("Scope:", web_result["scope"])

    assert web_result["action"] == "WOULD_BLOCK"
    assert web_result["scope"] == "WEB"

    # Test 2: High network traffic using UDP.
    network_stats = send_test_traffic(
        tracker=tracker,
        source_ip="192.0.2.20",
        destination_port=9000,
        protocol="UDP",
        packet_count=350,
        start_time=2000.0,
    )

    network_result = manager.evaluate_source(network_stats)

    print("\nTEST 2: HIGH NETWORK TRAFFIC")
    print("Source:", network_result["source_ip"])
    print(
        "Network rate:",
        network_result["evidence"]["network_packets_per_second"],
    )
    print("Action:", network_result["action"])
    print("Scope:", network_result["scope"])

    assert network_result["action"] == "WOULD_BLOCK"
    assert network_result["scope"] == "NETWORK"

    # Test 3: SSH traffic.
    ssh_stats = send_test_traffic(
        tracker=tracker,
        source_ip="192.0.2.30",
        destination_port=22,
        protocol="TCP",
        packet_count=5,
        start_time=3000.0,
    )

    ssh_result = manager.evaluate_source(ssh_stats)

    print("\nTEST 3: SSH TRAFFIC")
    print("Source:", ssh_result["source_ip"])
    print("SSH packets:", ssh_result["evidence"]["port_22_packets"])
    print("Action:", ssh_result["action"])
    print("Scope:", ssh_result["scope"])

    assert ssh_result["action"] == "SSH_PROTECTED"

    # Test 4: Normal traffic.
    normal_stats = send_test_traffic(
        tracker=tracker,
        source_ip="192.0.2.40",
        destination_port=9000,
        protocol="UDP",
        packet_count=10,
        start_time=4000.0,
    )

    normal_result = manager.evaluate_source(normal_stats)

    print("\nTEST 4: NORMAL TRAFFIC")
    print("Source:", normal_result["source_ip"])
    print(
        "Network rate:",
        normal_result["evidence"]["network_packets_per_second"],
    )
    print("Action:", normal_result["action"])

    assert normal_result["action"] == "MONITOR"

    # Test 5: Outbound traffic must not be tracked as incoming traffic.
    outbound_packet = (
        IP(src=PROTECTED_SERVER_IP, dst="8.8.8.8")
        / UDP(dport=53)
    )

    outbound_result = tracker.add_packet(
        outbound_packet,
        timestamp=5000.0,
    )

    print("\nTEST 5: OUTBOUND TRAFFIC")
    print("Outbound packet ignored:", outbound_result is None)

    assert outbound_result is None

    # Confirm that all decisions remain dry-run.
    results = [
        web_result,
        network_result,
        ssh_result,
        normal_result,
    ]

    assert all(result["dry_run"] is True for result in results)

    print("\nDry-run verification: PASSED")
    print("\nALL INTEGRATION TESTS PASSED")


if __name__ == "__main__":
    main()
