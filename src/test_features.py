
from scapy.all import Ether, IP, TCP, UDP

from feature_extractor import FeatureExtractor


def main():
    extractor = FeatureExtractor(window_seconds=1.0)

    # Simulated packets for testing calculations only.
    packets = [
        Ether() / IP(
            src="192.168.1.10",
            dst="192.168.1.20"
        ) / TCP(sport=1234, dport=80, flags="S"),

        Ether() / IP(
            src="192.168.1.11",
            dst="192.168.1.20"
        ) / UDP(sport=1235, dport=53),

        Ether() / IP(
            src="192.168.1.10",
            dst="192.168.1.20"
        ) / TCP(sport=1234, dport=80, flags="A"),
    ]

    for index, packet in enumerate(packets):
        packet.time = 1000.0 + index * 0.1
        extractor.add_packet(packet)

    features = extractor.get_features()

    print("FEATURE EXTRACTION TEST")
    print("-" * 35)

    for name, value in features.items():
        print(f"{name}: {value}")

    assert features["packet_count"] == 3
    assert features["tcp_count"] == 2
    assert features["udp_count"] == 1
    assert features["syn_count"] == 1
    assert features["ack_count"] == 1
    assert features["unique_source_ips"] == 2

    print("-" * 35)
    print("All feature extraction tests passed!")


if __name__ == "__main__":
    main()
