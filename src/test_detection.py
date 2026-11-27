
from detection import ThresholdDetector


def main():
    detector = ThresholdDetector()

    normal_traffic = {
        "packets_per_second": 849.0,
        "bytes_per_second": 809102.0,
        "tcp_count": 846,
        "syn_count": 0,
        "unique_source_ips": 5,
    }

    suspicious_traffic = {
        "packets_per_second": 2500.0,
        "bytes_per_second": 600000.0,
        "tcp_count": 2400,
        "syn_count": 2100,
        "unique_source_ips": 12,
    }

    print("NORMAL TRAFFIC TEST")
    normal_result = detector.analyze(normal_traffic)
    print(normal_result)

    print("\nSUSPICIOUS TRAFFIC TEST")
    suspicious_result = detector.analyze(suspicious_traffic)
    print(suspicious_result)

    assert normal_result["suspicious"] is False
    assert suspicious_result["suspicious"] is True
    assert "HIGH_PACKET_RATE" in suspicious_result["alerts"]
    assert "SYN_TRAFFIC_ANOMALY" in suspicious_result["alerts"]

    print("\nAll threshold detection tests passed!")


if __name__ == "__main__":
    main()
