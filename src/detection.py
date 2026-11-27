
class ThresholdDetector:
    """Identify suspicious traffic using configurable thresholds."""

    def __init__(
        self,
        packet_rate_threshold=2000.0,
        byte_rate_threshold=5_000_000.0,
        syn_ratio_threshold=0.80,
        minimum_tcp_packets=100,
        minimum_syn_packets=100,
        unique_source_threshold=100,
    ):
        self.packet_rate_threshold = packet_rate_threshold
        self.byte_rate_threshold = byte_rate_threshold
        self.syn_ratio_threshold = syn_ratio_threshold
        self.minimum_tcp_packets = minimum_tcp_packets
        self.minimum_syn_packets = minimum_syn_packets
        self.unique_source_threshold = unique_source_threshold

    def analyze(self, features):
        """Return a detection result for one traffic window."""

        if not features:
            raise ValueError("Traffic features cannot be empty")

        alerts = []
        evidence = []

        packet_rate = float(features["packets_per_second"])
        byte_rate = float(features["bytes_per_second"])
        tcp_count = int(features["tcp_count"])
        syn_count = int(features["syn_count"])
        unique_sources = int(features["unique_source_ips"])

        # 1. Unusually high packet rate.
        if packet_rate >= self.packet_rate_threshold:
            alerts.append("HIGH_PACKET_RATE")
            evidence.append(
                f"Packet rate {packet_rate:.2f}/s >= "
                f"{self.packet_rate_threshold:.2f}/s"
            )

        # 2. Unusually high traffic volume.
        if byte_rate >= self.byte_rate_threshold:
            alerts.append("HIGH_BYTE_RATE")
            evidence.append(
                f"Byte rate {byte_rate:.0f}/s >= "
                f"{self.byte_rate_threshold:.0f}/s"
            )

        # 3. Large number of SYN packets and a high SYN/TCP ratio.
        # This is a heuristic, not proof of a SYN flood.
        if tcp_count >= self.minimum_tcp_packets:
            syn_ratio = syn_count / tcp_count

            if (
                syn_count >= self.minimum_syn_packets
                and syn_ratio >= self.syn_ratio_threshold
            ):
                alerts.append("SYN_TRAFFIC_ANOMALY")
                evidence.append(
                    f"SYN/TCP ratio {syn_ratio:.2%}; "
                    f"SYN packets={syn_count}"
                )
        else:
            syn_ratio = (
                syn_count / tcp_count if tcp_count else 0.0
            )

        # 4. Many distinct source IP addresses in one window.
        if unique_sources >= self.unique_source_threshold:
            alerts.append("MANY_SOURCE_IPS")
            evidence.append(
                f"Unique source IPs={unique_sources} >= "
                f"{self.unique_source_threshold}"
            )

        return {
            "suspicious": bool(alerts),
            "status": "SUSPICIOUS" if alerts else "NORMAL",
            "alerts": alerts,
            "evidence": evidence,
            "syn_ratio": syn_ratio,
        }


if __name__ == "__main__":
    detector = ThresholdDetector()

    sample = {
        "packets_per_second": 2500.0,
        "bytes_per_second": 600000.0,
        "tcp_count": 2400,
        "syn_count": 1900,
        "unique_source_ips": 12,
    }

    print(detector.analyze(sample))
