
"""
IPv4 Individual Flow Audit
DDoS Protection System for Cloud-Based Infrastructure

Captures IPv4 TCP/UDP flows from the normal browsing PCAP.
Preserves the original individual-flow audit.
Does not modify production extractor, models, or datasets.
"""

from pathlib import Path
import sys

import pandas as pd

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

ROOT = Path(__file__).resolve().parent.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.live_flow_extractor import LiveFlowExtractor


PCAP_PATH = (
    ROOT
    / "data"
    / "cicflowmeter_test"
    / "input"
    / "normal_browsing.pcap"
)

OUTPUT_DIR = (
    ROOT
    / "data"
    / "cicflowmeter_test"
    / "individual_flow_audit_ipv4_20261105"
)


class AuditableFlowExtractor(LiveFlowExtractor):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.audit_records = []

    def _finalize_flow(self, flow_key):

        flow = self.active_flows.get(flow_key)

        if flow is not None:

            record = self._build_flow_record(flow)

            src_ip, src_port = flow.forward_endpoint

            if flow.key[1] == flow.forward_endpoint:
                dst_ip, dst_port = flow.key[2]
            else:
                dst_ip, dst_port = flow.key[1]

            duration_seconds = flow.last_seen - flow.first_seen

            audit_record = {
                "protocol": flow.protocol,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "first_seen": flow.first_seen,
                "last_seen": flow.last_seen,
                "window_start": self._get_window_start(
                    flow.first_seen
                ),
                "duration_seconds": duration_seconds,
                "duration_microseconds": (
                    duration_seconds * 1_000_000
                ),
                "packet_count": flow.packet_count,
                "total_fwd_packets": flow.fwd_packets,
                "total_backward_packets": flow.bwd_packets,
                "payload_bytes": flow.total_bytes,
                "first_packet_payload_bytes": (
                    flow.first_packet_payload_bytes
                ),
                "syn_count": flow.syn_count,
                "ack_count": flow.ack_count,
                "rst_count": flow.rst_count,
                "valid_record": record is not None,
            }

            if record is not None:
                audit_record.update(record)

            self.audit_records.append(audit_record)

        super()._finalize_flow(flow_key)


def replay_pcap():

    extractor = AuditableFlowExtractor(
        window_seconds=1.0
    )

    packet_stats = {
        "total_packets": 0,
        "ipv4_packets": 0,
        "ipv6_packets_excluded": 0,
        "other_packets_excluded": 0,
        "ipv4_tcp_packets": 0,
        "ipv4_udp_packets": 0,
        "ipv4_other_packets": 0,
        "packets_sent_to_extractor": 0,
    }

    print("\nReplaying IPv4 normal browsing PCAP...")

    with PcapReader(str(PCAP_PATH)) as reader:

        for packet in reader:

            packet_stats["total_packets"] += 1

            if IPv6 in packet:
                packet_stats["ipv6_packets_excluded"] += 1
                continue

            if IP not in packet:
                packet_stats["other_packets_excluded"] += 1
                continue

            packet_stats["ipv4_packets"] += 1

            if TCP in packet:
                packet_stats["ipv4_tcp_packets"] += 1

            elif UDP in packet:
                packet_stats["ipv4_udp_packets"] += 1

            else:
                packet_stats["ipv4_other_packets"] += 1
                continue

            packet_stats["packets_sent_to_extractor"] += 1

            extractor.add_packet(packet)

    extractor.close()

    live_df = pd.DataFrame(extractor.audit_records)

    valid_count = (
        int(live_df["valid_record"].sum())
        if not live_df.empty
        else 0
    )

    print("\n========== PACKET FILTERING ==========")

    for key, value in packet_stats.items():
        print(f"{key}: {value}")

    print("\n========== IPV4 FLOW AUDIT ==========")
    print("Captured flow records:", len(live_df))
    print("Valid flow records:", valid_count)
    print("Invalid flow records:", len(live_df) - valid_count)

    print("\n========== EXTRACTOR STATISTICS ==========")

    for key, value in extractor.get_statistics().items():
        print(f"{key}: {value}")

    return live_df


def main():

    if not PCAP_PATH.exists():
        raise FileNotFoundError(
            f"PCAP not found: {PCAP_PATH}"
        )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    live_df = replay_pcap()

    output_path = (
        OUTPUT_DIR / "live_ipv4_individual_flows.csv"
    )

    live_df.to_csv(
        output_path,
        index=False
    )

    print("\n========== IPV4 FLOW SUMMARY ==========")

    if not live_df.empty:

        print("\nFlow counts by protocol and validity:")

        print(
            live_df.groupby(
                ["protocol", "valid_record"]
            ).size().to_string()
        )

        valid = live_df[
            live_df["valid_record"]
        ].copy()

        if not valid.empty:

            print("\nValid flow rate statistics:")

            print(
                valid[
                    [
                        "duration_microseconds",
                        "flow_packets_per_second",
                        "flow_bytes_per_second",
                    ]
                ].describe().to_string()
            )

    print("\n========== OUTPUT ==========")
    print("Individual IPv4 flows:", output_path)
    print("IPv4 audit completed.")


if __name__ == "__main__":
    main()
