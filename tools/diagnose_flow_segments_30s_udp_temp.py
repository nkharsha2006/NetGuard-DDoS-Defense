from collections import Counter
from pathlib import Path
import sys

import pandas as pd
from scapy.all import rdpcap, IP

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.live_flow_extractor import LiveFlowExtractor


class DiagnosticExtractor(LiveFlowExtractor):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.completed_records = []

    def _finalize_flow(self, flow_key):
        flow = self.active_flows.get(flow_key)

        if flow is not None:
            self.completed_records.append({
                "key": flow.key,
                "first_seen": flow.first_seen,
                "last_seen": flow.last_seen,
                "duration_us": (
                    flow.last_seen - flow.first_seen
                ) * 1_000_000,
                "fwd_packets": flow.fwd_packets,
                "bwd_packets": flow.bwd_packets,
                "packet_count": flow.packet_count,
                "protocol": flow.protocol,
            })

        super()._finalize_flow(flow_key)


pcap_path = Path("data/cicflowmeter_test/input/normal_browsing.pcap")
csv_path = Path("data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv")

extractor = DiagnosticExtractor(tcp_idle_timeout=30.0, udp_idle_timeout=30.0)

packets = rdpcap(str(pcap_path))

for packet in packets:
    if IP in packet:
        extractor.add_packet(packet)

extractor.close()

python_records = pd.DataFrame(extractor.completed_records)

cic = pd.read_csv(csv_path)
cic = cic[cic["Protocol"] != 0].copy()

def canonical_key(src_ip, src_port, dst_ip, dst_port, protocol):
    first = (str(src_ip), int(src_port))
    second = (str(dst_ip), int(dst_port))
    return (int(protocol), *sorted((first, second)))

python_counts = Counter(python_records["key"])

cic["key"] = cic.apply(
    lambda row: canonical_key(
        row["Src IP"], row["Src Port"],
        row["Dst IP"], row["Dst Port"],
        row["Protocol"]
    ),
    axis=1
)

cic_counts = Counter(cic["key"])

all_keys = sorted(set(python_counts) | set(cic_counts))

print("\n========== FLOW SEGMENT COUNT COMPARISON ==========")
print("Python valid flows:", len(python_records))
print("CIC valid records:", len(cic))
print("Python unique tuples:", len(python_counts))
print("CIC unique tuples:", len(cic_counts))

print("\n========== DIFFERENT SEGMENT COUNTS ==========")

differences = 0

for key in all_keys:
    py_count = python_counts[key]
    cic_count = cic_counts[key]

    if py_count != cic_count:
        differences += 1
        print("\nTuple:", key)
        print("Python segments:", py_count)
        print("CIC segments:", cic_count)

        py_rows = python_records[
            python_records["key"] == key
        ]

        for _, row in py_rows.iterrows():
            print(
                " PYTHON:",
                "start=", row["first_seen"],
                "end=", row["last_seen"],
                "duration_us=", row["duration_us"],
                "fwd=", row["fwd_packets"],
                "bwd=", row["bwd_packets"]
            )

        cic_rows = cic[cic["key"] == key]

        for _, row in cic_rows.iterrows():
            print(
                " CIC:",
                "timestamp=", row["Timestamp"],
                "duration_us=", row["Flow Duration"],
                "fwd=", row["Total Fwd Packet"],
                "bwd=", row["Total Bwd packets"]
            )

print("\nTuples with different segment counts:", differences)

print("\n========== EXTRACTOR STATISTICS ==========")
print(extractor.get_statistics())

