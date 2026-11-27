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
                "duration_us": (flow.last_seen - flow.first_seen) * 1_000_000,
                "fwd_packets": flow.fwd_packets,
                "bwd_packets": flow.bwd_packets,
                "protocol": flow.protocol,
                "valid": flow.last_seen > flow.first_seen,
            })

        super()._finalize_flow(flow_key)


pcap_path = Path("data/cicflowmeter_test/input/normal_browsing.pcap")
csv_path = Path("data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv")

extractor = DiagnosticExtractor(
    tcp_idle_timeout=30.0,
    udp_idle_timeout=30.0
)

for packet in rdpcap(str(pcap_path)):
    if IP in packet:
        extractor.add_packet(packet)

extractor.close()

python = pd.DataFrame(extractor.completed_records)
python = python[python["valid"]].copy()

python["window"] = pd.to_datetime(
    python["first_seen"], unit="s"
).dt.floor("s")

cic = pd.read_csv(csv_path)
cic["Timestamp"] = pd.to_datetime(
    cic["Timestamp"], dayfirst=True, errors="coerce"
)
cic = cic.dropna(subset=["Timestamp"])
cic = cic[cic["Protocol"] != 0].copy()
cic["window"] = cic["Timestamp"].dt.floor("s")

target = pd.Timestamp("2026-11-01 06:41:38")

print("\n========== PYTHON FLOWS: 06:41:38 ==========")
py_rows = python[python["window"] == target]

if py_rows.empty:
    print("No Python flows found.")
else:
    for _, row in py_rows.iterrows():
        print(
            f"key={row['key']} | duration_us={row['duration_us']:.2f} "
            f"| fwd={row['fwd_packets']} | bwd={row['bwd_packets']}"
        )

print("\n========== CIC FLOWS: 06:41:38 ==========")
cic_rows = cic[cic["window"] == target]

if cic_rows.empty:
    print("No CIC flows found.")
else:
    for _, row in cic_rows.iterrows():
        print(
            f"{row['Src IP']}:{row['Src Port']} -> "
            f"{row['Dst IP']}:{row['Dst Port']} "
            f"| protocol={row['Protocol']} "
            f"| duration_us={row['Flow Duration']} "
            f"| fwd={row['Total Fwd Packet']} "
            f"| bwd={row['Total Bwd packets']}"
        )

print("\n========== SUMMARY ==========")
print("Python valid flows in window:", len(py_rows))
print("CIC valid records in window:", len(cic_rows))
print("Overall Python valid flows:", len(python))
print("Extractor statistics:", extractor.get_statistics())
