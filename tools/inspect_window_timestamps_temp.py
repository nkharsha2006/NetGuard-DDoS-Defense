import sys
from pathlib import Path

import pandas as pd
from scapy.all import rdpcap, IP

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.live_flow_extractor import LiveFlowExtractor

class DiagnosticExtractor(LiveFlowExtractor):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.records = []

    def _finalize_flow(self, flow_key):
        flow = self.active_flows.get(flow_key)
        if flow is not None:
            ws = self._get_window_start(flow.first_seen)
            self.records.append({
                "window_start": ws,
                "window_text": pd.to_datetime(ws, unit="s").strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "first_seen": flow.first_seen,
                "protocol": flow.protocol,
                "fwd": flow.fwd_packets,
                "bwd": flow.bwd_packets,
                "duration_us": (flow.last_seen - flow.first_seen) * 1_000_000
            })
        super()._finalize_flow(flow_key)

extractor = DiagnosticExtractor(
    tcp_idle_timeout=30.0,
    udp_idle_timeout=30.0
)

for packet in rdpcap("data/cicflowmeter_test/input/normal_browsing.pcap"):
    if IP in packet:
        extractor.add_packet(packet)

extractor.close()

df = pd.DataFrame(extractor.records)

print("\n========== ACTUAL PYTHON WINDOW TIMESTAMPS ==========")
print(df.groupby("window_text").size().to_string())

print("\n========== FIRST AND LAST FLOW TIMESTAMPS ==========")
print(df[["first_seen", "window_start", "window_text"]].head(5).to_string(index=False))
print(df[["first_seen", "window_start", "window_text"]].tail(5).to_string(index=False))
