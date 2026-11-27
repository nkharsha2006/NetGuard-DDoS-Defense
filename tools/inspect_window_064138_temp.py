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
            window_start = self._get_window_start(flow.first_seen)

            self.records.append({
                "key": flow.key,
                "first_seen": flow.first_seen,
                "window_start": window_start,
                "window_text": pd.to_datetime(
                    window_start, unit="s"
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "duration_us": (
                    flow.last_seen - flow.first_seen
                ) * 1_000_000,
                "fwd": flow.fwd_packets,
                "bwd": flow.bwd_packets,
                "protocol": flow.protocol,
            })

        super()._finalize_flow(flow_key)


extractor = DiagnosticExtractor(
    tcp_idle_timeout=30.0,
    udp_idle_timeout=30.0
)

packets = rdpcap(
    "data/cicflowmeter_test/input/normal_browsing.pcap"
)

for packet in packets:
    if IP in packet:
        extractor.add_packet(packet)

extractor.close()

df = pd.DataFrame(extractor.records)

print("\n========== PYTHON FLOWS IN 06:41:38 ==========")

rows = df[df["window_text"] == "2026-11-01 01:11:38"]

if rows.empty:
    print("No flows found.")
else:
    print(rows.to_string(index=False))

print("\nValid flows in this window:",
      len(rows[rows["duration_us"] > 0]))

print("\nTotal completed records:", len(df))

