import sys
from pathlib import Path
from datetime import datetime

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scapy.all import rdpcap
from src.live_flow_extractor import LiveFlowExtractor


class DebugExtractor(LiveFlowExtractor):
    def _finalize_flow(self, flow_key):
        flow = self.active_flows.get(flow_key)

        if flow is not None:
            start = datetime.fromtimestamp(flow.first_seen)

            if start.strftime("%H:%M:%S") == "09:09:56":
                record = self._build_flow_record(flow)

                print("\nCOMPLETED FLOW")
                print("Protocol:", flow.protocol)
                print("Key:", flow.key)
                print("Forward packets:", flow.fwd_packets)
                print("Backward packets:", flow.bwd_packets)
                print("First seen:", start.strftime("%H:%M:%S.%f"))
                print(
                    "Last seen:",
                    datetime.fromtimestamp(flow.last_seen).strftime("%H:%M:%S.%f")
                )
                print("Features:", record)

        super()._finalize_flow(flow_key)


pcap_path = PROJECT_ROOT / "data/cicflowmeter_test/input/normal_browsing_no_rsc.pcap"

packets = rdpcap(str(pcap_path))
extractor = DebugExtractor()

for packet in packets:
    extractor.add_packet(packet)

extractor.close()
