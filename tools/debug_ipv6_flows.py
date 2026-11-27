import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scapy.all import rdpcap
from src.live_flow_extractor import LiveFlowExtractor

class DebugExtractor(LiveFlowExtractor):
    def _finalize_flow(self, flow_key):
        flow = self.active_flows.get(flow_key)

        if flow is not None and ":" in str(flow.key):
            print("\nIPv6 FLOW")
            print("Key:", flow.key)
            print("Protocol:", flow.protocol)
            print("Forward packets:", flow.fwd_packets)
            print("Backward packets:", flow.bwd_packets)

        super()._finalize_flow(flow_key)

pcap = PROJECT_ROOT / "data/cicflowmeter_test/input/normal_browsing_no_rsc.pcap"
extractor = DebugExtractor()

for packet in rdpcap(str(pcap)):
    extractor.add_packet(packet)

extractor.close()
