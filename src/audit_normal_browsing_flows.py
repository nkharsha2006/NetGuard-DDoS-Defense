
"""
Normal Browsing Individual Flow Audit
DDoS Protection System for Cloud-Based Infrastructure

Compares individual flows extracted by LiveFlowExtractor
against CICFlowMeter using the same normal browsing PCAP.

Does not modify the production extractor, trained models,
or existing datasets.
"""

from pathlib import Path
import sys

import pandas as pd
from scapy.utils import PcapReader

ROOT = Path(__file__).resolve().parent.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.live_flow_extractor import LiveFlowExtractor


PCAP_PATH = (
    ROOT
    / "data"
    / "cicflowmeter_test"
    / "input"
    / "normal_browsing_no_rsc.pcap"
)

CFM_PATH = (
    ROOT
    / "data"
    / "cicflowmeter_test"
    / "output_cfm_comparison_20261102"
    / "normal_browsing_no_rsc.pcap_Flow.csv"
)

OUTPUT_DIR = (
    ROOT
    / "data"
    / "cicflowmeter_test"
    / "individual_flow_audit_normal_browsing_20261103"
)


class AuditableFlowExtractor(LiveFlowExtractor):
    """Capture individual flow records without modifying the parent."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.audit_records = []

    def _finalize_flow(self, flow_key):
        flow = self.active_flows.get(flow_key)

        if flow is not None:
            record = self._build_flow_record(flow)

            audit_record = {
                "protocol": flow.protocol,
                "src_ip": flow.forward_endpoint[0],
                "src_port": flow.forward_endpoint[1],
                "dst_ip": (
                    flow.key[2][0]
                    if flow.key[1] == flow.forward_endpoint
                    else flow.key[1][0]
                ),
                "dst_port": (
                    flow.key[2][1]
                    if flow.key[1] == flow.forward_endpoint
                    else flow.key[1][1]
                ),
                "first_seen": flow.first_seen,
                "last_seen": flow.last_seen,
                "packet_count": flow.packet_count,
                "total_fwd_packets": flow.fwd_packets,
                "total_backward_packets": flow.bwd_packets,
                "payload_bytes": flow.total_bytes,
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
    extractor = AuditableFlowExtractor(window_seconds=1.0)

    packet_count = 0

    print("\nReplaying normal browsing PCAP...")

    with PcapReader(str(PCAP_PATH)) as reader:
        for packet in reader:
            extractor.add_packet(packet)
            packet_count += 1

    # Finalize remaining flows and emit pending windows.
    extractor.close()

    valid_count = sum(
        row["valid_record"] for row in extractor.audit_records
    )

    print("\n========== LIVE EXTRACTOR ==========")
    print("Packets replayed:", packet_count)
    print("Captured flow records:", len(extractor.audit_records))
    print("Valid flow records:", valid_count)
    print("Discarded flow records:", len(extractor.audit_records) - valid_count)

    return pd.DataFrame(extractor.audit_records)


def load_cicflowmeter():
    df = pd.read_csv(CFM_PATH, low_memory=False)

    print("\n========== CICFLOWMETER ==========")
    print("Rows:", len(df))
    print("Columns:", len(df.columns))

    if "Protocol" in df.columns:
        print("\nProtocol distribution:")
        print(df["Protocol"].value_counts().to_string())

    return df


def main():
    if not PCAP_PATH.exists():
        raise FileNotFoundError(f"PCAP not found: {PCAP_PATH}")

    if not CFM_PATH.exists():
        raise FileNotFoundError(f"CICFlowMeter CSV not found: {CFM_PATH}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    live_df = replay_pcap()
    cfm_df = load_cicflowmeter()

    live_output = OUTPUT_DIR / "live_individual_flows.csv"
    cfm_output = OUTPUT_DIR / "cicflowmeter_original.csv"

    live_df.to_csv(live_output, index=False)
    cfm_df.to_csv(cfm_output, index=False)

    print("\n========== AUDIT FILES ==========")
    print("Live flows:", live_output)
    print("CICFlowMeter copy:", cfm_output)

    print("\n========== LIVE FLOW PREVIEW ==========")

    if not live_df.empty:
        print(live_df.head(10).to_string(index=False))
    else:
        print("No flows captured.")

    print("\n========== LIVE AUDIT SUMMARY ==========")

    if not live_df.empty:
        print(
            live_df.groupby(
                ["protocol", "valid_record"]
            ).size().to_string()
        )

    print("\n========== VALIDATION INPUT SUMMARY ==========")
    print("Live valid flows:", int(live_df["valid_record"].sum()) if not live_df.empty else 0)
    print("CICFlowMeter flows:", len(cfm_df))

    print("\nAudit completed. No production files were modified.")


if __name__ == "__main__":
    main()
