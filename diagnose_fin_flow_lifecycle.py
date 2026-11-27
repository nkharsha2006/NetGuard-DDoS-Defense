
from pathlib import Path
import math

import pandas as pd
from scapy.utils import PcapReader

from src.live_flow_extractor import LiveFlowExtractor


ROOT = Path(__file__).resolve().parents[2]

PCAP_FILE = (
    ROOT / "data" / "cicflowmeter_test"
    / "input" / "ipv4_tcp_udp_only_no_rsc.pcap"
)

CFM_FILE = (
    ROOT / "data" / "cicflowmeter_test"
    / "output_cfm_filtered_20261102"
    / "ipv4_tcp_udp_only_no_rsc.pcap_Flow.csv"
)

OUTPUT_DIR = (
    ROOT / "data" / "cicflowmeter_test"
    / "fin_lifecycle_diagnostic_20261104"
)

TARGET_PORTS = {60328, 60323, 60331}


def get_reverse_endpoint(record):
    """
    Return the endpoint opposite to the first packet's
    source endpoint.

    The canonical flow key sorts endpoints, so its second
    endpoint is not necessarily the reverse endpoint.
    """

    forward_endpoint = record["forward_endpoint"]
    endpoints = record["key"][1:3]

    for endpoint in endpoints:
        if endpoint != forward_endpoint:
            return endpoint

    raise ValueError(
        f"Could not determine reverse endpoint: {record['key']}"
    )


class RecordingFlowExtractor(LiveFlowExtractor):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.finalized_flow_records = []

    def _finalize_flow(self, flow_key):

        flow = self.active_flows.get(flow_key)

        if flow is not None:
            snapshot = dict(vars(flow))

            duration = (
                snapshot["last_seen"] -
                snapshot["first_seen"]
            )

            packet_count = (
                snapshot["fwd_packets"] +
                snapshot["bwd_packets"]
            )

            if duration > 0 and math.isfinite(duration):

                first_payload = (
                    snapshot["first_packet_payload_bytes"]
                    if snapshot["first_packet_payload_bytes"] is not None
                    else 0
                )

                snapshot["calculated_features"] = {
                    "flow_duration": duration * 1_000_000,
                    "total_fwd_packets": snapshot["fwd_packets"],
                    "total_backward_packets": snapshot["bwd_packets"],
                    "flow_packets_per_second": packet_count / duration,
                    "flow_bytes_per_second": (
                        snapshot["total_bytes"] / duration
                    ),
                    "packet_length_mean": (
                        snapshot["packet_length_sum"] + first_payload
                    ) / (packet_count + 1),
                    "syn_flag_count": snapshot["syn_count"],
                    "ack_flag_count": snapshot["ack_count"],
                    "rst_flag_count": snapshot["rst_count"],
                }

            else:
                snapshot["calculated_features"] = None

            self.finalized_flow_records.append(snapshot)

        super()._finalize_flow(flow_key)


def is_target_flow(record):

    endpoints = record["key"][1:3]

    ports = {
        endpoint[1]
        for endpoint in endpoints
    }

    return (
        record["protocol"] == 6
        and bool(ports.intersection(TARGET_PORTS))
    )


def inspect_custom_flows():

    print("\n========== CUSTOM EXTRACTOR REPLAY ==========")

    extractor = RecordingFlowExtractor(
        window_seconds=1.0
    )

    packet_count = 0

    reader = PcapReader(str(PCAP_FILE))

    try:
        for packet in reader:
            packet_count += 1
            extractor.add_packet(packet)
    finally:
        reader.close()

    extractor.close()

    selected = [
        record
        for record in extractor.finalized_flow_records
        if is_target_flow(record)
    ]

    print("Packets replayed:", packet_count)
    print(
        "All finalized flows:",
        len(extractor.finalized_flow_records)
    )
    print("Selected TCP flows:", len(selected))

    rows = []

    for index, record in enumerate(selected, start=1):

        forward = record["forward_endpoint"]
        reverse = get_reverse_endpoint(record)
        features = record["calculated_features"]

        row = {
            "custom_record": index,
            "protocol": record["protocol"],
            "forward_ip": forward[0],
            "forward_port": forward[1],
            "reverse_ip": reverse[0],
            "reverse_port": reverse[1],
            "first_seen": record["first_seen"],
            "last_seen": record["last_seen"],
            "duration_us": (
                features["flow_duration"] if features else None
            ),
            "fwd_packets": record["fwd_packets"],
            "bwd_packets": record["bwd_packets"],
            "total_bytes": record["total_bytes"],
            "packet_length_sum": record["packet_length_sum"],
            "first_payload": record["first_packet_payload_bytes"],
            "syn_count": record["syn_count"],
            "ack_count": record["ack_count"],
            "rst_count": record["rst_count"],
            "fwd_fin_seen": record["fwd_fin_seen"],
            "bwd_fin_seen": record["bwd_fin_seen"],
        }

        if features:
            row.update({
                "packets_per_second":
                    features["flow_packets_per_second"],
                "bytes_per_second":
                    features["flow_bytes_per_second"],
                "packet_length_mean":
                    features["packet_length_mean"],
            })

        rows.append(row)

    return pd.DataFrame(rows), extractor


def inspect_cicflowmeter():

    print("\n========== CICFLOWMETER SELECTED RECORDS ==========")

    df = pd.read_csv(
        CFM_FILE,
        encoding="utf-8-sig",
        low_memory=False
    )

    required = [
        "Flow ID",
        "Src IP",
        "Src Port",
        "Dst IP",
        "Dst Port",
        "Timestamp",
        "Protocol",
        "Flow Duration",
        "Total Fwd Packet",
        "Total Bwd packets",
        "Flow Packets/s",
        "Flow Bytes/s",
        "Packet Length Mean",
        "FIN Flag Count",
        "SYN Flag Count",
        "ACK Flag Count",
        "RST Flag Count",
    ]

    missing = [
        column for column in required
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            "Missing CICFlowMeter columns: " + str(missing)
        )

    numeric_columns = [
        "Src Port",
        "Dst Port",
        "Protocol",
        "Flow Duration",
        "Total Fwd Packet",
        "Total Bwd packets",
        "Flow Packets/s",
        "Flow Bytes/s",
        "Packet Length Mean",
        "FIN Flag Count",
        "SYN Flag Count",
        "ACK Flag Count",
        "RST Flag Count",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    selected = df[
        (df["Protocol"] == 6)
        & (
            df["Src Port"].isin(TARGET_PORTS)
            | df["Dst Port"].isin(TARGET_PORTS)
        )
    ].copy()

    print("Selected CICFlowMeter records:", len(selected))

    if not selected.empty:
        print(
            selected[required].to_string(index=False)
        )

    return selected


def main():

    if not PCAP_FILE.exists():
        raise FileNotFoundError(PCAP_FILE)

    if not CFM_FILE.exists():
        raise FileNotFoundError(CFM_FILE)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    custom_df, extractor = inspect_custom_flows()
    cfm_df = inspect_cicflowmeter()

    custom_path = (
        OUTPUT_DIR / "custom_selected_flows.csv"
    )

    cfm_path = (
        OUTPUT_DIR / "cicflowmeter_selected_flows.csv"
    )

    custom_df.to_csv(custom_path, index=False)
    cfm_df.to_csv(cfm_path, index=False)

    print("\n========== EXTRACTOR STATISTICS ==========")

    for key, value in extractor.get_statistics().items():
        print(f"{key}: {value}")

    print("\n========== CUSTOM FLOW DETAILS ==========")

    if custom_df.empty:
        print("No matching custom flows.")
    else:
        print(custom_df.to_string(index=False))

    print("\n========== DIAGNOSTIC SUMMARY ==========")
    print("Custom selected flow records:", len(custom_df))
    print("CICFlowMeter selected flow records:", len(cfm_df))

    print("\nOutput directory:")
    print(OUTPUT_DIR)

    print("\nGenerated files:")
    print(custom_path.name)
    print(cfm_path.name)

    print("\nDiagnostic completed.")


if __name__ == "__main__":
    main()
