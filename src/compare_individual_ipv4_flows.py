
from pathlib import Path
from datetime import datetime

import pandas as pd


ROOT = Path(__file__).resolve().parent.parent

LIVE_FILE = (
    ROOT / "data/cicflowmeter_test"
    / "individual_flow_audit_ipv4_20261105"
    / "live_ipv4_individual_flows.csv"
)

CFM_FILE = (
    ROOT / "data/cicflowmeter_test"
    / "output/normal_browsing.pcap_Flow.csv"
)

OUTPUT_DIR = (
    ROOT / "data/cicflowmeter_test"
    / "individual_flow_comparison_ipv4_20261105"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def load_live():
    df = pd.read_csv(LIVE_FILE)

    df = df[df["valid_record"] == True].copy()

    df["match_time"] = pd.to_numeric(
        df["window_start"], errors="coerce"
    ).apply(
        lambda x: datetime.fromtimestamp(x).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )

    numeric = [
        "protocol",
        "src_port",
        "dst_port",
        "total_fwd_packets",
        "total_backward_packets",
        "payload_bytes",
        "duration_microseconds",
        "flow_packets_per_second",
        "flow_bytes_per_second",
        "packet_length_mean",
    ]

    for column in numeric:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        )

    return df.dropna(
        subset=numeric + [
            "src_ip", "dst_ip", "match_time"
        ]
    ).copy()


def load_cfm():
    df = pd.read_csv(
        CFM_FILE,
        encoding="utf-8-sig",
        low_memory=False,
    )

    numeric = [
        "Protocol",
        "Src Port",
        "Dst Port",
        "Flow Duration",
        "Total Fwd Packet",
        "Total Bwd packets",
        "Total Length of Fwd Packet",
        "Total Length of Bwd Packet",
        "Flow Packets/s",
        "Flow Bytes/s",
        "Packet Length Mean",
    ]

    for column in numeric:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        )

    df = df[df["Protocol"].isin([6, 17])].copy()

    df["match_time"] = pd.to_datetime(
        df["Timestamp"],
        dayfirst=True,
        errors="coerce",
    ).dt.strftime("%Y-%m-%d %H:%M:%S")

    df["cfm_payload_bytes"] = (
        df["Total Length of Fwd Packet"]
        + df["Total Length of Bwd Packet"]
    )

    return df.dropna(
        subset=numeric + [
            "Src IP", "Dst IP", "match_time"
        ]
    ).copy()


def main():
    print("\n========== LOADING FLOWS ==========")

    live = load_live()
    cfm = load_cfm()

    print("Valid Scapy flows:", len(live))
    print("CICFlowMeter flows:", len(cfm))

    # Create identical matching-key names.
    live["key_protocol"] = live["protocol"].astype("int64")
    live["key_src_ip"] = live["src_ip"].astype(str).str.strip()
    live["key_src_port"] = live["src_port"].astype("int64")
    live["key_dst_ip"] = live["dst_ip"].astype(str).str.strip()
    live["key_dst_port"] = live["dst_port"].astype("int64")
    live["key_time"] = live["match_time"]
    live["key_fwd"] = live["total_fwd_packets"].astype("int64")
    live["key_bwd"] = live["total_backward_packets"].astype("int64")
    live["key_payload"] = live["payload_bytes"].astype("int64")

    cfm["key_protocol"] = cfm["Protocol"].astype("int64")
    cfm["key_src_ip"] = cfm["Src IP"].astype(str).str.strip()
    cfm["key_src_port"] = cfm["Src Port"].astype("int64")
    cfm["key_dst_ip"] = cfm["Dst IP"].astype(str).str.strip()
    cfm["key_dst_port"] = cfm["Dst Port"].astype("int64")
    cfm["key_time"] = cfm["match_time"]
    cfm["key_fwd"] = cfm["Total Fwd Packet"].astype("int64")
    cfm["key_bwd"] = cfm["Total Bwd packets"].astype("int64")
    cfm["key_payload"] = cfm["cfm_payload_bytes"].astype("int64")

    keys = [
        "key_protocol",
        "key_src_ip",
        "key_src_port",
        "key_dst_ip",
        "key_dst_port",
        "key_time",
        "key_fwd",
        "key_bwd",
        "key_payload",
    ]

    print("\n========== MATCHING FLOWS ==========")

    matched = pd.merge(
        live,
        cfm,
        on=keys,
        how="outer",
        indicator=True,
        suffixes=("_scapy", "_cfm"),
        validate="one_to_one",
    )

    matched_rows = matched[
        matched["_merge"] == "both"
    ].copy()

    live_only = matched[
        matched["_merge"] == "left_only"
    ].copy()

    cfm_only = matched[
        matched["_merge"] == "right_only"
    ].copy()

    print("Matched:", len(matched_rows))
    print("Scapy-only:", len(live_only))
    print("CICFlowMeter-only:", len(cfm_only))

    if matched_rows.empty:
        print("No matching flows found. Stopping comparison.")
        return

    # Independent packet and byte checks.
    checks = {
        "Forward packet count": (
            matched_rows["total_fwd_packets"],
            matched_rows["Total Fwd Packet"],
        ),
        "Backward packet count": (
            matched_rows["total_backward_packets"],
            matched_rows["Total Bwd packets"],
        ),
        "Payload bytes": (
            matched_rows["payload_bytes"],
            matched_rows["cfm_payload_bytes"],
        ),
    }

    print("\n========== PACKET AND BYTE CONSISTENCY ==========")

    for label, (left, right) in checks.items():
        count = int((left == right).sum())
        print(f"{label}: {count}/{len(matched_rows)}")

    # Compare calculated features.
    differences = {
        "duration": (
            matched_rows["duration_microseconds"],
            matched_rows["Flow Duration"],
        ),
        "packets_per_second": (
            matched_rows["flow_packets_per_second"],
            matched_rows["Flow Packets/s"],
        ),
        "bytes_per_second": (
            matched_rows["flow_bytes_per_second"],
            matched_rows["Flow Bytes/s"],
        ),
        "packet_length_mean": (
            matched_rows["packet_length_mean"],
            matched_rows["Packet Length Mean"],
        ),
    }

    summary = []

    print("\n========== FEATURE DIFFERENCES ==========")

    for name, (left, right) in differences.items():
        absolute_difference = (left - right).abs()

        mean_difference = absolute_difference.mean()
        max_difference = absolute_difference.max()

        print(f"\n{name}")
        print("Mean absolute difference:", mean_difference)
        print("Maximum absolute difference:", max_difference)

        summary.append({
            "feature": name,
            "mean_absolute_difference": mean_difference,
            "maximum_absolute_difference": max_difference,
        })

        matched_rows[f"{name}_absolute_difference"] = (
            absolute_difference
        )

    pd.DataFrame(summary).to_csv(
        OUTPUT_DIR / "individual_flow_difference_summary.csv",
        index=False,
    )

    matched_rows.to_csv(
        OUTPUT_DIR / "matched_individual_flows.csv",
        index=False,
    )

    live_only.to_csv(
        OUTPUT_DIR / "scapy_only_flows.csv",
        index=False,
    )

    cfm_only.to_csv(
        OUTPUT_DIR / "cicflowmeter_only_flows.csv",
        index=False,
    )

    print("\n========== FINAL RESULT ==========")
    print("Individual-flow comparison completed.")
    print("Output directory:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
