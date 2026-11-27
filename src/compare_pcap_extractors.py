
from pathlib import Path
from datetime import datetime

import pandas as pd

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

from src.live_flow_extractor import LiveFlowExtractor


ROOT = Path(__file__).resolve().parents[1]

# Original normal browsing PCAP.
PCAP_FILE = (
    ROOT / "data" / "cicflowmeter_test"
    / "input" / "normal_browsing.pcap"
)

# CICFlowMeter output generated from the same PCAP.
CFM_FILE = (
    ROOT / "data" / "cicflowmeter_test"
    / "output" / "normal_browsing.pcap_Flow.csv"
)

# New output directory. Previous comparisons are preserved.
OUTPUT_DIR = (
    ROOT / "data" / "cicflowmeter_test"
    / "comparison_normal_browsing_ipv4_20261105"
)

FEATURES = [
    "flow_count",
    "flow_duration_mean",
    "total_fwd_packets_sum",
    "total_backward_packets_sum",
    "flow_packets_per_second_mean",
    "flow_bytes_per_second_mean",
    "packet_length_mean",
    "syn_flag_count_sum",
    "ack_flag_count_sum",
    "rst_flag_count_sum",
]

CFM_NUMERIC_COLUMNS = [
    "Protocol",
    "Flow Duration",
    "Total Fwd Packet",
    "Total Bwd packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
]


def process_pcap():
    print("\n========== SCAPY IPV4 PCAP PROCESSING ==========")

    extractor = LiveFlowExtractor(window_seconds=1.0)

    windows = []
    packet_count = 0
    first_timestamp = None
    last_timestamp = None

    packet_stats = {
        "ipv4_packets": 0,
        "ipv4_tcp_packets": 0,
        "ipv4_udp_packets": 0,
        "ipv4_other_packets": 0,
        "ipv6_packets_excluded": 0,
        "other_packets_excluded": 0,
        "ipv4_tcp_udp_packets_sent_to_extractor": 0,
    }

    reader = PcapReader(str(PCAP_FILE))

    try:
        for packet in reader:
            packet_count += 1

            try:
                packet_timestamp = float(packet.time)

                if first_timestamp is None:
                    first_timestamp = packet_timestamp

                last_timestamp = packet_timestamp

            except (AttributeError, TypeError, ValueError):
                pass

            # Exclude all IPv6 packets.
            if IPv6 in packet:
                packet_stats["ipv6_packets_excluded"] += 1
                continue

            # Only IPv4 packets are considered.
            if IP not in packet:
                packet_stats["other_packets_excluded"] += 1
                continue

            packet_stats["ipv4_packets"] += 1

            # Only IPv4 TCP packets are accepted.
            if TCP in packet:
                packet_stats["ipv4_tcp_packets"] += 1

            # Only IPv4 UDP packets are accepted.
            elif UDP in packet:
                packet_stats["ipv4_udp_packets"] += 1

            # Exclude IPv4 packets without TCP or UDP.
            else:
                packet_stats["ipv4_other_packets"] += 1
                continue

            packet_stats[
                "ipv4_tcp_udp_packets_sent_to_extractor"
            ] += 1

            windows.extend(extractor.add_packet(packet))

    finally:
        reader.close()

    # Finalize flows remaining at the end of the capture.
    windows.extend(extractor.close())

    print("\nPCAP:", PCAP_FILE.name)
    print("Total packets read:", packet_count)

    if first_timestamp is not None:
        print(
            "First packet (local time):",
            datetime.fromtimestamp(first_timestamp),
        )

        print(
            "Last packet (local time):",
            datetime.fromtimestamp(last_timestamp),
        )

    print("\nPacket filtering statistics:")

    for key, value in packet_stats.items():
        print(f"  {key}: {value}")

    print("\nLive IPv4 windows generated:", len(windows))

    print("\nExtractor statistics:")

    for key, value in extractor.get_statistics().items():
        print(f"  {key}: {value}")

    return pd.DataFrame(windows), first_timestamp


def load_cicflowmeter(first_pcap_timestamp):
    print("\n========== CICFLOWMETER CSV PROCESSING ==========")

    df = pd.read_csv(
        CFM_FILE,
        encoding="utf-8-sig",
        low_memory=False,
    )

    required_columns = [
        "Timestamp",
        *CFM_NUMERIC_COLUMNS,
    ]

    missing = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing CICFlowMeter columns: {missing}"
        )

    print("Original CICFlowMeter rows:", len(df))

    print("\nOriginal protocol distribution:")
    print(df["Protocol"].value_counts(dropna=False))

    for column in CFM_NUMERIC_COLUMNS:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce",
        )

    # CICFlowMeter was configured with IPv4 enabled and IPv6
    # disabled. Keep TCP and UDP for this comparison.
    df = df[df["Protocol"].isin([6, 17])].copy()

    print("\nIPv4 TCP/UDP CICFlowMeter rows:", len(df))

    # Match CSV timestamps to the PCAP computer-local timezone.
    day_first = pd.to_datetime(
        df["Timestamp"],
        dayfirst=True,
        errors="coerce",
    )

    month_first = pd.to_datetime(
        df["Timestamp"],
        dayfirst=False,
        errors="coerce",
    )

    if first_pcap_timestamp is not None:
        pcap_start = pd.Timestamp(
            datetime.fromtimestamp(first_pcap_timestamp)
        )

        day_first_distance = (
            abs(
                (
                    day_first.min() - pcap_start
                ).total_seconds()
            )
            if day_first.notna().any()
            else float("inf")
        )

        month_first_distance = (
            abs(
                (
                    month_first.min() - pcap_start
                ).total_seconds()
            )
            if month_first.notna().any()
            else float("inf")
        )

        if day_first_distance <= month_first_distance:
            df["parsed_timestamp"] = day_first
            print("Timestamp interpretation: day/month/year")
        else:
            df["parsed_timestamp"] = month_first
            print("Timestamp interpretation: month/day/year")

    else:
        df["parsed_timestamp"] = day_first

    df = df.dropna(
        subset=[
            "parsed_timestamp",
            *CFM_NUMERIC_COLUMNS,
        ]
    ).copy()

    # CICFlowMeter timestamps have whole-second precision.
    df["window_start"] = (
        df["parsed_timestamp"].dt.floor("s")
    )

    grouped = df.groupby("window_start").agg(
        flow_count=("Flow Duration", "size"),
        flow_duration_mean=("Flow Duration", "mean"),
        total_fwd_packets_sum=("Total Fwd Packet", "sum"),
        total_backward_packets_sum=("Total Bwd packets", "sum"),
        flow_packets_per_second_mean=("Flow Packets/s", "mean"),
        flow_bytes_per_second_mean=("Flow Bytes/s", "mean"),
        packet_length_mean=("Packet Length Mean", "mean"),
        syn_flag_count_sum=("SYN Flag Count", "sum"),
        ack_flag_count_sum=("ACK Flag Count", "sum"),
        rst_flag_count_sum=("RST Flag Count", "sum"),
    ).reset_index()

    print("Valid CICFlowMeter flow rows:", len(df))
    print("CICFlowMeter windows:", len(grouped))

    if not df.empty:
        print(
            "CICFlowMeter timestamp range:",
            df["parsed_timestamp"].min(),
            "to",
            df["parsed_timestamp"].max(),
        )

    return grouped


def compare_windows(live_df, cfm_df):
    print("\n========== IPV4 LIVE VS CICFLOWMETER ==========")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if live_df.empty:
        print("No live IPv4 feature windows were generated.")
        return

    live_df = live_df.copy()
    cfm_df = cfm_df.copy()

    live_df["window_start"] = pd.to_datetime(
        live_df["window_start"]
    ).dt.floor("s")

    cfm_df["window_start"] = pd.to_datetime(
        cfm_df["window_start"]
    ).dt.floor("s")

    live_df = live_df[
        ["window_start", *FEATURES]
    ]

    comparison = pd.merge(
        cfm_df,
        live_df,
        on="window_start",
        how="outer",
        suffixes=("_cfm", "_live"),
        indicator=True,
    )

    common = comparison[
        comparison["_merge"] == "both"
    ].copy()

    print(
        "CICFlowMeter-only windows:",
        (comparison["_merge"] == "left_only").sum(),
    )

    print(
        "Live-only windows:",
        (comparison["_merge"] == "right_only").sum(),
    )

    print("Matching timestamp windows:", len(common))

    if common.empty:
        print(
            "\nNo matching timestamps. Check timestamp "
            "interpretation and timezone alignment."
        )

    else:
        print("\nFeature comparison:")

        results = []

        for feature in FEATURES:
            cfm_column = feature + "_cfm"
            live_column = feature + "_live"

            common[cfm_column] = pd.to_numeric(
                common[cfm_column],
                errors="coerce",
            )

            common[live_column] = pd.to_numeric(
                common[live_column],
                errors="coerce",
            )

            difference = (
                common[live_column] - common[cfm_column]
            ).abs()

            mean_difference = difference.mean()
            max_difference = difference.max()

            results.append({
                "feature": feature,
                "mean_absolute_difference": mean_difference,
                "maximum_absolute_difference": max_difference,
            })

            print(f"\n{feature}")
            print(
                "  Mean absolute difference:",
                mean_difference,
            )
            print(
                "  Maximum absolute difference:",
                max_difference,
            )

        print("\nFirst matching windows:")

        display_columns = [
            "window_start",
            "flow_count_cfm",
            "flow_count_live",
        ]

        print(
            common[display_columns]
            .head(15)
            .to_string(index=False)
        )

        pd.DataFrame(results).to_csv(
            OUTPUT_DIR / "feature_comparison_summary.csv",
            index=False,
        )

    # Save all results separately from the previous comparison.
    live_df.to_csv(
        OUTPUT_DIR / "live_extractor_windows.csv",
        index=False,
    )

    cfm_df.to_csv(
        OUTPUT_DIR / "cicflowmeter_windows.csv",
        index=False,
    )

    comparison.to_csv(
        OUTPUT_DIR / "window_comparison.csv",
        index=False,
    )

    print("\nIPv4 comparison files saved in:")
    print(OUTPUT_DIR)


def main():
    if not PCAP_FILE.exists():
        raise FileNotFoundError(PCAP_FILE)

    if not CFM_FILE.exists():
        raise FileNotFoundError(CFM_FILE)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    live_df, first_timestamp = process_pcap()

    cfm_df = load_cicflowmeter(first_timestamp)

    compare_windows(live_df, cfm_df)

    print("\n========== IPV4 COMPARISON FINISHED ==========")


if __name__ == "__main__":
    main()
