import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scapy.all import rdpcap, IP, TCP, UDP

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.live_flow_extractor import LiveFlowExtractor

PCAP = Path("data/cicflowmeter_test/input/normal_browsing.pcap")
CIC_CSV = Path("data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv")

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

CIC_COLUMNS = {
    "Flow Duration": "flow_duration_mean",
    "Total Fwd Packet": "total_fwd_packets_sum",
    "Total Bwd packets": "total_backward_packets_sum",
    "Flow Packets/s": "flow_packets_per_second_mean",
    "Flow Bytes/s": "flow_bytes_per_second_mean",
    "Packet Length Mean": "packet_length_mean",
    "SYN Flag Count": "syn_flag_count_sum",
    "ACK Flag Count": "ack_flag_count_sum",
    "RST Flag Count": "rst_flag_count_sum",
}

print("=" * 75)
print("SAME-PCAP TCP/UDP COMPARISON: PYTHON vs CICFLOWMETER")
print("=" * 75)

all_packets = rdpcap(str(PCAP))

tcp_udp_packets = [
    packet for packet in all_packets
    if IP in packet and (TCP in packet or UDP in packet)
]

print("\nTotal PCAP packets:", len(all_packets))
print("IPv4 TCP/UDP packets used:", len(tcp_udp_packets))
print("Excluded packets:", len(all_packets) - len(tcp_udp_packets))

extractor = LiveFlowExtractor(
    tcp_idle_timeout=30.0,
    udp_idle_timeout=30.0
)

python_windows = []

for packet in tcp_udp_packets:
    python_windows.extend(extractor.add_packet(packet))

python_windows.extend(extractor.close())

py = pd.DataFrame(python_windows)

if py.empty:
    print("\nERROR: Python extractor generated no valid windows.")
    print("Statistics:", extractor.get_statistics())
    raise SystemExit(1)

py["window"] = pd.to_datetime(py["window_start"]).dt.floor("s")

print("\nPYTHON TCP/UDP EXTRACTOR")
print("Generated windows:", len(py))
print("Total valid flows:", int(py["flow_count"].sum()))
print("Statistics:", extractor.get_statistics())

cic = pd.read_csv(CIC_CSV)

print("\nCICFLOWMETER")
print("Original CSV records:", len(cic))

cic["Timestamp"] = pd.to_datetime(
    cic["Timestamp"],
    dayfirst=True,
    errors="coerce"
)

cic = cic.dropna(subset=["Timestamp"])
cic = cic[cic["Protocol"].isin([6, 17])].copy()
cic["window"] = cic["Timestamp"].dt.floor("s")

cic_agg = cic.groupby("window").agg(
    flow_count=("Flow Duration", "size"),
    **{
        new: (old, "mean" if "mean" in new else "sum")
        for old, new in CIC_COLUMNS.items()
    }
).reset_index()

print("Valid CIC TCP/UDP records:", len(cic))
print("Generated windows:", len(cic_agg))
print("Total CIC TCP/UDP flows:", len(cic))

py_compare = py[["window"] + FEATURES].copy()
cic_compare = cic_agg[["window"] + FEATURES].copy()

merged = py_compare.merge(
    cic_compare,
    on="window",
    how="inner",
    suffixes=("_python", "_cic")
)

print("\n" + "=" * 75)
print("WINDOW ALIGNMENT")
print("=" * 75)
print("Python windows:", len(py_compare))
print("CIC windows:", len(cic_compare))
print("Common windows:", len(merged))

if merged.empty:
    print("\nNo matching windows. Check timestamp interpretation.")
    print("\nPython sample timestamps:")
    print(py_compare["window"].head(5).to_string(index=False))
    print("\nCIC sample timestamps:")
    print(cic_compare["window"].head(5).to_string(index=False))
    raise SystemExit(0)

print("\n" + "=" * 75)
print("FEATURE COMPARISON ON COMMON WINDOWS")
print("=" * 75)

for feature in FEATURES:
    a = pd.to_numeric(
        merged[f"{feature}_python"],
        errors="coerce"
    )
    b = pd.to_numeric(
        merged[f"{feature}_cic"],
        errors="coerce"
    )

    valid = np.isfinite(a) & np.isfinite(b)
    a = a[valid]
    b = b[valid]

    if len(a) == 0:
        print(f"\n{feature}: No valid values")
        continue

    difference = np.abs(a - b)

    correlation = (
        a.corr(b)
        if len(a) > 1 and a.nunique() > 1 and b.nunique() > 1
        else float("nan")
    )

    print(f"\n{feature}")
    print(f"  Python mean : {a.mean():.6f}")
    print(f"  CIC mean    : {b.mean():.6f}")
    print(f"  MAE         : {difference.mean():.6f}")
    print(f"  Max diff    : {difference.max():.6f}")
    print(f"  Correlation : {correlation:.6f}")

print("\n" + "=" * 75)
print("FIRST 10 COMMON WINDOWS")
print("=" * 75)

display_columns = ["window"]

for feature in FEATURES:
    display_columns.extend([
        f"{feature}_python",
        f"{feature}_cic",
    ])

print(
    merged[display_columns]
    .head(10)
    .to_string(index=False)
)

print("\nTCP/UDP comparison completed.")
print("Original extractor, PCAP, CSV and trained models were not modified.")
