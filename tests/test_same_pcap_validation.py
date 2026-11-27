"""
Automated regression test: Same-PCAP validation of LiveFlowExtractor vs CICFlowMeter.
Uses data/cicflowmeter_test/input/normal_browsing.pcap and data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv.
Validates:
- High correlation (>= 0.99) across features
- Exact flag matching (SYN, ACK, RST r = 1.0, MAE = 0)
- Backward packet count exact matching (r = 1.0, MAE = 0)
"""

from pathlib import Path
import numpy as np
import pandas as pd
import pytest
from scapy.all import rdpcap, IP

from src.live_flow_extractor import LiveFlowExtractor, MODEL_FEATURES

ROOT = Path(__file__).resolve().parent.parent
PCAP_PATH = ROOT / "data" / "cicflowmeter_test" / "input" / "normal_browsing.pcap"
CIC_CSV_PATH = ROOT / "data" / "cicflowmeter_test" / "output" / "normal_browsing.pcap_Flow.csv"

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


@pytest.mark.skipif(not PCAP_PATH.exists() or not CIC_CSV_PATH.exists(), reason="PCAP or CICFlowMeter CSV missing")
def test_same_pcap_correlation_and_feature_matching():
    packets = rdpcap(str(PCAP_PATH))
    ipv4_packets = [p for p in packets if IP in p]

    extractor = LiveFlowExtractor(tcp_idle_timeout=30.0, udp_idle_timeout=30.0)
    py_windows = []
    for pkt in ipv4_packets:
        py_windows.extend(extractor.add_packet(pkt))
    py_windows.extend(extractor.close())

    py_df = pd.DataFrame(py_windows)
    assert not py_df.empty, "Python extractor generated no windows"
    py_df["window"] = pd.to_datetime(py_df["window_start"]).dt.floor("s")

    cic_df = pd.read_csv(CIC_CSV_PATH)
    cic_df["Timestamp"] = pd.to_datetime(cic_df["Timestamp"], dayfirst=True, errors="coerce")
    cic_df = cic_df.dropna(subset=["Timestamp"])
    cic_df = cic_df[cic_df["Protocol"] != 0].copy()
    cic_df["window"] = cic_df["Timestamp"].dt.floor("s")

    cic_agg = cic_df.groupby("window").agg(
        flow_count=("Flow Duration", "size"),
        **{new: (old, "mean" if "mean" in new else "sum") for old, new in CIC_COLUMNS.items()}
    ).reset_index()

    merged = py_df[["window"] + MODEL_FEATURES].merge(
        cic_agg[["window"] + MODEL_FEATURES],
        on="window",
        how="inner",
        suffixes=("_py", "_cic")
    )

    assert len(merged) == 23, f"Expected 23 aligned windows, got {len(merged)}"

    # Exact matches: Backward packets, SYN, ACK, RST
    for flag in ["syn_flag_count_sum", "ack_flag_count_sum", "rst_flag_count_sum", "total_backward_packets_sum"]:
        diff = np.abs(merged[f"{flag}_py"] - merged[f"{flag}_cic"])
        assert diff.max() == 0, f"{flag} had discrepancies: max diff={diff.max()}"

    # High correlation features (>= 0.998)
    for feat in ["flow_count", "flow_duration_mean", "total_fwd_packets_sum", "flow_packets_per_second_mean", "flow_bytes_per_second_mean", "packet_length_mean"]:
        a = merged[f"{feat}_py"]
        b = merged[f"{feat}_cic"]
        corr = a.corr(b)
        assert corr >= 0.998, f"{feat} correlation {corr:.6f} was below 0.998"
