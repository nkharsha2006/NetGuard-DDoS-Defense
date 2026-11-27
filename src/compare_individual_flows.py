
"""
Individual Flow Comparison Audit
DDoS Protection System for Cloud-Based Infrastructure

Compares LiveFlowExtractor records with CICFlowMeter records
generated from the same PCAP.

Matching:
- Protocol
- Bidirectional endpoint pair
- Timestamp proximity
- Forward/backward packet counts
- Payload bytes
- Flow duration

Uses global one-to-one assignment within each endpoint group.
Does not modify production models, datasets, or extractor.
"""

from pathlib import Path

import numpy as np
import pandas as pd
from scipy.optimize import linear_sum_assignment


# ============================================================
# PATHS
# ============================================================

ROOT = Path(__file__).resolve().parent.parent

AUDIT_DIR = (
    ROOT / "data" / "cicflowmeter_test"
    / "individual_flow_audit_20261103"
)

LIVE_PATH = AUDIT_DIR / "live_individual_flows.csv"
CFM_PATH = AUDIT_DIR / "cicflowmeter_original.csv"

OUTPUT_PATH = AUDIT_DIR / "individual_flow_comparison.csv"
SUMMARY_PATH = AUDIT_DIR / "individual_flow_comparison_summary.txt"
UNMATCHED_LIVE_PATH = AUDIT_DIR / "unmatched_live_flows.csv"
UNMATCHED_CFM_PATH = AUDIT_DIR / "unmatched_cfm_flows.csv"


# ============================================================
# CONFIGURATION
# ============================================================

# CICFlowMeter timestamps contain whole seconds.
# A live flow should normally begin within this tolerance.
MAX_TIMESTAMP_DIFFERENCE = 2.0

# Cost weights for global assignment.
TIME_WEIGHT = 10.0
PACKET_WEIGHT = 5.0
PAYLOAD_WEIGHT = 2.0
DURATION_WEIGHT = 0.01

INVALID_COST = 1_000_000_000.0


# ============================================================
# HELPERS
# ============================================================

def endpoint(ip, port):
    return (str(ip).strip(), int(float(port)))


def flow_key(protocol, src_ip, src_port, dst_ip, dst_port):

    first = endpoint(src_ip, src_port)
    second = endpoint(dst_ip, dst_port)

    return (
        int(float(protocol)),
        tuple(sorted((first, second))),
    )


def safe_float(value):

    try:
        result = float(value)

        if np.isfinite(result):
            return result

    except (TypeError, ValueError):
        pass

    return np.nan


# ============================================================
# LIVE DATA
# ============================================================

def prepare_live(df):

    df = df.copy()

    df["valid_record"] = (
        df["valid_record"]
        .astype(str)
        .str.strip()
        .str.lower()
        .isin(["true", "1", "yes"])
    )

    df = df[df["valid_record"]].copy()

    numeric_columns = [
        "protocol",
        "src_port",
        "dst_port",
        "first_seen",
        "last_seen",
        "packet_count",
        "total_fwd_packets",
        "total_backward_packets",
        "payload_bytes",
        "flow_duration",
        "flow_packets_per_second",
        "flow_bytes_per_second",
        "packet_length_mean",
        "syn_flag_count",
        "ack_flag_count",
        "rst_flag_count",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        )

    df["endpoint_key"] = df.apply(
        lambda r: flow_key(
            r["protocol"],
            r["src_ip"],
            r["src_port"],
            r["dst_ip"],
            r["dst_port"],
        ),
        axis=1,
    )

    return df.reset_index(drop=True)


# ============================================================
# CICFLOWMETER DATA
# ============================================================

def prepare_cfm(df):

    df = df.copy()

    numeric_columns = [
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
        "SYN Flag Count",
        "ACK Flag Count",
        "RST Flag Count",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        )

    parsed = pd.to_datetime(
        df["Timestamp"].astype(str).str.strip(),
        format="%d/%m/%Y %I:%M:%S %p",
        errors="coerce",
    )

    # Convert India local time to Unix seconds.
    # Pandas in this environment uses datetime64[us].
    df["timestamp_epoch"] = (
        parsed.dt.tz_localize("Asia/Kolkata")
        .astype("int64") / 1_000_000
    )

    df["endpoint_key"] = df.apply(
        lambda r: flow_key(
            r["Protocol"],
            r["Src IP"],
            r["Src Port"],
            r["Dst IP"],
            r["Dst Port"],
        ),
        axis=1,
    )

    df["packet_count"] = (
        df["Total Fwd Packet"]
        + df["Total Bwd packets"]
    )

    df["payload_bytes"] = (
        df["Total Length of Fwd Packet"]
        + df["Total Length of Bwd Packet"]
    )

    return df.reset_index(drop=True)


# ============================================================
# MATCHING COST
# ============================================================

def calculate_cost(live_row, cfm_row):

    live_time = live_row["first_seen"]
    cfm_time = cfm_row["timestamp_epoch"]

    if pd.isna(live_time) or pd.isna(cfm_time):
        return INVALID_COST

    time_difference = abs(live_time - cfm_time)

    # CICFlowMeter records timestamps to whole seconds.
    if time_difference > MAX_TIMESTAMP_DIFFERENCE:
        return INVALID_COST

    # Direction-independent packet count.
    live_packets = safe_float(live_row["packet_count"])
    cfm_packets = safe_float(cfm_row["packet_count"])

    live_payload = safe_float(live_row["payload_bytes"])
    cfm_payload = safe_float(cfm_row["payload_bytes"])

    live_duration = safe_float(live_row["flow_duration"])
    cfm_duration = safe_float(cfm_row["Flow Duration"])

    if any(pd.isna(v) for v in [
        live_packets,
        cfm_packets,
        live_payload,
        cfm_payload,
        live_duration,
        cfm_duration,
    ]):
        return INVALID_COST

    packet_difference = abs(live_packets - cfm_packets)

    payload_difference = abs(live_payload - cfm_payload)

    duration_difference = abs(live_duration - cfm_duration)

    # Log-scaled differences prevent large byte values
    # from dominating the assignment.
    cost = (
        TIME_WEIGHT * time_difference
        + PACKET_WEIGHT * packet_difference
        + PAYLOAD_WEIGHT * np.log1p(payload_difference)
        + DURATION_WEIGHT * np.log1p(duration_difference)
    )

    return float(cost)


# ============================================================
# GLOBAL ONE-TO-ONE MATCHING
# ============================================================

def match_flows(live, cfm):

    matches = []

    live_used = set()
    cfm_used = set()

    common_keys = set(live["endpoint_key"]) & set(
        cfm["endpoint_key"]
    )

    for key in common_keys:

        live_group = live[
            live["endpoint_key"] == key
        ]

        cfm_group = cfm[
            cfm["endpoint_key"] == key
        ]

        live_indices = live_group.index.tolist()
        cfm_indices = cfm_group.index.tolist()

        cost_matrix = np.full(
            (len(cfm_indices), len(live_indices)),
            INVALID_COST,
            dtype=float,
        )

        for i, cfm_index in enumerate(cfm_indices):

            for j, live_index in enumerate(live_indices):

                cost_matrix[i, j] = calculate_cost(
                    live.loc[live_index],
                    cfm.loc[cfm_index],
                )

        row_indices, col_indices = linear_sum_assignment(
            cost_matrix
        )

        for row, col in zip(row_indices, col_indices):

            cost = cost_matrix[row, col]

            if cost >= INVALID_COST:
                continue

            cfm_index = cfm_indices[row]
            live_index = live_indices[col]

            matches.append({
                "cfm_index": cfm_index,
                "live_index": live_index,
                "matching_cost": cost,
                "match_status": "MATCHED",
            })

            cfm_used.add(cfm_index)
            live_used.add(live_index)

    for index in cfm.index:

        if index not in cfm_used:

            matches.append({
                "cfm_index": index,
                "live_index": None,
                "matching_cost": np.nan,
                "match_status": "UNMATCHED",
            })

    unmatched_live = set(live.index) - live_used

    return matches, unmatched_live


# ============================================================
# FEATURE COMPARISON
# ============================================================

def compare_matches(live, cfm, matches):

    output = []

    feature_pairs = [
        ("Flow Duration", "flow_duration"),
        ("Flow Packets/s", "flow_packets_per_second"),
        ("Flow Bytes/s", "flow_bytes_per_second"),
        ("Packet Length Mean", "packet_length_mean"),
        ("SYN Flag Count", "syn_flag_count"),
        ("ACK Flag Count", "ack_flag_count"),
        ("RST Flag Count", "rst_flag_count"),
    ]

    for match in matches:

        cfm_index = match["cfm_index"]
        live_index = match["live_index"]

        c = cfm.loc[cfm_index]

        result = {
            "cfm_index": cfm_index,
            "live_index": live_index,
            "match_status": match["match_status"],
            "matching_cost": match["matching_cost"],
            "cfm_src_ip": c["Src IP"],
            "cfm_src_port": c["Src Port"],
            "cfm_dst_ip": c["Dst IP"],
            "cfm_dst_port": c["Dst Port"],
            "cfm_timestamp": c["Timestamp"],
            "cfm_timestamp_epoch": c["timestamp_epoch"],
        }

        if live_index is None:
            output.append(result)
            continue

        l = live.loc[live_index]

        same_direction = (
            endpoint(l["src_ip"], l["src_port"])
            == endpoint(c["Src IP"], c["Src Port"])
        )

        if same_direction:
            direction = "SAME"
            live_fwd = l["total_fwd_packets"]
            live_bwd = l["total_backward_packets"]
        else:
            direction = "REVERSED"
            live_fwd = l["total_backward_packets"]
            live_bwd = l["total_fwd_packets"]

        cfm_fwd = c["Total Fwd Packet"]
        cfm_bwd = c["Total Bwd packets"]

        result.update({

            "direction": direction,

            "live_first_seen": l["first_seen"],

            "timestamp_difference_seconds": (
                l["first_seen"] - c["timestamp_epoch"]
            ),

            "live_packet_count": l["packet_count"],
            "cfm_packet_count": c["packet_count"],

            "live_fwd_packets_aligned": live_fwd,
            "cfm_fwd_packets": cfm_fwd,

            "live_bwd_packets_aligned": live_bwd,
            "cfm_bwd_packets": cfm_bwd,

            "forward_packet_match": (
                live_fwd == cfm_fwd
            ),

            "backward_packet_match": (
                live_bwd == cfm_bwd
            ),

            "payload_bytes_live": l["payload_bytes"],
            "payload_bytes_cfm": c["payload_bytes"],

            "payload_match": (
                l["payload_bytes"] == c["payload_bytes"]
            ),
        })

        for cfm_feature, live_feature in feature_pairs:

            cfm_value = c[cfm_feature]
            live_value = l[live_feature]

            result[f"cfm_{live_feature}"] = cfm_value
            result[f"live_{live_feature}"] = live_value

            result[
                f"{live_feature}_absolute_difference"
            ] = abs(live_value - cfm_value)

        output.append(result)

    return pd.DataFrame(output)


# ============================================================
# SUMMARY
# ============================================================

def write_summary(comparison, unmatched_live, unmatched_cfm):

    matched = comparison[
        comparison["match_status"] == "MATCHED"
    ]

    lines = [
        "========== INDIVIDUAL FLOW AUDIT ==========",
        f"Matched flows: {len(matched)}",
        f"Unmatched CICFlowMeter flows: {len(unmatched_cfm)}",
        f"Unmatched live flows: {len(unmatched_live)}",
    ]

    if not matched.empty:

        lines.append("\n========== DIRECTION ==========")
        lines.append(matched["direction"].value_counts().to_string())

        lines.append("\n========== TIMESTAMP ==========")

        time_diff = (
            matched["timestamp_difference_seconds"]
            .abs()
        )

        lines.append(
            f"Within 1 second: {(time_diff < 1).sum()}/{len(matched)}"
        )

        lines.append(
            f"Mean absolute difference: {time_diff.mean():.6f} seconds"
        )

        lines.append(
            f"Maximum absolute difference: {time_diff.max():.6f} seconds"
        )

        lines.append("\n========== PACKET VALIDATION ==========")

        for column in [
            "forward_packet_match",
            "backward_packet_match",
            "payload_match",
        ]:

            lines.append(
                f"{column}: {matched[column].sum()}/{len(matched)}"
            )

        lines.append("\n========== FEATURE DIFFERENCES ==========")

        for feature in [
            "flow_duration",
            "flow_packets_per_second",
            "flow_bytes_per_second",
            "packet_length_mean",
            "syn_flag_count",
            "ack_flag_count",
            "rst_flag_count",
        ]:

            column = f"{feature}_absolute_difference"

            values = matched[column].dropna()

            if not values.empty:

                lines.append(
                    f"{feature}: "
                    f"mean_abs_diff={values.mean():.12g}, "
                    f"max_abs_diff={values.max():.12g}, "
                    f"exact_matches={(values == 0).sum()}/{len(values)}"
                )

    report = "\n".join(lines)

    SUMMARY_PATH.write_text(
        report,
        encoding="utf-8",
    )

    print("\n" + report)


# ============================================================
# MAIN
# ============================================================

def main():

    if not LIVE_PATH.exists():
        raise FileNotFoundError(LIVE_PATH)

    if not CFM_PATH.exists():
        raise FileNotFoundError(CFM_PATH)

    print("Loading flow records...")

    live = prepare_live(pd.read_csv(LIVE_PATH))

    cfm = prepare_cfm(
        pd.read_csv(CFM_PATH, low_memory=False)
    )

    print("Valid live flows:", len(live))
    print("CICFlowMeter flows:", len(cfm))

    print(
        "Invalid CFM timestamps:",
        cfm["timestamp_epoch"].isna().sum(),
    )

    print("\nPerforming global one-to-one matching...")

    matches, unmatched_live_indices = match_flows(
        live, cfm
    )

    comparison = compare_matches(
        live, cfm, matches
    )

    comparison.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    unmatched_cfm_indices = comparison.loc[
        comparison["match_status"] == "UNMATCHED",
        "cfm_index",
    ].dropna().astype(int).tolist()

    unmatched_live = live.loc[
        sorted(unmatched_live_indices)
    ]

    unmatched_cfm = cfm.loc[
        unmatched_cfm_indices
    ]

    unmatched_live.to_csv(
        UNMATCHED_LIVE_PATH,
        index=False,
    )

    unmatched_cfm.to_csv(
        UNMATCHED_CFM_PATH,
        index=False,
    )

    write_summary(
        comparison,
        unmatched_live,
        unmatched_cfm,
    )

    print("\n========== OUTPUT FILES ==========")
    print("Comparison:", OUTPUT_PATH)
    print("Summary:", SUMMARY_PATH)
    print("Unmatched live:", UNMATCHED_LIVE_PATH)
    print("Unmatched CFM:", UNMATCHED_CFM_PATH)

    print("\n========== MATCH PREVIEW ==========")

    columns = [
        "cfm_index",
        "live_index",
        "match_status",
        "direction",
        "timestamp_difference_seconds",
        "forward_packet_match",
        "backward_packet_match",
        "payload_match",
    ]

    print(
        comparison[
            [c for c in columns if c in comparison.columns]
        ].to_string(index=False)
    )


if __name__ == "__main__":
    main()
