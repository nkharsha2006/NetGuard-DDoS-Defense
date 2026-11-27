"""
Live Traffic and Detection Results Inspector
DDoS Protection System for Cloud-Based Infrastructure

Run this script anytime to see:
1. Latest traffic volume and rates
2. Latest ML predictions and attack probabilities
3. Current mitigation decisions and tracked sources
"""

import sqlite3
from datetime import datetime
from pathlib import Path
import pandas as pd

TRAFFIC_DB = Path("data/traffic.db")
MITIGATION_DB = Path("data/mitigation.db")


def inspect_traffic():
    print("=" * 70)
    print("       1. LIVE TRAFFIC & THRESHOLD DETECTION (traffic_windows)")
    print("=" * 70)

    if not TRAFFIC_DB.exists():
        print("data/traffic.db does not exist yet. Run live_capture.py first.")
        return

    conn = sqlite3.connect(TRAFFIC_DB)
    cur = conn.cursor()

    total_count = cur.execute("SELECT COUNT(*) FROM traffic_windows").fetchone()[0]
    print(f"Total Traffic Windows Logged: {total_count:,}")

    if total_count == 0:
        conn.close()
        return

    summary = cur.execute("""
        SELECT 
            MIN(packets_per_second), MAX(packets_per_second), AVG(packets_per_second),
            MIN(bytes_per_second), MAX(bytes_per_second), AVG(bytes_per_second)
        FROM traffic_windows
    """).fetchone()

    print(f"Packet Rate: Min={summary[0]:.1f}/s | Max={summary[1]:.1f}/s | Avg={summary[2]:.1f}/s")
    print(f"Byte Rate  : Min={summary[3]:.1f} B/s | Max={summary[4]/1024:.1f} KB/s | Avg={summary[5]/1024:.1f} KB/s")

    print("\nLatest 5 Traffic Windows:")
    latest_traffic = pd.read_sql("""
        SELECT 
            id, 
            datetime(window_start, 'unixepoch', 'localtime') AS local_time,
            packet_count AS packets, 
            total_bytes AS bytes,
            packets_per_second AS pkt_per_sec,
            syn_count AS syn,
            ack_count AS ack,
            unique_source_ips AS unique_ips
        FROM traffic_windows 
        ORDER BY id DESC LIMIT 5
    """, conn)
    print(latest_traffic.to_string(index=False))

    print("\n" + "=" * 70)
    print("       2. MACHINE LEARNING INFERENCE (ml_prediction_windows)")
    print("=" * 70)

    ml_count = cur.execute("SELECT COUNT(*) FROM ml_prediction_windows").fetchone()[0]
    print(f"Total ML Windows Evaluated: {ml_count:,}")

    if ml_count > 0:
        latest_ml = pd.read_sql("""
            SELECT 
                id,
                datetime(window_start, 'unixepoch', 'localtime') AS local_time,
                flow_count,
                round(flow_packets_per_second_mean, 1) AS flow_pps,
                round(flow_bytes_per_second_mean, 1) AS flow_bps,
                round(packet_length_mean, 1) AS pkt_len,
                random_forest_prediction AS rf_pred,
                round(random_forest_attack_probability, 3) AS rf_prob,
                svc_prediction AS svc_pred,
                round(svc_decision_score, 3) AS svc_score
            FROM ml_prediction_windows
            ORDER BY id DESC LIMIT 10
        """, conn)
        print("\nLatest 10 ML Prediction Windows:")
        print(latest_ml.to_string(index=False))

    conn.close()


def inspect_mitigation():
    print("\n" + "=" * 70)
    print("       3. SOURCE TRACKING & MITIGATION (data/mitigation.db)")
    print("=" * 70)

    if not MITIGATION_DB.exists():
        print("data/mitigation.db does not exist yet.")
        return

    conn = sqlite3.connect(MITIGATION_DB)
    cur = conn.cursor()

    status_row = cur.execute("SELECT status, started_at, heartbeat_at FROM capture_status WHERE id=1").fetchone()
    if status_row:
        status, started, heartbeat = status_row
        print(f"Capture Status: {status}")
    else:
        print("Capture Status: No active process registered")

    sources_count = cur.execute("SELECT COUNT(*) FROM mitigation_current_sources").fetchone()[0]
    print(f"Currently Tracked Sources: {sources_count}")

    if sources_count > 0:
        sources = pd.read_sql("SELECT source_ip, action, scope, updated_at_utc FROM mitigation_current_sources", conn)
        print("\nTracked Source Details:")
        print(sources.to_string(index=False))

    events_count = cur.execute("SELECT COUNT(*) FROM mitigation_events").fetchone()[0]
    print(f"Mitigation Decision Events: {events_count}")

    if events_count > 0:
        events = pd.read_sql("SELECT id, source_ip, action, scope, reasons_json FROM mitigation_events ORDER BY id DESC LIMIT 5", conn)
        print("\nLatest Decision Events:")
        print(events.to_string(index=False))

    conn.close()


if __name__ == "__main__":
    inspect_traffic()
    inspect_mitigation()
    print("\n" + "=" * 70)
    print("Inspection complete.")
    print("=" * 70)
