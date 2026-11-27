
import sqlite3
from pathlib import Path
from datetime import datetime

# --------------------------------------------------
# Demo 4: Threshold-Based DDoS Detection
# --------------------------------------------------

DB_PATH = Path(__file__).resolve().parent / "traffic.db"

# Example thresholds for demonstration only.
# Tune these using measured normal traffic and test traffic.
PACKETS_PER_SECOND_THRESHOLD = 150
SYN_PER_SECOND_THRESHOLD = 50
UNIQUE_SOURCE_IP_THRESHOLD = 15
BYTES_PER_SECOND_THRESHOLD = 250_000


def main():
    if not DB_PATH.exists():
        print(f"[ERROR] Database not found: {DB_PATH}")
        return

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row

        # Find the most recently recorded capture run.
        latest = conn.execute("""
            SELECT run_id
            FROM traffic_windows
            ORDER BY id DESC
            LIMIT 1
        """).fetchone()

        if latest is None:
            print("[INFO] No traffic records found in the database.")
            return

        run_id = latest["run_id"]

        rows = conn.execute("""
            SELECT
                window_start,
                interface,
                packets,
                bytes,
                tcp,
                udp,
                syn,
                dns,
                unique_source_ips
            FROM traffic_windows
            WHERE run_id = ?
            ORDER BY window_start ASC
        """, (run_id,)).fetchall()

    print("=" * 72)
    print(" DEMO 4: THRESHOLD-BASED DDOS DETECTION")
    print("=" * 72)
    print(f"Database       : {DB_PATH}")
    print(f"Capture run ID : {run_id}")
    print(f"Windows analyzed: {len(rows)}")
    print("\nConfigured demonstration thresholds:")
    print(f"Packets/second : > {PACKETS_PER_SECOND_THRESHOLD}")
    print(f"SYN/second     : > {SYN_PER_SECOND_THRESHOLD}")
    print(f"Unique sources : > {UNIQUE_SOURCE_IP_THRESHOLD}")
    print(f"Bytes/second   : > {BYTES_PER_SECOND_THRESHOLD:,}")
    print("\nNOTE: These are example thresholds, not validated"
          " production settings.")
    print("-" * 72)

    suspicious_count = 0

    for row in rows:
        packets_per_second = row["packets"]
        bytes_per_second = row["bytes"]
        syn_per_second = row["syn"]
        unique_sources = row["unique_source_ips"]

        reasons = []

        if packets_per_second > PACKETS_PER_SECOND_THRESHOLD:
            reasons.append("HIGH PACKET RATE")

        if syn_per_second > SYN_PER_SECOND_THRESHOLD:
            reasons.append("HIGH SYN RATE")

        if unique_sources > UNIQUE_SOURCE_IP_THRESHOLD:
            reasons.append("MANY SOURCE IPs")

        if bytes_per_second > BYTES_PER_SECOND_THRESHOLD:
            reasons.append("HIGH BYTE RATE")

        timestamp = datetime.fromtimestamp(
            row["window_start"]
        ).strftime("%Y-%m-%d %H:%M:%S")

        print(f"\nWindow: {timestamp}")
        print(f"  Interface       : {row['interface']}")
        print(f"  Packets/second  : {packets_per_second}")
        print(f"  Bytes/second    : {bytes_per_second:,}")
        print(f"  TCP packets     : {row['tcp']}")
        print(f"  UDP packets     : {row['udp']}")
        print(f"  SYN packets     : {syn_per_second}")
        print(f"  DNS packets     : {row['dns']}")
        print(f"  Unique source IPs: {unique_sources}")

        if reasons:
            suspicious_count += 1
            print("  STATUS          : [ALERT] Potentially suspicious")
            print("  Triggered rules : " + ", ".join(reasons))
        else:
            print("  STATUS          : [NORMAL] No configured threshold exceeded")

    print("\n" + "=" * 72)
    print(" DETECTION SUMMARY")
    print("=" * 72)
    print(f"Total windows analyzed      : {len(rows)}")
    print(f"Potentially suspicious      : {suspicious_count}")
    print(f"No threshold exceeded       : {len(rows) - suspicious_count}")
    print("\nDetection completed.")
    print("An alert is not proof of a DDoS attack.")
    print("This demo detects threshold violations only;")
    print("it does not block traffic or perform ML classification.")


if __name__ == "__main__":
    main()
