
import sqlite3
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from scapy.all import (
    sniff, IP, TCP, UDP, DNS,
    get_if_list, get_if_addr
)

DB_PATH = Path(__file__).resolve().parent / "traffic.db"
TARGET_DURATION = 30


def select_interface():
    candidates = []

    for iface in get_if_list():
        try:
            address = get_if_addr(iface)
            if not address or address == "0.0.0.0":
                continue

            ip = ipaddress.ip_address(address)
            if ip.is_loopback or ip.is_link_local:
                continue

            candidates.append((iface, address))
        except Exception:
            continue

    if not candidates:
        raise RuntimeError("No suitable network interface found.")

    print("Available interfaces:")
    for number, (iface, address) in enumerate(candidates, start=1):
        print(f"{number}. {iface} | IPv4: {address}")

    choice = input("Select your active interface: ").strip()

    if not choice.isdigit() or not 1 <= int(choice) <= len(candidates):
        raise ValueError("Invalid interface selection.")

    return candidates[int(choice) - 1]


def main():
    iface, address = select_interface()
    run_id = str(uuid4())

    print(f"\nSelected interface: {iface}")
    print(f"Local IPv4: {address}")
    print(f"Capturing for up to {TARGET_DURATION} seconds...")

    packets = sniff(
        iface=iface,
        timeout=TARGET_DURATION,
        store=True
    )

    # Aggregate IPv4 packets into one-second windows.
    windows = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0,
        "tcp": 0,
        "udp": 0,
        "syn": 0,
        "dns": 0,
        "sources": set()
    })

    for packet in packets:
        if IP not in packet:
            continue

        second = int(float(packet.time))
        row = windows[second]

        row["packets"] += 1
        row["bytes"] += len(packet)
        row["sources"].add(packet[IP].src)

        if TCP in packet:
            row["tcp"] += 1
            if packet[TCP].flags & 0x02:
                row["syn"] += 1

        if UDP in packet:
            row["udp"] += 1

        if DNS in packet:
            row["dns"] += 1

    # Use Python's built-in SQLite support.
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS traffic_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                window_start INTEGER NOT NULL,
                interface TEXT NOT NULL,
                packets INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                tcp INTEGER NOT NULL,
                udp INTEGER NOT NULL,
                syn INTEGER NOT NULL,
                dns INTEGER NOT NULL,
                unique_source_ips INTEGER NOT NULL,
                UNIQUE(run_id, window_start)
            )
        """)

        conn.executemany("""
            INSERT OR IGNORE INTO traffic_windows (
                run_id, window_start, interface,
                packets, bytes, tcp, udp, syn, dns,
                unique_source_ips
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            (
                run_id,
                second,
                iface,
                row["packets"],
                row["bytes"],
                row["tcp"],
                row["udp"],
                row["syn"],
                row["dns"],
                len(row["sources"])
            )
            for second, row in sorted(windows.items())
        ])

        conn.commit()

        saved = conn.execute(
            "SELECT COUNT(*) FROM traffic_windows WHERE run_id = ?",
            (run_id,)
        ).fetchone()[0]

        print(f"\nDatabase: {DB_PATH}")
        print(f"Total packets captured: {len(packets)}")
        print(f"IPv4 windows saved: {saved}")
        print(f"Capture run ID: {run_id}")

        print("\nLatest saved records:")
        rows = conn.execute("""
            SELECT
                datetime(window_start, 'unixepoch'),
                packets, bytes, tcp, udp, syn, dns,
                unique_source_ips
            FROM traffic_windows
            WHERE run_id = ?
            ORDER BY window_start
            LIMIT 10
        """, (run_id,)).fetchall()

        for row in rows:
            print(row)

    print("\nDemo 3 completed: traffic features saved.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}")
    except PermissionError:
        print("Permission denied. Check interface access and file permissions.")
    except Exception as exc:
        print(f"Capture or database operation failed: {exc}")
