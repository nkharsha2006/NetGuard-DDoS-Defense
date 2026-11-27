import sqlite3
from pathlib import Path
from datetime import datetime

db_path = Path("data/traffic.db")
connection = sqlite3.connect(db_path)
cursor = connection.cursor()

print("DATABASE TRAFFIC SUMMARY")
print("=" * 55)

summary = cursor.execute("""
SELECT
    COUNT(*),
    MIN(packet_count),
    MAX(packet_count),
    AVG(packet_count),
    MIN(packets_per_second),
    MAX(packets_per_second),
    AVG(packets_per_second),
    MIN(bytes_per_second),
    MAX(bytes_per_second),
    AVG(bytes_per_second)
FROM traffic_windows
""").fetchone()

labels = [
    "Total windows",
    "Minimum packets",
    "Maximum packets",
    "Average packets",
    "Minimum packets/sec",
    "Maximum packets/sec",
    "Average packets/sec",
    "Minimum bytes/sec",
    "Maximum bytes/sec",
    "Average bytes/sec"
]

for label, value in zip(labels, summary):
    print(f"{label}: {value}")

print("\nLATEST 15 TRAFFIC WINDOWS")
print("=" * 55)

rows = cursor.execute("""
SELECT
    id,
    window_start,
    packet_count,
    total_bytes,
    packets_per_second,
    bytes_per_second,
    tcp_count,
    udp_count,
    icmp_count,
    syn_count,
    ack_count,
    rst_count,
    unique_source_ips,
    average_packet_size
FROM traffic_windows
ORDER BY id DESC
LIMIT 15
""").fetchall()

for row in rows:
    print("\nRecord ID:", row[0])
    print("Window start:", datetime.fromtimestamp(row[1]))
    print("Packets:", row[2])
    print("Bytes:", row[3])
    print("Packets/sec:", row[4])
    print("Bytes/sec:", row[5])
    print("TCP / UDP / ICMP:", row[6:9])
    print("SYN / ACK / RST:", row[9:12])
    print("Unique source IPs:", row[12])
    print("Average packet size:", row[13])

connection.close()
