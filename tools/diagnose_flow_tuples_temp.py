from collections import Counter
from pathlib import Path

import pandas as pd
from scapy.all import rdpcap, IP, TCP, UDP

pcap_path = Path("data/cicflowmeter_test/input/normal_browsing.pcap")
csv_path = Path("data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv")

def canonical_key(src_ip, src_port, dst_ip, dst_port, protocol):
    first = (str(src_ip), int(src_port))
    second = (str(dst_ip), int(dst_port))
    return (int(protocol), *sorted((first, second)))

packets = rdpcap(str(pcap_path))
python_counts = Counter()

for packet in packets:
    if IP not in packet:
        continue

    ip = packet[IP]
    protocol = int(ip.proto)
    src_port = 0
    dst_port = 0

    if TCP in packet:
        protocol = 6
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
    elif UDP in packet:
        protocol = 17
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)

    key = canonical_key(ip.src, src_port, ip.dst, dst_port, protocol)
    python_counts[key] += 1

cic = pd.read_csv(csv_path)
cic = cic[cic["Protocol"] != 0].copy()
cic_counts = Counter()

for _, row in cic.iterrows():
    key = canonical_key(
        row["Src IP"], row["Src Port"],
        row["Dst IP"], row["Dst Port"],
        row["Protocol"]
    )
    cic_counts[key] += 1

python_keys = set(python_counts)
cic_keys = set(cic_counts)

print("\n========== CANONICAL 5-TUPLE COMPARISON ==========")
print("PCAP IPv4 packets:", sum(python_counts.values()))
print("Unique PCAP tuples:", len(python_keys))
print("Valid CIC CSV records:", len(cic))
print("Unique CIC tuples:", len(cic_keys))
print("Tuples present in both:", len(python_keys & cic_keys))
print("PCAP-only tuples:", len(python_keys - cic_keys))
print("CIC-only tuples:", len(cic_keys - python_keys))

print("\n========== PCAP-ONLY TUPLES ==========")
for key in sorted(python_keys - cic_keys):
    print(key, "| packets:", python_counts[key])

print("\n========== CIC-ONLY TUPLES ==========")
for key in sorted(cic_keys - python_keys):
    print(key, "| CIC records:", cic_counts[key])

print("\n========== TUPLES WITH MULTIPLE CIC RECORDS ==========")
for key, count in sorted(cic_counts.items()):
    if count > 1:
        print(key, "| CIC records:", count, "| PCAP packets:", python_counts[key])

