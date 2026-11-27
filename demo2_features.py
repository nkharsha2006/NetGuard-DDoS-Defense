
from collections import defaultdict
from scapy.all import sniff, IP, IPv6, TCP, UDP, DNS
from scapy.all import get_if_list, get_if_addr
import ipaddress
import time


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
        raise RuntimeError("No suitable IPv4 interface found.")

    print("\nAvailable interfaces:")
    for number, (iface, address) in enumerate(candidates, 1):
        print(f"{number}. {iface} | IPv4: {address}")

    choice = input("\nSelect your active interface: ").strip()

    if not choice.isdigit() or not 1 <= int(choice) <= len(candidates):
        raise ValueError("Invalid interface selection.")

    return candidates[int(choice) - 1]


def main():
    iface, address = select_interface()

    print(f"\nSelected interface: {iface}")
    print(f"Local IPv4: {address}")
    print("Capturing for 30 seconds...")
    print("Generate ordinary network traffic during capture.\n")

    packets = sniff(iface=iface, timeout=30, store=True)

    windows = defaultdict(lambda: {
        "total_packets": 0,
        "ipv4_packets": 0,
        "ipv6_packets": 0,
        "total_bytes": 0,
        "tcp_packets": 0,
        "udp_packets": 0,
        "syn_flag": 0,
        "ack_flag": 0,
        "syn_ack": 0,
        "fin_flag": 0,
        "rst_flag": 0,
        "psh_flag": 0,
        "urg_flag": 0,
        "dns_packets": 0,
        "unique_sources": set(),
        "source_ports": set(),
        "destination_ports": set(),
    })

    for packet in packets:
        # Use capture timestamp for one-second windows.
        second = int(float(packet.time))
        row = windows[second]

        row["total_packets"] += 1
        row["total_bytes"] += len(packet)

        if IP in packet:
            row["ipv4_packets"] += 1
            row["unique_sources"].add(packet[IP].src)
        elif IPv6 in packet:
            row["ipv6_packets"] += 1
            row["unique_sources"].add(packet[IPv6].src)

        if TCP in packet:
            row["tcp_packets"] += 1
            tcp = packet[TCP]
            flags = int(tcp.flags)

            row["source_ports"].add(tcp.sport)
            row["destination_ports"].add(tcp.dport)

            if flags & 0x02:
                row["syn_flag"] += 1
            if flags & 0x10:
                row["ack_flag"] += 1
            if (flags & 0x12) == 0x12:
                row["syn_ack"] += 1
            if flags & 0x01:
                row["fin_flag"] += 1
            if flags & 0x04:
                row["rst_flag"] += 1
            if flags & 0x08:
                row["psh_flag"] += 1
            if flags & 0x20:
                row["urg_flag"] += 1

        if UDP in packet:
            row["udp_packets"] += 1
            row["source_ports"].add(packet[UDP].sport)
            row["destination_ports"].add(packet[UDP].dport)

        if DNS in packet:
            row["dns_packets"] += 1

    if not packets:
        print("No packets captured. Check the interface and permissions.")
        return

    print(f"\nTotal captured packets: {len(packets)}")
    print("\nLABELED TRAFFIC FEATURES")
    print("=" * 55)

    for second in sorted(windows):
        row = windows[second]

        print(f"\nTime window: {time.strftime('%H:%M:%S', time.localtime(second))}")
        print("-" * 45)
        print(f"Total packets                 : {row['total_packets']}")
        print(f"Total bytes                   : {row['total_bytes']}")
        print(f"IPv4 packets                  : {row['ipv4_packets']}")
        print(f"IPv6 packets                  : {row['ipv6_packets']}")
        print(f"TCP packets                   : {row['tcp_packets']}")
        print(f"UDP packets                   : {row['udp_packets']}")
        print(f"TCP SYN flag count            : {row['syn_flag']}")
        print(f"TCP ACK flag count            : {row['ack_flag']}")
        print(f"TCP SYN-ACK flag count        : {row['syn_ack']}")
        print(f"TCP FIN flag count            : {row['fin_flag']}")
        print(f"TCP RST flag count            : {row['rst_flag']}")
        print(f"TCP PSH flag count            : {row['psh_flag']}")
        print(f"TCP URG flag count            : {row['urg_flag']}")
        print(f"DNS packets                   : {row['dns_packets']}")
        print(f"Unique source IP addresses    : {len(row['unique_sources'])}")
        print(f"Distinct source ports         : {len(row['source_ports'])}")
        print(f"Distinct destination ports    : {len(row['destination_ports'])}")
        print(f"Packet rate (packets/second)  : {row['total_packets']}")
        print(f"Byte rate (bytes/second)      : {row['total_bytes']}")

    print("\nFeature extraction completed.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}")
    except Exception as exc:
        print(f"Capture or processing failed: {exc}")
