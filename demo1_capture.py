
from scapy.all import (
    sniff, IP, TCP, UDP,
    get_if_list, get_if_addr
)
import ipaddress

def select_interface():
    # Find interfaces with a usable IPv4 address.
    candidates = []

    for iface in get_if_list():
        try:
            ip = get_if_addr(iface)
            if ip and ip != "0.0.0.0":
                addr = ipaddress.ip_address(ip)

                if addr.is_loopback or addr.is_link_local:
                    continue

                candidates.append((iface, ip))
        except Exception:
            continue

    if not candidates:
        raise RuntimeError(
            "No suitable IPv4 interface found."
        )

    print("Available interfaces:")
    for index, (iface, ip) in enumerate(candidates, 1):
        print(f"{index}. {iface} | IPv4: {ip}")

    choice = input(
        "Select the interface number for your network: "
    ).strip()

    if not choice.isdigit():
        raise ValueError("Please enter a valid number.")

    index = int(choice)

    if not 1 <= index <= len(candidates):
        raise ValueError("Selection is out of range.")

    return candidates[index - 1]

def main():
    iface, ip = select_interface()

    print(f"\nSelected interface: {iface}")
    print(f"Current IPv4 address: {ip}")
    print("Capturing up to 20 packets for 30 seconds...")

    packets = sniff(
        iface=iface,
        count=20,
        timeout=30,
        store=True
    )

    print(f"\nTotal packets captured: {len(packets)}")

    for i, packet in enumerate(packets, 1):
        protocol = "OTHER"
        src_port = "-"
        dst_port = "-"

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        else:
            src_ip = "-"
            dst_ip = "-"

        print(
            f"{i:02d} | {protocol:5} | "
            f"{src_ip}:{src_port} -> "
            f"{dst_ip}:{dst_port} | "
            f"Size: {len(packet)} bytes"
        )

    print("\nDemo 1 completed.")

if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}")
    except Exception as exc:
        print(f"Capture failed: {exc}")
        print("Check Npcap installation and permissions.")
