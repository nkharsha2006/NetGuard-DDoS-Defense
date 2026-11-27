
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_address
from math import isfinite
import time

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6, _ICMPv6


@dataclass
class TrafficBucket:
    """Traffic statistics collected during one second."""

    packets: int = 0
    total_bytes: int = 0
    web_packets: int = 0
    web_bytes: int = 0
    ssh_packets: int = 0
    protocol_packets: dict = field(
        default_factory=lambda: defaultdict(int)
    )
    protocol_bytes: dict = field(
        default_factory=lambda: defaultdict(int)
    )


@dataclass
class SourceState:
    """Recent traffic statistics for one source IP."""

    buckets: dict = field(default_factory=dict)
    first_seen: float = 0.0
    last_seen: float = 0.0


class SourceTracker:
    """Monitor incoming traffic per source IP."""

    def __init__(
        self,
        protected_ips=None,
        window_seconds=10,
        web_ports=None,
        max_sources=10000,
    ):
        if (
            not isinstance(window_seconds, (int, float))
            or not isfinite(window_seconds)
            or window_seconds <= 0
        ):
            raise ValueError(
                "window_seconds must be a finite positive number"
            )

        if max_sources <= 0:
            raise ValueError(
                "max_sources must be greater than zero"
            )

        self.protected_ips = set()
        self.window_seconds = float(window_seconds)
        self.web_ports = set(
            web_ports if web_ports is not None else {80, 443}
        )
        self.max_sources = int(max_sources)
        self.sources = {}

        self.set_protected_ips(protected_ips or [])

    def set_protected_ips(self, addresses):
        """Configure protected server destination addresses."""

        self.protected_ips = {
            str(ip_address(address))
            for address in addresses
        }

    def _get_packet_information(self, packet):
        """Extract source, destination, protocol and port."""

        if packet.haslayer(IP):
            layer = packet[IP]
            source_ip = layer.src
            destination_ip = layer.dst

        elif packet.haslayer(IPv6):
            layer = packet[IPv6]
            source_ip = layer.src
            destination_ip = layer.dst

        else:
            return None

        try:
            source_ip = str(ip_address(source_ip))
            destination_ip = str(ip_address(destination_ip))
        except ValueError:
            return None

        destination_port = None

        if packet.haslayer(TCP):
            protocol = "TCP"
            destination_port = int(packet[TCP].dport)

        elif packet.haslayer(UDP):
            protocol = "UDP"
            destination_port = int(packet[UDP].dport)

        elif packet.haslayer(ICMP) or packet.haslayer(_ICMPv6):
            protocol = "ICMP"

        else:
            protocol = "OTHER"

        is_web = (
            protocol == "TCP"
            and destination_port in self.web_ports
        )

        is_ssh = (
            protocol == "TCP"
            and destination_port == 22
        )

        return {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "destination_port": destination_port,
            "packet_size": len(packet),
            "is_web": is_web,
            "is_ssh": is_ssh,
        }

    def _remove_expired_buckets(self, state, current_time):
        """Remove buckets outside the rolling observation window."""

        cutoff = current_time - self.window_seconds

        expired = [
            second
            for second in state.buckets
            if second < cutoff
        ]

        for second in expired:
            del state.buckets[second]

    def _get_or_create_source(self, source_ip, current_time):
        """Find an existing source or create one."""

        if source_ip in self.sources:
            return self.sources[source_ip]

        if len(self.sources) >= self.max_sources:
            oldest_ip = min(
                self.sources,
                key=lambda address: self.sources[address].last_seen,
            )
            del self.sources[oldest_ip]

        state = SourceState(
            first_seen=current_time,
            last_seen=current_time,
        )

        self.sources[source_ip] = state
        return state

    def add_packet(
        self,
        packet,
        timestamp=None,
        return_stats=True,
    ):
        """
        Process a packet addressed to a protected server.

        return_stats=True:
            Preserve the original behavior and return source statistics.

        return_stats=False:
            Update counters only. Defer expiration and statistics
            aggregation until get_source_stats() or get_all_stats()
            is called by the periodic mitigation evaluator.
        """

        if not self.protected_ips:
            return None

        information = self._get_packet_information(packet)

        if information is None:
            return None

        if information["destination_ip"] not in self.protected_ips:
            return None

        current_time = (
            float(timestamp)
            if timestamp is not None
            else float(getattr(packet, "time", time.time()))
        )

        if not isfinite(current_time):
            raise ValueError("Packet timestamp must be finite")

        source_ip = information["source_ip"]

        state = self._get_or_create_source(
            source_ip,
            current_time,
        )

        # In high-throughput mode, expiration is deferred until
        # the periodic statistics evaluation.
        if return_stats:
            self._remove_expired_buckets(state, current_time)

        second = int(current_time)

        if second not in state.buckets:
            state.buckets[second] = TrafficBucket()

        bucket = state.buckets[second]

        protocol = information["protocol"]
        packet_size = information["packet_size"]

        bucket.packets += 1
        bucket.total_bytes += packet_size
        bucket.protocol_packets[protocol] += 1
        bucket.protocol_bytes[protocol] += packet_size

        if information["is_web"]:
            bucket.web_packets += 1
            bucket.web_bytes += packet_size

        if information["is_ssh"]:
            bucket.ssh_packets += 1

        state.last_seen = max(state.last_seen, current_time)

        if state.first_seen == 0.0:
            state.first_seen = current_time

        if not return_stats:
            return None

        return self.get_source_stats(
            source_ip,
            current_time=current_time,
        )

    def get_source_stats(self, source_ip, current_time=None):
        """Return recent statistics for one source."""

        source_ip = str(ip_address(source_ip))
        state = self.sources.get(source_ip)

        if state is None:
            return None

        now = (
            float(current_time)
            if current_time is not None
            else time.time()
        )

        if not isfinite(now):
            raise ValueError("Current time must be finite")

        self._remove_expired_buckets(state, now)

        if not state.buckets:
            return None

        total_packets = 0
        total_bytes = 0
        web_packets = 0
        web_bytes = 0
        ssh_packets = 0

        protocol_packets = defaultdict(int)
        protocol_bytes = defaultdict(int)

        for bucket in state.buckets.values():
            total_packets += bucket.packets
            total_bytes += bucket.total_bytes
            web_packets += bucket.web_packets
            web_bytes += bucket.web_bytes
            ssh_packets += bucket.ssh_packets

            for protocol, count in bucket.protocol_packets.items():
                protocol_packets[protocol] += count

            for protocol, size in bucket.protocol_bytes.items():
                protocol_bytes[protocol] += size

        observation_seconds = min(
            self.window_seconds,
            max(1.0, now - state.first_seen),
        )

        return {
            "source_ip": source_ip,
            "window_seconds": self.window_seconds,
            "observation_seconds": observation_seconds,
            "network_packets": total_packets,
            "network_bytes": total_bytes,
            "network_packets_per_second": (
                total_packets / observation_seconds
            ),
            "network_bytes_per_second": (
                total_bytes / observation_seconds
            ),
            "web_packets": web_packets,
            "web_bytes": web_bytes,
            "web_packets_per_second": (
                web_packets / observation_seconds
            ),
            "web_bytes_per_second": (
                web_bytes / observation_seconds
            ),
            "ssh_packets": ssh_packets,
            "ssh_packets_per_second": (
                ssh_packets / observation_seconds
            ),
            "protocol_packets": dict(protocol_packets),
            "protocol_bytes": dict(protocol_bytes),
            "last_seen": state.last_seen,
        }

    def get_all_stats(self, current_time=None):
        """Return statistics for all tracked sources."""

        now = (
            float(current_time)
            if current_time is not None
            else time.time()
        )

        if not isfinite(now):
            raise ValueError("Current time must be finite")

        results = []

        for source_ip in list(self.sources):
            stats = self.get_source_stats(
                source_ip,
                current_time=now,
            )

            if stats is not None:
                results.append(stats)

        results.sort(
            key=lambda item: item["network_packets"],
            reverse=True,
        )

        return results

    def remove_source(self, source_ip):
        """Remove one source."""

        source_ip = str(ip_address(source_ip))
        return self.sources.pop(source_ip, None) is not None

    def clear(self):
        """Clear all tracked sources."""

        self.sources.clear()

    def get_source_count(self):
        """Return the number of tracked sources."""

        return len(self.sources)
