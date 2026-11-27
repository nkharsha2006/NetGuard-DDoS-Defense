
import time

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet


class FeatureExtractor:
    """Aggregate IPv4/IPv6 packets into fixed-duration windows."""

    def __init__(self, window_seconds=1.0):
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than zero")

        self.window_seconds = float(window_seconds)
        self._reset()

    def _reset(self):
        self.start_time = None
        self.last_timestamp = None
        self.window_started_monotonic = None

        self.packet_count = 0
        self.total_bytes = 0
        self.packet_size_sum = 0

        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0

        self.syn_count = 0
        self.ack_count = 0
        self.rst_count = 0

        self.source_ips = set()

        self.inter_arrival_sum = 0.0
        self.inter_arrival_count = 0

    def _add_to_window(self, packet, timestamp, processing_time):
        if self.start_time is None:
            self.start_time = timestamp
            self.window_started_monotonic = processing_time

        size = len(packet)

        self.packet_count += 1
        self.total_bytes += size
        self.packet_size_sum += size

        if self.last_timestamp is not None:
            self.inter_arrival_sum += timestamp - self.last_timestamp
            self.inter_arrival_count += 1

        self.last_timestamp = timestamp

        if IP in packet:
            self.source_ips.add(packet[IP].src)
        elif IPv6 in packet:
            self.source_ips.add(packet[IPv6].src)

        if TCP in packet:
            self.tcp_count += 1
            flags = int(packet[TCP].flags)

            self.syn_count += int(bool(flags & 0x02))
            self.ack_count += int(bool(flags & 0x10))
            self.rst_count += int(bool(flags & 0x04))

        if UDP in packet:
            self.udp_count += 1

        if ICMP in packet:
            self.icmp_count += 1
        elif IPv6 in packet and packet[IPv6].nh == 58:
            self.icmp_count += 1

    def add_packet(self, packet: Packet):
        """Add a packet and return the previous event-time window if complete."""

        if IP not in packet and IPv6 not in packet:
            return None

        timestamp = float(packet.time)
        processing_time = time.monotonic()

        if self.start_time is not None:
            elapsed_event_time = timestamp - self.start_time

            if elapsed_event_time >= self.window_seconds:
                completed = self.get_features()
                self._reset()

                self._add_to_window(
                    packet,
                    timestamp,
                    processing_time,
                )

                return completed

        self._add_to_window(
            packet,
            timestamp,
            processing_time,
        )

        return None

    def get_features(self):
        """Return a snapshot of the current window, or None if empty."""

        if self.packet_count == 0:
            return None

        average_inter_arrival = (
            self.inter_arrival_sum / self.inter_arrival_count
            if self.inter_arrival_count > 0
            else 0.0
        )

        return {
            "window_start": self.start_time,
            "window_seconds": self.window_seconds,
            "packet_count": self.packet_count,
            "total_bytes": self.total_bytes,
            "packets_per_second": self.packet_count / self.window_seconds,
            "bytes_per_second": self.total_bytes / self.window_seconds,
            "tcp_count": self.tcp_count,
            "udp_count": self.udp_count,
            "icmp_count": self.icmp_count,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "rst_count": self.rst_count,
            "unique_source_ips": len(self.source_ips),
            "average_packet_size": self.packet_size_sum / self.packet_count,
            "average_inter_arrival_seconds": average_inter_arrival,
        }

    def flush_if_due(self, current_time=None):
        """
        Flush a window after its processing-time duration has elapsed.

        current_time, when supplied, must be a monotonic timestamp.
        """

        if self.packet_count == 0:
            return None

        if self.window_started_monotonic is None:
            return None

        if current_time is None:
            current_time = time.monotonic()

        elapsed = current_time - self.window_started_monotonic

        if elapsed < self.window_seconds:
            return None

        completed = self.get_features()
        self._reset()

        return completed
