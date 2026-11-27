"""
Live Bidirectional Flow Extractor
DDoS Protection System for Cloud-Based Infrastructure

Extracts bidirectional TCP/UDP flows from Scapy packets and
aggregates completed flows into time windows.

The output feature names and order match the trained ML models.

This implementation follows the observed CICFlowMeter feature
conventions, but exact equivalence requires testing both systems
against the same packet capture.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import math
import time

from scapy.all import IP, IPv6, TCP, UDP


MODEL_FEATURES = [
    "flow_count",
    "flow_duration_mean",
    "total_fwd_packets_sum",
    "total_backward_packets_sum",
    "flow_packets_per_second_mean",
    "flow_bytes_per_second_mean",
    "packet_length_mean",
    "syn_flag_count_sum",
    "ack_flag_count_sum",
    "rst_flag_count_sum",
]


Endpoint = Tuple[str, int]
FlowKey = Tuple[int, Endpoint, Endpoint]


@dataclass
class FlowState:
    """Information about one bidirectional network flow."""

    key: FlowKey
    forward_endpoint: Endpoint
    protocol: int

    first_seen: float
    last_seen: float

    fwd_packets: int = 0
    bwd_packets: int = 0

    # Payload-byte statistics, not complete IP packet lengths.
    total_bytes: int = 0
    packet_length_sum: int = 0
    first_packet_payload_bytes: Optional[int] = None

    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0

    fwd_fin_seen: bool = False
    bwd_fin_seen: bool = False

    @property
    def packet_count(self) -> int:
        return self.fwd_packets + self.bwd_packets


@dataclass
class WindowAggregate:
    """Aggregates completed valid flows belonging to one time window."""

    window_start: float

    flow_count: int = 0

    flow_duration_sum: float = 0.0
    flow_packets_per_second_sum: float = 0.0
    flow_bytes_per_second_sum: float = 0.0
    packet_length_mean_sum: float = 0.0

    total_fwd_packets_sum: int = 0
    total_backward_packets_sum: int = 0

    syn_flag_count_sum: int = 0
    ack_flag_count_sum: int = 0
    rst_flag_count_sum: int = 0
    remote_ips: dict = field(default_factory=dict)

    def add_flow(self, record: dict, remote_ip: Optional[str] = None, packet_count: int = 1) -> None:
        self.flow_count += 1
        if remote_ip:
            self.remote_ips[remote_ip] = self.remote_ips.get(remote_ip, 0) + packet_count

        self.flow_duration_sum += record["flow_duration"]

        self.flow_packets_per_second_sum += (
            record["flow_packets_per_second"]
        )

        self.flow_bytes_per_second_sum += (
            record["flow_bytes_per_second"]
        )

        self.packet_length_mean_sum += (
            record["packet_length_mean"]
        )

        self.total_fwd_packets_sum += record["total_fwd_packets"]
        self.total_backward_packets_sum += (
            record["total_backward_packets"]
        )

        self.syn_flag_count_sum += record["syn_flag_count"]
        self.ack_flag_count_sum += record["ack_flag_count"]
        self.rst_flag_count_sum += record["rst_flag_count"]

    def to_dict(self) -> dict:
        count = max(self.flow_count, 1)

        return {
            "window_start": datetime.fromtimestamp(
                self.window_start
            ).strftime("%Y-%m-%d %H:%M:%S"),

            "flow_count": self.flow_count,

            "flow_duration_mean": (
                self.flow_duration_sum / count
            ),

            "total_fwd_packets_sum": (
                self.total_fwd_packets_sum
            ),

            "total_backward_packets_sum": (
                self.total_backward_packets_sum
            ),

            "flow_packets_per_second_mean": (
                self.flow_packets_per_second_sum / count
            ),

            "flow_bytes_per_second_mean": (
                self.flow_bytes_per_second_sum / count
            ),

            "packet_length_mean": (
                self.packet_length_mean_sum / count
            ),

            "syn_flag_count_sum": self.syn_flag_count_sum,
            "ack_flag_count_sum": self.ack_flag_count_sum,
            "rst_flag_count_sum": self.rst_flag_count_sum,
            "candidate_ips": [ip for ip, _ in sorted(self.remote_ips.items(), key=lambda x: x[1], reverse=True)],
        }


class LiveFlowExtractor:
    """
    Extracts bidirectional IP flows from Scapy packets.

    Each flow is assigned to the time window in which its first
    packet arrived. A window is emitted after its flows finish or
    expire and the window's end time has passed.
    """

    def __init__(
        self,
        window_seconds: float = 1.0,
        tcp_idle_timeout: float = 30.0,
        udp_idle_timeout: float = 30.0,
        active_timeout: float = 120.0,
    ) -> None:

        if window_seconds <= 0:
            raise ValueError(
                "window_seconds must be greater than zero"
            )

        if tcp_idle_timeout <= 0:
            raise ValueError(
                "tcp_idle_timeout must be greater than zero"
            )

        if udp_idle_timeout <= 0:
            raise ValueError(
                "udp_idle_timeout must be greater than zero"
            )

        if active_timeout <= 0:
            raise ValueError(
                "active_timeout must be greater than zero"
            )

        self.window_seconds = float(window_seconds)
        self.tcp_idle_timeout = float(tcp_idle_timeout)
        self.udp_idle_timeout = float(udp_idle_timeout)
        self.active_timeout = float(active_timeout)

        self.active_flows: Dict[FlowKey, FlowState] = {}

        self.pending_windows: Dict[
            float, WindowAggregate
        ] = {}

        self.active_flows_by_window: Dict[float, int] = {}

        self.statistics = {
            "packets_processed": 0,
            "packets_ignored": 0,
            "flows_started": 0,
            "flows_completed": 0,
            "flows_discarded_invalid": 0,

            # Protocol-level diagnostics. These counters do not
            # participate in feature extraction or ML prediction.
            "tcp_flows_started": 0,
            "udp_flows_started": 0,
            "other_protocol_flows_started": 0,
            "tcp_flows_completed": 0,
            "udp_flows_completed": 0,
            "other_protocol_flows_completed": 0,
            "tcp_flows_discarded_invalid": 0,
            "udp_flows_discarded_invalid": 0,
            "other_protocol_flows_discarded_invalid": 0,

            "no_packet_flows": 0,
            "zero_duration_flows": 0,
            "single_packet_zero_duration_flows": 0,
            "multi_packet_zero_duration_flows": 0,
            "negative_duration_flows": 0,
            "non_finite_feature_flows": 0,
            "missing_aggregate_flows": 0,
            "windows_emitted": 0,
        }

    def _get_window_start(self, timestamp: float) -> float:
        return (
            math.floor(timestamp / self.window_seconds)
            * self.window_seconds
        )

    def _get_packet_information(
        self,
        packet,
    ) -> Optional[dict]:
        """
        Extract packet endpoints, protocol, payload bytes,
        TCP flags and timestamp.
        """

        if IP in packet:

            ip_layer = packet[IP]

            # Non-initial IPv4 fragments do not contain the
            # transport header needed for port-based flow tracking.
            if ip_layer.frag != 0:
                return None

            source_ip = ip_layer.src
            destination_ip = ip_layer.dst
            protocol = int(ip_layer.proto)

        elif IPv6 in packet:

            ip_layer = packet[IPv6]

            source_ip = ip_layer.src
            destination_ip = ip_layer.dst
            protocol = int(ip_layer.nh)

        else:
            return None

        source_port = 0
        destination_port = 0
        tcp_flags = 0
        payload_length = 0

        if TCP in packet:

            tcp_layer = packet[TCP]

            protocol = 6
            source_port = int(tcp_layer.sport)
            destination_port = int(tcp_layer.dport)
            tcp_flags = int(tcp_layer.flags)

            # Count TCP payload bytes, excluding IP and TCP headers.
            payload_length = len(tcp_layer.payload)

        elif UDP in packet:

            udp_layer = packet[UDP]

            protocol = 17
            source_port = int(udp_layer.sport)
            destination_port = int(udp_layer.dport)

            # Count UDP payload bytes, excluding IP and UDP headers.
            payload_length = len(udp_layer.payload)

        else:
            # CICFlowMeter and the ML models strictly model TCP (6) and UDP (17).
            # Non-transport IP packets (e.g. ICMP proto 1, IGMP proto 2) are ignored.
            return None

        source_endpoint = (source_ip, source_port)
        destination_endpoint = (
            destination_ip,
            destination_port,
        )

        # Canonical key allows packets in both directions to
        # belong to the same bidirectional flow.
        first_endpoint, second_endpoint = sorted(
            (source_endpoint, destination_endpoint)
        )

        flow_key = (
            protocol,
            first_endpoint,
            second_endpoint,
        )

        try:
            timestamp = float(packet.time)

            if not math.isfinite(timestamp):
                raise ValueError("Invalid packet timestamp")

        except (AttributeError, TypeError, ValueError):
            timestamp = time.time()

        return {
            "flow_key": flow_key,
            "source_endpoint": source_endpoint,
            "protocol": protocol,
            "payload_length": max(0, int(payload_length)),
            "tcp_flags": tcp_flags,
            "timestamp": timestamp,
        }

    def _create_flow(self, packet_info: dict) -> FlowState:

        timestamp = packet_info["timestamp"]

        window_start = self._get_window_start(timestamp)

        flow = FlowState(
            key=packet_info["flow_key"],
            forward_endpoint=packet_info["source_endpoint"],
            protocol=packet_info["protocol"],
            first_seen=timestamp,
            last_seen=timestamp,
        )

        if window_start not in self.pending_windows:

            self.pending_windows[window_start] = WindowAggregate(
                window_start=window_start
            )

        self.active_flows_by_window[window_start] = (
            self.active_flows_by_window.get(window_start, 0) + 1
        )

        self.statistics["flows_started"] += 1

        if flow.protocol == 6:
            self.statistics["tcp_flows_started"] += 1
        elif flow.protocol == 17:
            self.statistics["udp_flows_started"] += 1
        else:
            self.statistics["other_protocol_flows_started"] += 1

        return flow

    def _update_flow(
        self,
        flow: FlowState,
        packet_info: dict,
    ) -> None:

        timestamp = packet_info["timestamp"]
        source_endpoint = packet_info["source_endpoint"]

        # The first packet determines the forward direction.
        is_forward = (
            source_endpoint == flow.forward_endpoint
        )

        if is_forward:
            flow.fwd_packets += 1
        else:
            flow.bwd_packets += 1

        payload_length = packet_info["payload_length"]

        # Store the first packet payload separately because the
        # observed CICFlowMeter dataset uses a first-packet
        # duplication convention in Packet Length Mean.
        if flow.packet_count == 1:
            flow.first_packet_payload_bytes = payload_length

        flow.total_bytes += payload_length
        flow.packet_length_sum += payload_length

        flow.last_seen = max(flow.last_seen, timestamp)

        flags = packet_info["tcp_flags"]

        # TCP flag values:
        # FIN = 0x01
        # SYN = 0x02
        # RST = 0x04
        # ACK = 0x10

        if flags & 0x02:
            flow.syn_count += 1

        if flags & 0x10:
            flow.ack_count += 1

        if flags & 0x04:
            flow.rst_count += 1

        if flags & 0x01:
            if is_forward:
                flow.fwd_fin_seen = True
            else:
                flow.bwd_fin_seen = True

    def _build_flow_record(
        self,
        flow: FlowState,
    ) -> Optional[dict]:
        """
        Build a CICFlowMeter-inspired flow record.

        Invalid zero-duration flows are discarded because the
        training preparation script removes rows containing
        infinite or missing rate values.
        """

        if flow.packet_count <= 0:
            self.statistics["no_packet_flows"] += 1
            return None

        duration_seconds = (
            flow.last_seen - flow.first_seen
        )

        if not math.isfinite(duration_seconds):
            self.statistics["non_finite_feature_flows"] += 1
            return None

        if duration_seconds == 0:
            self.statistics["zero_duration_flows"] += 1

            # Separate one-packet flows from multi-packet flows whose
            # packets have identical capture timestamps. This is
            # diagnostic only: neither case is assigned an artificial
            # duration or passed to the ML model.
            if flow.packet_count == 1:
                self.statistics[
                    "single_packet_zero_duration_flows"
                ] += 1
            else:
                self.statistics[
                    "multi_packet_zero_duration_flows"
                ] += 1

            return None

        if duration_seconds < 0:
            self.statistics["negative_duration_flows"] += 1
            return None

        duration_microseconds = (
            duration_seconds * 1_000_000.0
        )

        packets_per_second = (
            flow.packet_count / duration_seconds
        )

        bytes_per_second = (
            flow.total_bytes / duration_seconds
        )

        first_payload = (
            flow.first_packet_payload_bytes
            if flow.first_packet_payload_bytes is not None
            else 0
        )

        # Observed CICFlowMeter convention:
        # first payload is represented twice in the packet-length
        # statistics collection.
        packet_length_mean = (
            flow.packet_length_sum + first_payload
        ) / (flow.packet_count + 1)

        values = [
            duration_microseconds,
            packets_per_second,
            bytes_per_second,
            packet_length_mean,
        ]

        if not all(math.isfinite(value) for value in values):
            self.statistics["non_finite_feature_flows"] += 1
            return None

        return {
            "flow_duration": duration_microseconds,

            "total_fwd_packets": flow.fwd_packets,

            "total_backward_packets": flow.bwd_packets,

            "flow_packets_per_second": packets_per_second,

            "flow_bytes_per_second": bytes_per_second,

            "packet_length_mean": packet_length_mean,

            "syn_flag_count": flow.syn_count,

            "ack_flag_count": flow.ack_count,

            "rst_flag_count": flow.rst_count,
        }

    def _finalize_flow(self, flow_key: FlowKey) -> None:

        flow = self.active_flows.pop(flow_key, None)

        if flow is None:
            return

        record = self._build_flow_record(flow)

        window_start = self._get_window_start(flow.first_seen)

        aggregate = self.pending_windows.get(window_start)

        invalid_flow = False

        if record is None:
            self.statistics["flows_discarded_invalid"] += 1
            invalid_flow = True

        elif aggregate is None:
            self.statistics["flows_discarded_invalid"] += 1
            self.statistics["missing_aggregate_flows"] += 1
            invalid_flow = True

        else:
            candidate_ip = flow.forward_endpoint[0]
            aggregate.add_flow(record, remote_ip=candidate_ip, packet_count=flow.packet_count)

        if flow.protocol == 6:
            self.statistics["tcp_flows_completed"] += 1
            if invalid_flow:
                self.statistics["tcp_flows_discarded_invalid"] += 1
        elif flow.protocol == 17:
            self.statistics["udp_flows_completed"] += 1
            if invalid_flow:
                self.statistics["udp_flows_discarded_invalid"] += 1
        else:
            self.statistics["other_protocol_flows_completed"] += 1
            if invalid_flow:
                self.statistics["other_protocol_flows_discarded_invalid"] += 1

        remaining = (
            self.active_flows_by_window.get(window_start, 0) - 1
        )

        if remaining <= 0:

            self.active_flows_by_window.pop(
                window_start,
                None,
            )

        else:

            self.active_flows_by_window[window_start] = remaining

        self.statistics["flows_completed"] += 1

    def expire_flows(self, timestamp: float) -> None:
        """Finalize flows that exceed idle or active timeout."""

        expired_keys = []

        for flow_key, flow in self.active_flows.items():

            if flow.protocol == 6:
                idle_timeout = self.tcp_idle_timeout
            else:
                idle_timeout = self.udp_idle_timeout

            idle_duration = timestamp - flow.last_seen
            active_duration = timestamp - flow.first_seen

            if (
                idle_duration >= idle_timeout
                or active_duration >= self.active_timeout
            ):
                expired_keys.append(flow_key)

        for flow_key in expired_keys:
            self._finalize_flow(flow_key)

    def _collect_ready_windows(
        self,
        timestamp: float,
        force: bool = False,
    ) -> list:

        ready_windows = []

        for window_start in sorted(
            list(self.pending_windows.keys())
        ):

            window_end = window_start + self.window_seconds

            window_is_complete = (
                timestamp >= window_end
                and self.active_flows_by_window.get(
                    window_start,
                    0,
                ) == 0
            )

            if force or window_is_complete:

                aggregate = self.pending_windows.pop(
                    window_start
                )

                self.active_flows_by_window.pop(
                    window_start,
                    None,
                )

                # Do not emit empty windows when every flow in
                # that window was invalid and discarded.
                if aggregate.flow_count > 0:

                    ready_windows.append(
                        aggregate.to_dict()
                    )

                    self.statistics["windows_emitted"] += 1

        return ready_windows

    def add_packet(self, packet) -> list:
        """Process one packet and return completed feature windows."""

        packet_info = self._get_packet_information(packet)

        if packet_info is None:

            self.statistics["packets_ignored"] += 1

            return []

        timestamp = packet_info["timestamp"]

        # Expire stale flows before processing this packet.
        self.expire_flows(timestamp)

        flow_key = packet_info["flow_key"]

        if flow_key not in self.active_flows:

            self.active_flows[flow_key] = self._create_flow(
                packet_info
            )

        flow = self.active_flows[flow_key]

        self._update_flow(flow, packet_info)

        self.statistics["packets_processed"] += 1

        flags = packet_info["tcp_flags"]

        if packet_info["protocol"] == 6:

            # RST immediately terminates the flow.
            if flags & 0x04:
                self._finalize_flow(flow_key)

            # Match the observed CICFlowMeter behaviour:
            # close the current flow when a backward FIN is received.
            elif flow.bwd_fin_seen:
                self._finalize_flow(flow_key)

        return self._collect_ready_windows(timestamp)

    def flush(self, now: Optional[float] = None) -> list:
        """Expire timed-out flows and emit completed windows."""

        if now is None:
            now = time.time()

        self.expire_flows(now)

        return self._collect_ready_windows(now)

    def close(self) -> list:
        """Finalize all active flows and return remaining windows."""

        for flow_key in list(self.active_flows.keys()):
            self._finalize_flow(flow_key)

        return self._collect_ready_windows(
            timestamp=float("inf"),
            force=True,
        )

    def get_statistics(self) -> dict:

        result = dict(self.statistics)

        result["active_flows"] = len(self.active_flows)

        result["pending_windows"] = len(self.pending_windows)

        return result