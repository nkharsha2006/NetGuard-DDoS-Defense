from collections import deque
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite


@dataclass
class MitigationDecision:
    source_ip: str
    action: str
    scope: str
    reasons: list
    evidence: dict
    dry_run: bool = True

    def to_dict(self):
        return {
            "source_ip": self.source_ip,
            "action": self.action,
            "scope": self.scope,
            "reasons": self.reasons,
            "evidence": self.evidence,
            "dry_run": self.dry_run,
        }


class MitigationManager:
    """
    Evaluates per-source traffic and proposes or applies mitigation.

    When dry_run=True (default), actions are "WOULD_BLOCK".
    When dry_run=False, firewall blocking is enabled ("BLOCKED").
    """

    def __init__(
        self,
        web_packets_per_second_threshold=100.0,
        network_packets_per_second_threshold=300.0,
        allowlist=None,
        protected_ips=None,
        max_history=1000,
        dry_run=True,
    ):
        self.web_threshold = self._validate_threshold(
            web_packets_per_second_threshold,
            "Web threshold",
        )

        self.network_threshold = self._validate_threshold(
            network_packets_per_second_threshold,
            "Network threshold",
        )

        if (
            isinstance(max_history, bool)
            or not isinstance(max_history, int)
            or max_history <= 0
        ):
            raise ValueError("max_history must be a positive integer")

        self.max_history = max_history

        self.allowlist = self._normalize_addresses(
            allowlist or []
        )

        self.protected_ips = self._normalize_addresses(
            protected_ips or []
        )

        self.dry_run = bool(dry_run)

        # Automatically retains only the newest max_history decisions.
        self.decision_history = deque(maxlen=self.max_history)

    @staticmethod
    def _validate_threshold(value, name):
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"{name} must be numeric")

        if not isfinite(number) or number <= 0:
            raise ValueError(
                f"{name} must be finite and greater than zero"
            )

        return number

    @staticmethod
    def _normalize_addresses(addresses):
        return {
            str(ip_address(address))
            for address in addresses
        }

    @staticmethod
    def _safe_number(value, field_name):
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError(
                f"Invalid numeric value for {field_name}"
            )

        if not isfinite(number) or number < 0:
            raise ValueError(
                f"{field_name} must be finite and non-negative"
            )

        return number

    def add_to_allowlist(self, source_ip):
        self.allowlist.add(str(ip_address(source_ip)))

    def remove_from_allowlist(self, source_ip):
        normalized = str(ip_address(source_ip))
        existed = normalized in self.allowlist
        self.allowlist.discard(normalized)
        return existed

    def set_firewall_enabled(self, enabled: bool):
        """Toggle firewall blocking on or off."""
        self.dry_run = not bool(enabled)

    def _decision(
        self,
        source_ip,
        action,
        scope,
        reasons,
        evidence,
    ):
        decision = MitigationDecision(
            source_ip=source_ip,
            action=action,
            scope=scope,
            reasons=reasons,
            evidence=evidence,
            dry_run=self.dry_run,
        ).to_dict()

        self.decision_history.append(decision)

        return decision

    def evaluate_source(self, source_stats):
        """Evaluate one source using SourceTracker statistics."""

        if not isinstance(source_stats, dict):
            raise TypeError("source_stats must be a dictionary")

        if "source_ip" not in source_stats:
            raise ValueError(
                "source_stats must contain source_ip"
            )

        source_ip = str(
            ip_address(source_stats["source_ip"])
        )

        network_rate = self._safe_number(
            source_stats.get(
                "network_packets_per_second", 0
            ),
            "network_packets_per_second",
        )

        web_rate = self._safe_number(
            source_stats.get(
                "web_packets_per_second", 0
            ),
            "web_packets_per_second",
        )

        network_packets = self._safe_number(
            source_stats.get("network_packets", 0),
            "network_packets",
        )

        web_packets = self._safe_number(
            source_stats.get("web_packets", 0),
            "web_packets",
        )

        ssh_packets = self._safe_number(
            source_stats.get(
                "ssh_packets",
                source_stats.get("port_22_packets", 0),
            ),
            "ssh_packets",
        )

        evidence = {
            "network_packets": network_packets,
            "network_packets_per_second": network_rate,
            "web_packets": web_packets,
            "web_packets_per_second": web_rate,
            "ssh_packets": ssh_packets,
            "port_22_packets": ssh_packets,
            "network_threshold": self.network_threshold,
            "web_threshold": self.web_threshold,
        }

        if source_ip in self.allowlist:
            return self._decision(
                source_ip,
                "ALLOWLISTED",
                "NONE",
                ["Source IP is present in the allowlist"],
                evidence,
            )

        if source_ip in self.protected_ips:
            return self._decision(
                source_ip,
                "PROTECTED_ADDRESS",
                "NONE",
                ["Source IP belongs to the protected server"],
                evidence,
            )

        if ssh_packets > 0:
            return self._decision(
                source_ip,
                "SSH_PROTECTED",
                "NONE",
                [
                    "Source has SSH traffic in the observation window"
                ],
                evidence,
            )

        scopes = []
        reasons = []

        if web_rate >= self.web_threshold:
            scopes.append("WEB")
            reasons.append(
                "Web packet rate reached or exceeded its threshold"
            )

        if network_rate >= self.network_threshold:
            scopes.append("NETWORK")
            reasons.append(
                "Network packet rate reached or exceeded its threshold"
            )

        if scopes:
            action = "WOULD_BLOCK" if self.dry_run else "BLOCKED"
            return self._decision(
                source_ip,
                action,
                "+".join(scopes),
                reasons,
                evidence,
            )

        return self._decision(
            source_ip,
            "MONITOR",
            "NONE",
            ["No configured traffic threshold was exceeded"],
            evidence,
        )

    def evaluate_all(self, source_statistics):
        if not isinstance(source_statistics, list):
            raise TypeError(
                "source_statistics must be a list"
            )

        return [
            self.evaluate_source(stats)
            for stats in source_statistics
        ]

    def get_decision_history(self):
        return list(self.decision_history)

    def clear_decision_history(self):
        self.decision_history.clear()
