"""
Firewall Controller for DDoS Protection System.

Supports:
- Dual-tier enforcement:
  1. Application-Level WAF Middleware (HTTP/Web 403 Forbidden blocking)
  2. Native OS-Level Firewall (Windows netsh / Linux iptables)
- Time-bounded IP blocking (24h to 48h temporary leases with automatic expiration)
- Persistent configuration state & privilege detection
"""

import json
import os
import subprocess
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "data" / "firewall_config.json"


def _read_config() -> dict:
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"enabled": False, "blocked_ips": [], "blocked_details": {}}


def _write_config(config: dict):
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)


def is_firewall_enabled() -> bool:
    """Check if actual firewall blocking is enabled."""
    return bool(_read_config().get("enabled", False))


def get_blocked_ips() -> list[str]:
    """Return all currently blocked IP addresses."""
    config = _read_config()
    ips = set(config.get("blocked_ips", []))
    ips.update(config.get("blocked_details", {}).keys())
    return sorted(list(ips))


def set_firewall_state(enabled: bool) -> dict:
    """Enable or disable actual firewall enforcement."""
    config = _read_config()
    config["enabled"] = bool(enabled)
    if not enabled:
        # Flush any applied block rules when disabling
        all_ips = list(set(config.get("blocked_ips", []) + list(config.get("blocked_details", {}).keys())))
        for ip in all_ips:
            unblock_ip(ip)
        config = _read_config()
        config["enabled"] = False
        config["blocked_ips"] = []
        config["blocked_details"] = {}
    _write_config(config)
    return {
        "success": True,
        "firewall_enabled": config["enabled"],
        "mode": "ACTIVE_BLOCKING" if config["enabled"] else "DRY_RUN",
        "message": (
            "Firewall active blocking ENABLED. Malicious sources will be dropped."
            if config["enabled"]
            else "Firewall active blocking DISABLED. Operating in safe DRY-RUN simulation mode."
        ),
    }


def block_ip(
    source_ip: str,
    reason: str = "DDoS Protection Threshold Exceeded",
    duration_hours: float = 24.0,
) -> dict:
    """
    Apply a time-bounded inbound block rule for the specified source IP.
    Default duration is 24 hours (up to 48 hours). IP is automatically unblocked
    upon expiration of the lease duration.
    """
    source_ip = str(source_ip).strip()
    config = _read_config()
    rule_name = f"NETGUARD-BLOCK-{source_ip}"

    # Enforce safe lease duration bounds: default 24h, max 48h, min 0.01h for testing
    try:
        duration_hours = float(duration_hours)
    except (ValueError, TypeError):
        duration_hours = 24.0

    if duration_hours <= 0:
        duration_hours = 24.0
    elif duration_hours > 48.0:
        duration_hours = 48.0

    now = time.time()
    duration_seconds = int(duration_hours * 3600)
    expires_at = now + duration_seconds

    success = False
    error_msg = None

    if os.name == "nt":
        # Windows Advanced Firewall - Add BOTH Inbound and Outbound block rules
        # 1. Inbound rule: Drops unsolicited incoming attack packets
        # 2. Outbound rule: Completely severs all socket connections to the remote IP, preventing stateful bypass
        rules_to_add = [
            (f"{rule_name}", "in"),
            (f"{rule_name}-OUT", "out"),
        ]
        all_succeeded = True
        for r_name, r_dir in rules_to_add:
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={r_name}", f"dir={r_dir}", "action=block", f"remoteip={source_ip}"
            ]
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if result.returncode != 0:
                    if "requires elevation" in (result.stderr or result.stdout or ""):
                        ps_cmd = [
                            "powershell", "-NoProfile", "-NonInteractive", "-Command",
                            f"Start-Process netsh -ArgumentList 'advfirewall firewall add rule name=\"{r_name}\" dir={r_dir} action=block remoteip={source_ip}' -Verb RunAs -Wait -WindowStyle Hidden"
                        ]
                        ps_res = subprocess.run(ps_cmd, capture_output=True, text=True, timeout=5)
                        if ps_res.returncode != 0:
                            all_succeeded = False
                            error_msg = "Elevation required (Run as administrator to enforce native OS firewall rules)"
                    else:
                        all_succeeded = False
                        error_msg = result.stderr or result.stdout or "Elevation required"
            except Exception as exc:
                all_succeeded = False
                error_msg = str(exc)
        success = all_succeeded
    else:
        # Linux / Cloud VM Netfilter / iptables - Drop INPUT, OUTPUT, and FORWARD
        rule_pairs = [
            (["iptables", "-C", "INPUT", "-s", source_ip, "-j", "DROP"], ["iptables", "-I", "INPUT", "-s", source_ip, "-j", "DROP"]),
            (["iptables", "-C", "OUTPUT", "-d", source_ip, "-j", "DROP"], ["iptables", "-I", "OUTPUT", "-d", source_ip, "-j", "DROP"]),
            (["iptables", "-C", "FORWARD", "-s", source_ip, "-j", "DROP"], ["iptables", "-I", "FORWARD", "-s", source_ip, "-j", "DROP"]),
            (["iptables", "-C", "FORWARD", "-d", source_ip, "-j", "DROP"], ["iptables", "-I", "FORWARD", "-d", source_ip, "-j", "DROP"]),
        ]
        all_ok = True
        for check_cmd, insert_cmd in rule_pairs:
            pair_ok = False
            for prefix in [[], ["sudo", "-n"]]:
                try:
                    c_res = subprocess.run(prefix + check_cmd, capture_output=True, text=True, timeout=3)
                    if c_res.returncode == 0:
                        pair_ok = True
                        break
                    i_res = subprocess.run(prefix + insert_cmd, capture_output=True, text=True, timeout=5)
                    if i_res.returncode == 0:
                        pair_ok = True
                        break
                    else:
                        error_msg = i_res.stderr or i_res.stdout or "Root permissions required"
                except Exception as exc:
                    error_msg = str(exc)
            if not pair_ok:
                all_ok = False
        success = all_ok

    config.setdefault("blocked_ips", [])
    if source_ip not in config["blocked_ips"]:
        config["blocked_ips"].append(source_ip)

    config.setdefault("blocked_details", {})[source_ip] = {
        "ip": source_ip,
        "rule_name": rule_name,
        "blocked_at": now,
        "duration_hours": duration_hours,
        "duration_seconds": duration_seconds,
        "expires_at": expires_at,
        "reason": reason,
        "success": success,
        "error": error_msg,
    }
    _write_config(config)

    return {
        "success": True,  # Always registered in NetGuard WAF
        "os_rule_applied": success,
        "source_ip": source_ip,
        "rule_name": rule_name,
        "duration_hours": duration_hours,
        "expires_at": expires_at,
        "blocked": True,
        "error": error_msg,
    }


def unblock_ip(source_ip: str) -> dict:
    """Remove an inbound block rule for the specified source IP."""
    source_ip = str(source_ip).strip()
    config = _read_config()
    rule_name = f"NETGUARD-BLOCK-{source_ip}"

    success = False
    error_msg = None

    if os.name == "nt":
        for r_name in [rule_name, f"{rule_name}-IN", f"{rule_name}-OUT"]:
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={r_name}"]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            except Exception:
                pass
        success = True
    else:
        del_cmds = [
            ["iptables", "-D", "INPUT", "-s", source_ip, "-j", "DROP"],
            ["iptables", "-D", "OUTPUT", "-d", source_ip, "-j", "DROP"],
            ["iptables", "-D", "FORWARD", "-s", source_ip, "-j", "DROP"],
            ["iptables", "-D", "FORWARD", "-d", source_ip, "-j", "DROP"],
        ]
        for dcmd in del_cmds:
            for prefix in [[], ["sudo", "-n"]]:
                try:
                    subprocess.run(prefix + dcmd, capture_output=True, text=True, timeout=5)
                except Exception:
                    pass
        success = True

    if source_ip in config.get("blocked_ips", []):
        config["blocked_ips"].remove(source_ip)
    if "blocked_details" in config and source_ip in config["blocked_details"]:
        del config["blocked_details"][source_ip]
    _write_config(config)

    return {
        "success": True,
        "source_ip": source_ip,
        "unblocked": True,
        "error": error_msg,
    }


def cleanup_expired_blocks() -> list[dict]:
    """
    Scan all active IP blocks and automatically unblock any IP whose lease has expired.
    Enforces the 24h to 48h temporary block policy so blocks do not remain permanent.
    """
    now = time.time()
    config = _read_config()
    blocked_ips = list(config.get("blocked_ips", []))
    blocked_details = config.get("blocked_details", {})
    expired_records = []

    for ip in blocked_ips:
        detail = blocked_details.get(ip, {})
        expires_at = detail.get("expires_at")
        # If expires_at is recorded and current time has passed it
        if expires_at and now >= expires_at:
            expired_records.append(ip)

    unblocked_summary = []
    for ip in expired_records:
        detail = blocked_details.get(ip, {})
        duration = detail.get("duration_hours", 24)
        res = unblock_ip(ip)
        unblocked_summary.append({
            "ip": ip,
            "expired": True,
            "duration_hours": duration,
            "unblock_result": res,
        })
        print(f"[FIREWALL] Automatic expiration: IP {ip} temporary block lease ({duration}h) elapsed. Rule removed.")

    return unblocked_summary


def get_firewall_status() -> dict:
    """Return current firewall status and active rules, running cleanup on expired leases."""
    cleanup_expired_blocks()

    now = time.time()
    config = _read_config()
    enabled = bool(config.get("enabled", False))
    blocked_details = config.get("blocked_details", {})
    blocked_ips = sorted(list(set(config.get("blocked_ips", []) + list(blocked_details.keys()))))
    records = []

    for ip in blocked_ips:
        detail = blocked_details.get(ip, {})
        blocked_at = detail.get("blocked_at", now)
        duration_hours = float(detail.get("duration_hours", 24.0))
        expires_at = detail.get("expires_at", blocked_at + (duration_hours * 3600))
        remaining_seconds = max(0, int(expires_at - now))

        # Human-readable remaining string
        hours_left = remaining_seconds // 3600
        mins_left = (remaining_seconds % 3600) // 60
        if hours_left > 0:
            remaining_text = f"{hours_left}h {mins_left}m remaining"
        elif mins_left > 0:
            remaining_text = f"{mins_left}m remaining"
        else:
            remaining_text = "< 1m remaining"

        records.append({
            "ip": ip,
            "rule_name": f"NETGUARD-BLOCK-{ip}",
            "blocked_at": blocked_at,
            "duration_hours": duration_hours,
            "expires_at": expires_at,
            "time_remaining_seconds": remaining_seconds,
            "time_remaining_text": remaining_text,
            "lease_type": f"{int(duration_hours)}h Temporary Lease",
            "reason": detail.get("reason", "DDoS Protection Threshold Exceeded"),
            "active": detail.get("success", False),
            "waf_active": True,
            "os_active": detail.get("success", False),
        })

    return {
        "firewall_enabled": enabled,
        "mode": "ACTIVE_BLOCKING" if enabled else "DRY_RUN",
        "blocked_ips": blocked_ips,
        "blocked_records": records,
        "blocked_count": len(blocked_ips),
        "platform": "windows" if os.name == "nt" else "linux",
    }
