"""
Unit tests for Firewall Controller temporary 24h-48h lease duration and auto-expiration.
"""

import time
import subprocess
import pytest
from src import firewall_controller as fc


class DummyCompletedProcess:
    returncode = 0
    stdout = "Ok."
    stderr = ""


def test_block_ip_default_duration_24h(monkeypatch, tmp_path):
    test_config_path = tmp_path / "firewall_config.json"
    monkeypatch.setattr(fc, "CONFIG_PATH", test_config_path)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: DummyCompletedProcess())

    res = fc.block_ip("203.0.113.10", reason="SYN Flood DDoS")
    assert res["success"] is True
    assert res["duration_hours"] == 24.0

    status = fc.get_firewall_status()
    assert "203.0.113.10" in status["blocked_ips"]
    assert len(status["blocked_records"]) == 1

    rec = status["blocked_records"][0]
    assert rec["ip"] == "203.0.113.10"
    assert rec["duration_hours"] == 24.0
    assert rec["lease_type"] == "24h Temporary Lease"
    assert rec["time_remaining_seconds"] > 86000
    assert "remaining" in rec["time_remaining_text"]


def test_block_ip_48h_lease(monkeypatch, tmp_path):
    test_config_path = tmp_path / "firewall_config.json"
    monkeypatch.setattr(fc, "CONFIG_PATH", test_config_path)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: DummyCompletedProcess())

    res = fc.block_ip("203.0.113.20", reason="UDP Amplification", duration_hours=48.0)
    assert res["success"] is True
    assert res["duration_hours"] == 48.0

    status = fc.get_firewall_status()
    assert "203.0.113.20" in status["blocked_ips"]
    rec = status["blocked_records"][0]
    assert rec["duration_hours"] == 48.0
    assert rec["lease_type"] == "48h Temporary Lease"
    assert rec["time_remaining_seconds"] > 172000


def test_cleanup_expired_blocks_automatically_unblocks(monkeypatch, tmp_path):
    test_config_path = tmp_path / "firewall_config.json"
    monkeypatch.setattr(fc, "CONFIG_PATH", test_config_path)
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: DummyCompletedProcess())

    # Simulate an IP blocked with an expired lease
    now = time.time()
    config = {
        "enabled": True,
        "blocked_ips": ["198.51.100.99"],
        "blocked_details": {
            "198.51.100.99": {
                "ip": "198.51.100.99",
                "rule_name": "NETGUARD-BLOCK-198.51.100.99",
                "blocked_at": now - 90000,
                "duration_hours": 24.0,
                "expires_at": now - 3600,  # Expired 1 hour ago
                "reason": "Test Expired Attack",
                "success": True,
            }
        }
    }
    fc._write_config(config)

    # Calling get_firewall_status automatically triggers cleanup_expired_blocks
    status = fc.get_firewall_status()
    assert "198.51.100.99" not in status["blocked_ips"]
    assert len(status["blocked_records"]) == 0

    # Ensure config file is clean
    final_config = fc._read_config()
    assert "198.51.100.99" not in final_config.get("blocked_ips", [])
    assert "198.51.100.99" not in final_config.get("blocked_details", {})
