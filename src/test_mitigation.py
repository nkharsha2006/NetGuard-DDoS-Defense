
from pathlib import Path
import sys

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent),
)

from mitigation import MitigationManager


def make_stats(
    source_ip="192.168.1.20",
    network_rate=10,
    web_rate=5,
    network_packets=10,
    web_packets=5,
    ssh_packets=0,
):
    return {
        "source_ip": source_ip,
        "network_packets_per_second": network_rate,
        "web_packets_per_second": web_rate,
        "network_packets": network_packets,
        "web_packets": web_packets,
        "ssh_packets": ssh_packets,
    }


def test_normal_source_is_monitored():
    manager = MitigationManager()

    result = manager.evaluate_source(make_stats())

    assert result["action"] == "MONITOR"
    assert result["scope"] == "NONE"
    assert result["dry_run"] is True


def test_web_threshold_proposes_dry_run_block():
    manager = MitigationManager(
        web_packets_per_second_threshold=100,
    )

    result = manager.evaluate_source(
        make_stats(web_rate=120)
    )

    assert result["action"] == "WOULD_BLOCK"
    assert result["scope"] == "WEB"
    assert result["dry_run"] is True
    assert result["evidence"]["web_packets_per_second"] == 120


def test_network_threshold_proposes_dry_run_block():
    manager = MitigationManager(
        network_packets_per_second_threshold=300,
    )

    result = manager.evaluate_source(
        make_stats(network_rate=350)
    )

    assert result["action"] == "WOULD_BLOCK"
    assert result["scope"] == "NETWORK"


def test_allowlist_takes_precedence():
    manager = MitigationManager(
        allowlist=["192.168.1.20"],
    )

    result = manager.evaluate_source(
        make_stats(network_rate=500, web_rate=200)
    )

    assert result["action"] == "ALLOWLISTED"


def test_protected_address_is_not_blocked():
    manager = MitigationManager(
        protected_ips=["192.168.1.20"],
    )

    result = manager.evaluate_source(
        make_stats(network_rate=500)
    )

    assert result["action"] == "PROTECTED_ADDRESS"


def test_ssh_source_is_protected():
    manager = MitigationManager()

    result = manager.evaluate_source(
        make_stats(ssh_packets=1, network_rate=500)
    )

    assert result["action"] == "SSH_PROTECTED"


def test_bounded_decision_history():
    manager = MitigationManager(max_history=3)

    for index in range(5):
        manager.evaluate_source(
            make_stats(
                source_ip=f"192.168.1.{20 + index}"
            )
        )

    history = manager.get_decision_history()

    assert len(history) == 3
    assert history[0]["source_ip"] == "192.168.1.22"
    assert history[-1]["source_ip"] == "192.168.1.24"


def test_clear_decision_history():
    manager = MitigationManager()
    manager.evaluate_source(make_stats())

    manager.clear_decision_history()

    assert manager.get_decision_history() == []


def test_allowlist_modification():
    manager = MitigationManager()

    manager.add_to_allowlist("192.168.1.20")

    assert manager.evaluate_source(
        make_stats()
    )["action"] == "ALLOWLISTED"

    assert manager.remove_from_allowlist(
        "192.168.1.20"
    ) is True

    assert manager.remove_from_allowlist(
        "192.168.1.20"
    ) is False


if __name__ == "__main__":
    tests = [
        test_normal_source_is_monitored,
        test_web_threshold_proposes_dry_run_block,
        test_network_threshold_proposes_dry_run_block,
        test_allowlist_takes_precedence,
        test_protected_address_is_not_blocked,
        test_ssh_source_is_protected,
        test_bounded_decision_history,
        test_clear_decision_history,
        test_allowlist_modification,
    ]

    for test in tests:
        test()
        print(f"PASSED: {test.__name__}")

    print("\nAll mitigation tests passed!")
