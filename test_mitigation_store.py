import tempfile
from pathlib import Path

from src.mitigation_store import MitigationStore


with tempfile.TemporaryDirectory() as temp_dir:
    db_path = Path(temp_dir) / "mitigation_test.db"

    store = MitigationStore(
        db_path=db_path,
        snapshot_interval=1.0,
    )

    decision = {
        "source_ip": "192.168.1.50",
        "action": "WOULD_BLOCK",
        "scope": "WEB+NETWORK",
        "reasons": [
            "Web packet rate exceeded threshold",
            "Network packet rate exceeded threshold",
        ],
        "evidence": {
            "network_packets": 450,
            "network_packets_per_second": 450.0,
            "web_packets": 150,
            "web_packets_per_second": 150.0,
            "ssh_packets": 0,
            "network_threshold": 300.0,
            "web_threshold": 100.0,
        },
        "dry_run": True,
    }

    print("TEST 1: Publish decision")
    print(store.publish_decision(decision, state_changed=True))

    print("\nTEST 2: Current sources")
    print(store.get_current_sources())

    print("\nTEST 3: Decision event history")
    print(store.get_recent_events())

    print("\nTEST 4: Start capture status")
    store.start_capture(
        config={"dry_run": True},
        process_id=12345,
    )
    print(store.get_capture_status())

    print("\nTEST 5: Capture heartbeat")
    store.heartbeat_capture()
    print(store.get_capture_status())

    print("\nTEST 6: Stop capture")
    store.stop_capture()
    print(store.get_capture_status())

    print("\nALL STORAGE TESTS COMPLETED")
