import argparse
import os
import queue
import sys
import threading
import time
from pathlib import Path

from scapy.all import AsyncSniffer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from feature_extractor import FeatureExtractor
from live_flow_extractor import LiveFlowExtractor
from database import TrafficDatabase
from detection import ThresholdDetector
from ml_inference import MLInferenceEngine
from source_tracker import SourceTracker
from mitigation import MitigationManager
from mitigation_store import MitigationStore
import firewall_controller as fc


# Exact feature order used during model training.
ML_MODEL_FEATURES = [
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


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Live DDoS detection using threshold rules, "
            "ML, source tracking, and periodic dry-run mitigation"
        )
    )

    parser.add_argument(
        "--interface",
        required=True,
        help="Network interface to capture packets from",
    )

    parser.add_argument(
        "--protected-ip",
        action="append",
        required=True,
        help=(
            "Protected destination IP address. "
            "Can be supplied more than once."
        ),
    )

    parser.add_argument(
        "--allowlist",
        action="append",
        default=[],
        help=(
            "Trusted source IP address. "
            "Can be supplied more than once."
        ),
    )

    parser.add_argument(
        "--window",
        type=float,
        default=1.0,
        help="Threshold and ML feature window in seconds",
    )

    parser.add_argument(
        "--flush-interval",
        type=float,
        default=1.0,
        help="Interval in seconds for timed ML flow flushing",
    )

    parser.add_argument(
        "--source-window",
        type=int,
        default=10,
        help="Rolling source-tracking window in seconds",
    )

    parser.add_argument(
        "--web-threshold",
        type=float,
        default=100.0,
        help="Web packets per second per source",
    )

    parser.add_argument(
        "--network-threshold",
        type=float,
        default=300.0,
        help="Network packets per second per source",
    )

    parser.add_argument(
        "--mitigation-interval",
        type=float,
        default=0.1,
        help="Periodic mitigation evaluation interval in seconds",
    )

    args = parser.parse_args()

    if args.window <= 0:
        parser.error("--window must be greater than zero")

    if args.flush_interval <= 0:
        parser.error("--flush-interval must be greater than zero")

    if args.source_window <= 0:
        parser.error("--source-window must be greater than zero")

    if args.web_threshold <= 0:
        parser.error("--web-threshold must be greater than zero")

    if args.network_threshold <= 0:
        parser.error("--network-threshold must be greater than zero")

    if args.mitigation_interval <= 0:
        parser.error("--mitigation-interval must be greater than zero")

    # ---------------------------------------------------------
    # Packet queue and thread-safe capture statistics
    # ---------------------------------------------------------

    packet_queue = queue.Queue(maxsize=10000)

    # Completed ML windows are processed independently of packet capture.
    # Bounded to protect memory if inference falls behind for an extended time.
    ml_queue = queue.Queue(maxsize=1000)

    stats_lock = threading.Lock()

    capture_stats = {
        "packets_received": 0,
        "packets_dropped": 0,
        "maximum_queue_depth": 0,
    }

    packets_processed = 0

    # Processing-time statistics.
    timing_stats = {
        "packet_processing_seconds": 0.0,
        "packet_processing_samples": 0,
        "queue_delay_seconds": 0.0,
        "queue_delay_samples": 0,
        "queue_delay_max_seconds": 0.0,
        "queue_delay_over_one_second": 0,
        "database_write_seconds": 0.0,
        "database_writes": 0,
        "ml_inference_seconds": 0.0,
        "ml_inference_windows": 0,
        "ml_prediction_writes": 0,
        "ml_queue_maximum_depth": 0,
        "ml_queue_submitted": 0,
        "ml_queue_completed": 0,
        "ml_worker_errors": 0,
    }

    def packet_callback(packet):
        # This callback runs in the Scapy capture thread.
        # Keep it lightweight: only count and enqueue packets.

        arrival_monotonic = time.monotonic()

        with stats_lock:
            capture_stats["packets_received"] += 1

        try:
            packet_queue.put_nowait((packet, arrival_monotonic))

            current_depth = packet_queue.qsize()

            with stats_lock:
                if current_depth > capture_stats["maximum_queue_depth"]:
                    capture_stats["maximum_queue_depth"] = current_depth

        except queue.Full:
            with stats_lock:
                capture_stats["packets_dropped"] += 1

    # ---------------------------------------------------------
    # Threshold-based components
    # ---------------------------------------------------------

    threshold_extractor = FeatureExtractor(
        window_seconds=args.window
    )

    threshold_detector = ThresholdDetector()

    database = TrafficDatabase(
        ROOT / "data" / "traffic.db"
    )

    # ---------------------------------------------------------
    # ML-based components
    # ---------------------------------------------------------

    ml_extractor = LiveFlowExtractor(
        window_seconds=args.window,
        tcp_idle_timeout=30.0,
        udp_idle_timeout=30.0,
        active_timeout=120.0,
    )

    # The ML engine and its SQLite connection are created inside the worker
    # thread. This avoids sharing thread-bound SQLite connections.
    ml_worker_ready = threading.Event()
    ml_worker_startup_error = []
    ml_worker_thread = None
    ml_worker_failed = threading.Event()
    ml_worker_finished = threading.Event()
    ml_queue_submission_lock = threading.Lock()
    # ---------------------------------------------------------
    # Per-source tracking and dry-run mitigation
    # ---------------------------------------------------------

    source_tracker = SourceTracker(
        protected_ips=args.protected_ip,
        window_seconds=args.source_window,
    )

    mitigation_manager = MitigationManager(
        web_packets_per_second_threshold=args.web_threshold,
        network_packets_per_second_threshold=args.network_threshold,
        allowlist=args.allowlist,
        protected_ips=args.protected_ip,
        max_history=1000,
        dry_run=not fc.is_firewall_enabled(),
    )

    # Persist mitigation state separately from the existing traffic database.
    # Storage failures must never stop packet capture or ML processing.
    try:
        mitigation_store = MitigationStore()
        print("[MITIGATION STORE] Connected to data/mitigation.db")
    except Exception as error:
        mitigation_store = None
        print(f"[MITIGATION STORE ERROR] Storage unavailable: {error}")

    mitigation_store_running = False
    capture_heartbeat_interval = 5.0

    # Remember the last decision for each source.
    # This prevents printing the same decision repeatedly.
    last_mitigation_state = {}

    # Unique source addresses for which a WOULD_BLOCK
    # proposal was generated during this capture.
    proposed_block_sources = set()

    # Count decision changes displayed during this capture.
    mitigation_state_changes = 0

    # ---------------------------------------------------------
    # Packet sniffer
    # ---------------------------------------------------------

    sniffer = AsyncSniffer(
        iface=args.interface,
        prn=packet_callback,
        store=False,
    )

    # ---------------------------------------------------------
    # Per-source mitigation decision display
    # ---------------------------------------------------------

    def evaluate_source_stats(source_stats):
        nonlocal mitigation_state_changes

        source_ip = source_stats["source_ip"]
        is_blocked = source_ip in fc.get_blocked_ips()
        if is_blocked:
            decision = {
                "source_ip": source_ip,
                "action": "BLOCKED",
                "scope": "FIREWALL_ENFORCED",
                "reasons": ["Active native OS firewall rule dropping all inbound/outbound packets"],
                "evidence": source_stats,
                "dry_run": False,
            }
        else:
            decision = mitigation_manager.evaluate_source(
                source_stats
            )

        action = decision["action"]
        scope = decision["scope"]

        current_state = (action, scope)
        previous_state = last_mitigation_state.get(source_ip)

        last_mitigation_state[source_ip] = current_state

        state_changed = previous_state != current_state

        # Save the latest decision for the dashboard. A state change also
        # creates an auditable event in the separate mitigation database.
        if mitigation_store is not None:
            try:
                mitigation_store.publish_decision(
                    decision,
                    state_changed=state_changed,
                )
            except Exception as error:
                print(f"[MITIGATION STORE ERROR] Could not save decision: {error}")

        if not state_changed:
            return

        if action == "MONITOR" and previous_state is None:
            return

        mitigation_state_changes += 1

        evidence = decision.get("evidence", {})

        network_rate = evidence.get(
            "network_packets_per_second", 0.0
        )

        web_rate = evidence.get(
            "web_packets_per_second", 0.0
        )

        ssh_packets = evidence.get(
            "ssh_packets",
            evidence.get("port_22_packets", 0.0),
        )

        if action in ("WOULD_BLOCK", "BLOCKED"):
            proposed_block_sources.add(source_ip)

            is_active_firewall = fc.is_firewall_enabled()
            if is_active_firewall:
                block_res = fc.block_ip(source_ip, reason=f"DDoS rate exceeded: {scope}", duration_hours=24.0)
                print(f"\n[FIREWALL ENFORCEMENT] ACTIVE BLOCK APPLIED TO {source_ip}")
                print(f"Source IP       : {source_ip}")
                print(f"Applied scope   : {scope}")
                print(f"Network rate    : {network_rate:.2f} packets/sec")
                print(f"Web rate        : {web_rate:.2f} packets/sec")
                print(f"Firewall status : BLOCKED {'(Netsh rule added)' if block_res.get('blocked') else '(Logged in system)'}")
            else:
                print("\n[MITIGATION DRY-RUN] WOULD BLOCK")
                print(f"Source IP       : {source_ip}")
                print(f"Proposed scope  : {scope}")
                print(f"Network rate    : {network_rate:.2f} packets/sec")
                print(f"Web rate        : {web_rate:.2f} packets/sec")
                print("Firewall action : NOT EXECUTED (DRY-RUN MODE)")

            for reason in decision.get("reasons", []):
                print(f"Reason          : {reason}")

        elif action == "SSH_PROTECTED":
            print("\n[MITIGATION SAFETY] SSH SOURCE PROTECTED")
            print(f"Source IP       : {source_ip}")
            print(f"SSH packets     : {ssh_packets}")
            print("Proposed action : NONE")

        elif action == "ALLOWLISTED":
            print("\n[MITIGATION] TRUSTED SOURCE")
            print(f"Source IP       : {source_ip}")
            print("Proposed action : NONE")

        elif action == "PROTECTED_ADDRESS":
            print("\n[MITIGATION SAFETY] PROTECTED ADDRESS")
            print(f"Source IP       : {source_ip}")
            print("Proposed action : NONE")

        elif action == "MONITOR":
            print("\n[MITIGATION STATUS] SOURCE RETURNED TO MONITOR")
            print(f"Source IP       : {source_ip}")
            print("Proposed action : NONE")

    # ---------------------------------------------------------
    # Fast per-packet source counter update
    # ---------------------------------------------------------

    def update_source_tracking(packet):
        source_tracker.add_packet(
            packet,
            return_stats=False,
        )

    # ---------------------------------------------------------
    # Periodic mitigation evaluation
    # ---------------------------------------------------------

    def evaluate_all_source_traffic():
        source_stats_list = source_tracker.get_all_stats(
            current_time=time.time()
        )

        active_sources = set()

        for source_stats in source_stats_list:
            source_ip = source_stats["source_ip"]
            active_sources.add(source_ip)

            evaluate_source_stats(source_stats)

        inactive_sources = (
            set(last_mitigation_state) - active_sources
        )

        for source_ip in inactive_sources:
            if mitigation_store is not None:
                try:
                    mitigation_store.mark_source_inactive(source_ip)
                except Exception as error:
                    print(
                        "[MITIGATION STORE ERROR] Could not mark "
                        f"{source_ip} inactive: {error}"
                    )
            del last_mitigation_state[source_ip]

    # ---------------------------------------------------------
    # Threshold window saving and analysis
    # ---------------------------------------------------------

    def save_threshold_window(features, description):
        if not features or features.get("packet_count", 0) == 0:
            return

        database_started = time.perf_counter()

        record_id = database.insert_features(features)

        database_duration = time.perf_counter() - database_started

        # The background ML worker updates these same counters.
        with stats_lock:
            timing_stats["database_write_seconds"] += database_duration
            timing_stats["database_writes"] += 1

        result = threshold_detector.analyze(features)

        print(
            f"\n[THRESHOLD] {description} | "
            f"DB ID={record_id} | "
            f"Packets={features['packet_count']} | "
            f"Bytes={features['total_bytes']} | "
            f"Packets/s={features['packets_per_second']:.2f} | "
            f"Bytes/s={features['bytes_per_second']:.2f}"
        )

        if result["suspicious"]:
            print("[THRESHOLD ALERT] SUSPICIOUS TRAFFIC")

            for alert, evidence in zip(
                result["alerts"],
                result["evidence"],
            ):
                print(f"  Rule: {alert}")
                print(f"  Evidence: {evidence}")

        else:
            print(
                "[THRESHOLD STATUS] NORMAL - "
                "no configured threshold exceeded"
            )

    # ---------------------------------------------------------
    # Submit completed ML windows to the background worker
    # ---------------------------------------------------------

    def save_ml_windows(windows, description):
        """Submit completed windows without blocking forever if the worker fails."""
        for features in windows:
            job = (dict(features), str(description))

            while True:
                queue_is_full = False

                with ml_queue_submission_lock:
                    worker_is_unavailable = (
                        ml_worker_failed.is_set()
                        or ml_worker_thread is None
                        or not ml_worker_thread.is_alive()
                    )

                    if worker_is_unavailable:
                        with stats_lock:
                            timing_stats["ml_worker_errors"] += 1

                        print(
                            "[ML QUEUE ERROR] Worker is unavailable; "
                            "completed window was not submitted."
                        )
                        break

                    try:
                        ml_queue.put_nowait(job)
                    except queue.Full:
                        queue_is_full = True
                    else:
                        with stats_lock:
                            timing_stats["ml_queue_submitted"] += 1
                            timing_stats["ml_queue_maximum_depth"] = max(
                                timing_stats["ml_queue_maximum_depth"],
                                ml_queue.qsize(),
                            )
                        break

                if queue_is_full:
                    # Retry briefly, checking worker health on every pass.
                    time.sleep(0.05)

    # ---------------------------------------------------------
    # Background ML inference worker
    # ---------------------------------------------------------

    def ml_worker():
        worker_database = None
        startup_completed = False

        try:
            worker_engine = MLInferenceEngine()

            # This SQLite connection is created inside this thread.
            worker_database = TrafficDatabase(
                ROOT / "data" / "traffic.db"
            )

            startup_completed = True
            ml_worker_ready.set()
            print("[ML WORKER] Ready to process queued windows.")

            while True:
                job = ml_queue.get()

                try:
                    if job is None:
                        return

                    features, description = job

                    print("\n==========================================")
                    print(f"[ML WORKER] {description}")
                    print(
                        f"Window: {features.get('window_start')} | "
                        f"Flow count: {features.get('flow_count')}"
                    )

                    inference_started = time.perf_counter()

                    try:
                        classification = worker_engine.classify_window(features)
                        results = classification["model_results"] or worker_engine.predict(features)

                        inference_duration = (
                            time.perf_counter() - inference_started
                        )

                        combined_prediction = classification["prediction"]

                        for model_name, result in results.items():
                            print(
                                f"[{model_name}] Prediction: "
                                f"{result['prediction']} | "
                                f"Status: {result['status']}"
                            )

                        if classification["is_gated"]:
                            print(
                                f"[ML STATUS] NORMAL BASELINE - "
                                f"traffic volume ({classification['total_packets']:.0f} pkts) is below DDoS threshold"
                            )
                        elif combined_prediction == "ATTACK":
                            print(
                                f"[ML ALERT] DDoS ATTACK DETECTED - "
                                f"Ensemble confidence: {classification['confidence'] * 100:.1f}%"
                            )

                            # Wire ML Attack Detection directly to Firewall Mitigation
                            candidate_ips = [
                                ip for ip in features.get("candidate_ips", [])
                                if ip not in args.protected_ip and ip not in args.allowlist and not str(ip).startswith("127.")
                            ]
                            if not candidate_ips:
                                active = source_tracker.get_all_stats(time.time())
                                candidate_ips = [
                                    s["source_ip"] for s in sorted(active, key=lambda x: x.get("total_packets", 0), reverse=True)
                                    if s["source_ip"] not in args.protected_ip and s["source_ip"] not in args.allowlist and not str(s["source_ip"]).startswith("127.")
                                ]

                            if candidate_ips:
                                attacker_ip = candidate_ips[0]
                                is_active_firewall = fc.is_firewall_enabled()
                                if is_active_firewall:
                                    block_res = fc.block_ip(
                                        attacker_ip,
                                        reason=f"ML Consensus DDoS Attack ({classification['confidence'] * 100:.0f}%)",
                                        duration_hours=24.0,
                                    )
                                    print(f"\n[ML FIREWALL ENFORCEMENT] ACTIVE BLOCK APPLIED TO {attacker_ip}")
                                    print(f"Confidence      : {classification['confidence'] * 100:.1f}%")
                                    print(f"Firewall status : BLOCKED {'(OS Rule added)' if block_res.get('blocked') else '(WAF registered)'}")
                                else:
                                    print(f"\n[ML MITIGATION DRY-RUN] WOULD BLOCK {attacker_ip} (Confidence {classification['confidence'] * 100:.1f}%)")
                        else:
                            print(
                                f"[ML STATUS] NORMAL TRAFFIC - "
                                f"Ensemble confidence: {classification['confidence'] * 100:.1f}%"
                            )

                        database_started = time.perf_counter()

                        ml_record_id = worker_database.insert_ml_prediction(
                            features=features,
                            results=results,
                            description=description,
                            combined_prediction=combined_prediction,
                        )

                        database_duration = (
                            time.perf_counter() - database_started
                        )

                        with stats_lock:
                            timing_stats["ml_inference_seconds"] += (
                                inference_duration
                            )
                            timing_stats["ml_inference_windows"] += 1
                            timing_stats["database_write_seconds"] += (
                                database_duration
                            )
                            timing_stats["database_writes"] += 1
                            timing_stats["ml_prediction_writes"] += 1
                            timing_stats["ml_queue_completed"] += 1

                        print(
                            f"[ML DATABASE] Saved prediction | "
                            f"DB ID={ml_record_id} | "
                            f"Result={combined_prediction}"
                        )

                    except Exception as error:
                        with stats_lock:
                            timing_stats["ml_worker_errors"] += 1

                        print(f"[ML WORKER ERROR] {error}")

                    print("==========================================")

                finally:
                    ml_queue.task_done()

        except Exception as error:
            if not startup_completed:
                ml_worker_startup_error.append(error)
                print(f"[ML WORKER STARTUP ERROR] {error}")
            else:
                print(f"[ML WORKER FATAL ERROR] {error}")

            # Stop new submissions and account for jobs that can no longer
            # be processed. The lock prevents a producer from adding a job
            # after this queue-drain operation has completed.
            with ml_queue_submission_lock:
                ml_worker_failed.set()

                while True:
                    try:
                        ml_queue.get_nowait()
                    except queue.Empty:
                        break
                    else:
                        with stats_lock:
                            timing_stats["ml_worker_errors"] += 1
                        ml_queue.task_done()

            ml_worker_ready.set()

        finally:
            if worker_database is not None:
                worker_database.close()
            ml_worker_finished.set()

    # ---------------------------------------------------------
    # Process one packet through all three pipelines
    # ---------------------------------------------------------

    def process_packet(packet, arrival_monotonic, description=""):
        nonlocal packets_processed

        processing_started = time.perf_counter()
        queue_delay = max(0.0, time.monotonic() - arrival_monotonic)

        with stats_lock:
            timing_stats["queue_delay_seconds"] += queue_delay
            timing_stats["queue_delay_samples"] += 1
            timing_stats["queue_delay_max_seconds"] = max(
                timing_stats["queue_delay_max_seconds"],
                queue_delay,
            )
            if queue_delay > 1.0:
                timing_stats["queue_delay_over_one_second"] += 1

        # 1. Fast per-packet source counter update.
        # Mitigation decisions are evaluated by the periodic scheduler.
        try:
            update_source_tracking(packet)
        except Exception as error:
            print(f"[SOURCE TRACKING ERROR] {error}")

        # Check if packet is from an already blocked source IP
        pkt_src = None
        if hasattr(packet, "haslayer"):
            if packet.haslayer("IP"):
                pkt_src = packet["IP"].src
            elif packet.haslayer("IPv6"):
                pkt_src = packet["IPv6"].src

        if pkt_src and pkt_src in fc.get_blocked_ips():
            # Packet was intercepted by Npcap on physical wire but dropped by OS firewall
            packets_processed += 1
            return

        # 2. Existing threshold-based feature extraction.
        threshold_features = threshold_extractor.add_packet(packet)

        if threshold_features:
            save_threshold_window(
                threshold_features,
                "Window complete",
            )

        # 3. Existing ML-based flow extraction.
        ml_windows = ml_extractor.add_packet(packet)

        if ml_windows:
            save_ml_windows(
                ml_windows,
                description or "ML window complete",
            )

        packets_processed += 1

        timing_stats["packet_processing_seconds"] += (
            time.perf_counter() - processing_started
        )
        timing_stats["packet_processing_samples"] += 1

    # ---------------------------------------------------------
    # Main capture loop
    # ---------------------------------------------------------

    try:
        print("\n==========================================")
        print("     LIVE DDOS DETECTION SYSTEM")
        print("==========================================")

        print(f"Interface: {args.interface}")
        print(f"Protected IP addresses: {', '.join(args.protected_ip)}")

        print(
            "Allowlisted IP addresses: "
            f"{', '.join(args.allowlist) or 'None'}"
        )

        print(f"Threshold/ML window: {args.window} seconds")
        print(f"ML flush interval: {args.flush_interval} seconds")

        print(
            "Mitigation evaluation interval: "
            f"{args.mitigation_interval * 1000:.0f} ms"
        )

        print(f"Source tracking window: {args.source_window} seconds")

        print(
            "Web mitigation threshold: "
            f"{args.web_threshold:.2f} packets/sec/source"
        )

        print(
            "Network mitigation threshold: "
            f"{args.network_threshold:.2f} packets/sec/source"
        )

        print("TCP idle timeout: 30 seconds")
        print("UDP idle timeout: 30 seconds")
        print("Active flow timeout: 120 seconds")

        print("Threshold detection: ENABLED")
        print("Decision Tree: ENABLED")
        print("Random Forest: ENABLED")
        print("SVC: ENABLED")
        print("XGBoost: ENABLED")
        print("Consensus ML Ensemble: ENABLED")
        print("Per-source tracking: ENABLED")
        print("Periodic mitigation evaluation: ENABLED")
        print("Background ML worker: ENABLED")
        print(f"Mitigation mode: {'ACTIVE BLOCKING' if fc.is_firewall_enabled() else 'DRY-RUN (SIMULATION)'}")
        print(f"Firewall enforcement: {'ENABLED (ACTIVE DROP)' if fc.is_firewall_enabled() else 'DISABLED (SAFE DRY-RUN)'}")

        print(f"Packet queue capacity: {packet_queue.maxsize}")
        print(f"ML queue capacity: {ml_queue.maxsize}")

        # -----------------------------------------------------
        # Start the background ML worker
        # -----------------------------------------------------

        print("\nStarting background ML worker...")

        ml_worker_thread = threading.Thread(
            target=ml_worker,
            name="DDoS-ML-Worker",
            daemon=False,
        )

        ml_worker_thread.start()

        # Wait until the ML engine and its own database
        # connection have been initialized successfully.
        ml_worker_ready.wait()

        if ml_worker_startup_error:
            raise RuntimeError(
                "Background ML worker failed to initialize: "
                f"{ml_worker_startup_error[0]}"
            )

        print("[ML WORKER] Ready.")

        # -----------------------------------------------------
        # Start packet capture
        # -----------------------------------------------------

        print("\nStarting packet capture...")
        sniffer.start()

        if mitigation_store is not None:
            try:
                mitigation_store.start_capture(
                    config={
                        "interface": args.interface,
                        "protected_ips": args.protected_ip,
                        "allowlist": args.allowlist,
                        "source_window": args.source_window,
                        "web_threshold": args.web_threshold,
                        "network_threshold": args.network_threshold,
                        "mitigation_interval": args.mitigation_interval,
                        "dry_run": True,
                        "firewall_blocking": False,
                    },
                    process_id=os.getpid(),
                )
                mitigation_store_running = True
                print("[MITIGATION STORE] Capture status: RUNNING")
            except Exception as error:
                print(f"[MITIGATION STORE ERROR] Could not publish start status: {error}")

        print("\nPress Ctrl+C to stop capture.\n")

        next_capture_heartbeat = time.monotonic() + capture_heartbeat_interval

        next_ml_flush = (
            time.monotonic() + args.flush_interval
        )

        next_mitigation_evaluation = (
            time.monotonic() + args.mitigation_interval
        )

        # -----------------------------------------------------
        # Main packet-processing loop
        # -----------------------------------------------------

        while True:

            try:
                packet, arrival_monotonic = packet_queue.get(timeout=0.1)

                try:
                    process_packet(packet, arrival_monotonic)
                finally:
                    packet_queue.task_done()

            except queue.Empty:
                pass

            # Check the ML flush timer on every loop iteration, even
            # when packets are continuously available in packet_queue.
            current_monotonic = time.monotonic()

            if current_monotonic >= next_ml_flush:

                ml_windows = ml_extractor.flush(time.time())

                if ml_windows:
                    save_ml_windows(
                        ml_windows,
                        "Timed ML window",
                    )

                next_ml_flush = (
                    time.monotonic() + args.flush_interval
                )

            # -------------------------------------------------
            # Periodic 100 ms mitigation scheduler
            # -------------------------------------------------

            current_monotonic = time.monotonic()

            if current_monotonic >= next_mitigation_evaluation:

                try:
                    evaluate_all_source_traffic()

                except Exception as error:
                    print(
                        f"[MITIGATION EVALUATION ERROR] {error}"
                    )

                # Schedule the next evaluation from the current
                # time instead of performing catch-up evaluations.
                next_mitigation_evaluation = (
                    time.monotonic() + args.mitigation_interval
                )

            # Publish a lightweight heartbeat so the API can distinguish
            # a running capture process from an old/stale status record.
            if (
                mitigation_store is not None
                and mitigation_store_running
                and current_monotonic >= next_capture_heartbeat
            ):
                try:
                    mitigation_store.heartbeat_capture()
                    fc.cleanup_expired_blocks()
                except Exception as error:
                    print(f"[MITIGATION STORE ERROR] Heartbeat/firewall cleanup failed: {error}")
                next_capture_heartbeat = (
                    time.monotonic() + capture_heartbeat_interval
                )

            # -------------------------------------------------
            # Preserve threshold timed-window behavior
            # -------------------------------------------------

            threshold_features = (
                threshold_extractor.flush_if_due(time.monotonic())
            )

            if threshold_features:
                save_threshold_window(
                    threshold_features,
                    "Timed window",
                )

    except KeyboardInterrupt:
        print("\nStopping packet capture...")

    finally:
        # -----------------------------------------------------
        # Stop packet capture
        # -----------------------------------------------------

        print("\nStopping packet capture...")

        if sniffer.running:
            sniffer.stop()

        # Mark capture stopped as soon as packet collection ends.
        if mitigation_store is not None and mitigation_store_running:
            try:
                mitigation_store.stop_capture()
                mitigation_store_running = False
                print("[MITIGATION STORE] Capture status: STOPPED")
            except Exception as error:
                print(f"[MITIGATION STORE ERROR] Could not publish stop status: {error}")

        # -----------------------------------------------------
        # Process packets remaining in the application queue
        # -----------------------------------------------------

        print("\nProcessing remaining queued packets...")

        while True:

            try:
                packet, arrival_monotonic = packet_queue.get_nowait()

            except queue.Empty:
                break

            try:
                process_packet(
                    packet,
                    arrival_monotonic,
                    description="Final queued ML window",
                )
            finally:
                packet_queue.task_done()

        # -----------------------------------------------------
        # Final mitigation evaluation
        # -----------------------------------------------------

        print("\nPerforming final source mitigation evaluation...")

        try:
            evaluate_all_source_traffic()

        except Exception as error:
            print(
                f"[FINAL MITIGATION EVALUATION ERROR] {error}"
            )

        # The capture has ended, so mark all remaining source snapshots
        # inactive while retaining their last recorded decisions.
        if mitigation_store is not None:
            for source_ip in list(last_mitigation_state):
                try:
                    mitigation_store.mark_source_inactive(source_ip)
                except Exception as error:
                    print(
                        "[MITIGATION STORE ERROR] Could not mark "
                        f"{source_ip} inactive during shutdown: {error}"
                    )

        # -----------------------------------------------------
        # Save remaining threshold features
        # -----------------------------------------------------

        remaining_features = threshold_extractor.get_features()

        if remaining_features:
            save_threshold_window(
                remaining_features,
                "Final partial window",
            )

        # -----------------------------------------------------
        # Finalize active ML flows
        # -----------------------------------------------------

        print("\nFinalizing remaining ML flows...")

        remaining_ml_windows = ml_extractor.close()

        if remaining_ml_windows:
            save_ml_windows(
                remaining_ml_windows,
                "Final ML window",
            )

        # -----------------------------------------------------
        # Stop the ML worker after all submitted jobs
        # -----------------------------------------------------

        if ml_worker_thread is not None:
            print("\nWaiting for background ML predictions...")

            # Add the stop signal without blocking indefinitely if the queue
            # is full or the worker has failed.
            stop_signal_queued = False

            while ml_worker_thread.is_alive() and not stop_signal_queued:
                with ml_queue_submission_lock:
                    if ml_worker_failed.is_set():
                        break

                    try:
                        ml_queue.put_nowait(None)
                        stop_signal_queued = True
                    except queue.Full:
                        pass

                if not stop_signal_queued:
                    time.sleep(0.05)

            # The worker either consumes the sentinel or exits after a fatal
            # error. Joining the thread ensures it has stopped using SQLite.
            ml_worker_thread.join()

            # Defensive cleanup: after the worker has exited, account for
            # any unexpected jobs still in the queue so Queue.join() cannot
            # wait forever on unfinished tasks.
            with ml_queue_submission_lock:
                while True:
                    try:
                        pending_job = ml_queue.get_nowait()
                    except queue.Empty:
                        break
                    else:
                        if pending_job is not None:
                            with stats_lock:
                                timing_stats["ml_worker_errors"] += 1
                        ml_queue.task_done()

            ml_queue.join()

            if ml_worker_failed.is_set():
                print(
                    "[ML WORKER] Stopped after an error; "
                    "unprocessed windows were accounted for."
                )
            else:
                print("[ML WORKER] Stopped successfully.")

        # -----------------------------------------------------
        # Capture statistics
        # -----------------------------------------------------

        print("\n========== CAPTURE STATISTICS ==========")

        with stats_lock:
            received = capture_stats["packets_received"]
            dropped = capture_stats["packets_dropped"]
            maximum_depth = capture_stats["maximum_queue_depth"]

            ml_submitted = timing_stats["ml_queue_submitted"]
            ml_completed = timing_stats["ml_queue_completed"]
            ml_errors = timing_stats["ml_worker_errors"]
            ml_maximum_depth = timing_stats["ml_queue_maximum_depth"]

        application_drop_percentage = (
            (dropped / received) * 100
            if received > 0
            else 0.0
        )

        print(f"Packets received by callback : {received}")
        print(f"Packets processed             : {packets_processed}")
        print(f"Packets dropped by queue      : {dropped}")

        print(
            "Application drop percentage   : "
            f"{application_drop_percentage:.2f}%"
        )

        print(f"Maximum queue depth           : {maximum_depth}")
        print(f"Queue capacity                : {packet_queue.maxsize}")
        print(f"Packets remaining in queue    : {packet_queue.qsize()}")

        # -----------------------------------------------------
        # Background ML queue statistics
        # -----------------------------------------------------

        print("\n========== BACKGROUND ML STATISTICS ==========")

        print(f"ML windows submitted          : {ml_submitted}")
        print(f"ML windows processed          : {ml_completed}")
        print(f"ML worker errors              : {ml_errors}")
        print(f"ML queue maximum depth        : {ml_maximum_depth}")
        print(f"ML queue capacity             : {ml_queue.maxsize}")
        print(f"ML queue remaining            : {ml_queue.qsize()}")

        # -----------------------------------------------------
        # Per-source mitigation statistics
        # -----------------------------------------------------

        print("\n========== SOURCE TRACKING STATISTICS ==========")

        print(
            "Unique sources tracked        : "
            f"{source_tracker.get_source_count()}"
        )

        print(
            "Mitigation state changes      : "
            f"{mitigation_state_changes}"
        )

        print(
            "Unique WOULD_BLOCK proposals  : "
            f"{len(proposed_block_sources)}"
        )

        print("Mitigation mode               : DRY-RUN")
        print("Actual firewall blocks        : 0")

        # -----------------------------------------------------
        # Processing timings
        # -----------------------------------------------------

        print("\n========== PROCESSING TIMINGS ==========")

        with stats_lock:
            packet_seconds = timing_stats["packet_processing_seconds"]
            packet_samples = timing_stats["packet_processing_samples"]

            queue_delay_seconds = timing_stats["queue_delay_seconds"]
            queue_delay_samples = timing_stats["queue_delay_samples"]
            queue_delay_max_seconds = timing_stats["queue_delay_max_seconds"]
            queue_delay_over_one_second = timing_stats["queue_delay_over_one_second"]

            database_seconds = timing_stats["database_write_seconds"]
            database_writes = timing_stats["database_writes"]

            ml_seconds = timing_stats["ml_inference_seconds"]
            ml_windows_count = timing_stats["ml_inference_windows"]

            ml_prediction_writes = timing_stats["ml_prediction_writes"]

        average_packet_processing_ms = (
            packet_seconds / packet_samples * 1000
            if packet_samples > 0
            else 0.0
        )

        average_queue_delay_ms = (
            queue_delay_seconds / queue_delay_samples * 1000
            if queue_delay_samples > 0
            else 0.0
        )

        average_database_write_ms = (
            database_seconds / database_writes * 1000
            if database_writes > 0
            else 0.0
        )

        average_ml_inference_ms = (
            ml_seconds / ml_windows_count * 1000
            if ml_windows_count > 0
            else 0.0
        )

        print(
            "Average packet queue delay    : "
            f"{average_queue_delay_ms:.4f} ms"
        )

        print(
            "Maximum packet queue delay    : "
            f"{queue_delay_max_seconds * 1000:.4f} ms"
        )

        print(
            "Packets delayed over 1 second : "
            f"{queue_delay_over_one_second}"
        )

        print(
            "Queue-delay samples            : "
            f"{queue_delay_samples}"
        )

        print(
            "Average packet processing time: "
            f"{average_packet_processing_ms:.4f} ms"
        )

        print(
            "Average database write time   : "
            f"{average_database_write_ms:.4f} ms"
        )

        print(
            "Average ML inference time     : "
            f"{average_ml_inference_ms:.4f} ms"
        )

        print(
            "ML inference windows          : "
            f"{ml_windows_count}"
        )

        print(
            "ML prediction records saved   : "
            f"{ml_prediction_writes}"
        )

        # -----------------------------------------------------
        # ML extractor statistics
        # -----------------------------------------------------

        print("\n========== ML EXTRACTOR STATISTICS ==========")
        print(ml_extractor.get_statistics())

        # -----------------------------------------------------
        # Close the main-thread database connection
        # -----------------------------------------------------

        database.close()

        print("\nDatabase connection closed.")
        print("Live collection stopped.")


if __name__ == "__main__":
    main()