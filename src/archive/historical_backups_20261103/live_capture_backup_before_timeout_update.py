
import argparse
import queue
import sys
import time
from pathlib import Path

from scapy.all import AsyncSniffer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from feature_extractor import FeatureExtractor
from src.live_flow_extractor import LiveFlowExtractor
from database import TrafficDatabase
from detection import ThresholdDetector
from ml_inference import MLInferenceEngine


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
        description="Live DDoS detection using threshold rules and ML"
    )

    parser.add_argument("--interface", required=True)
    parser.add_argument("--window", type=float, default=1.0)

    args = parser.parse_args()

    if args.window <= 0:
        parser.error("--window must be greater than zero")

    packet_queue = queue.Queue(maxsize=10000)
    dropped_packets = 0

    def packet_callback(packet):
        nonlocal dropped_packets

        try:
            packet_queue.put_nowait(packet)
        except queue.Full:
            dropped_packets += 1

    # Threshold-based components.
    threshold_extractor = FeatureExtractor(
        window_seconds=args.window
    )

    threshold_detector = ThresholdDetector()

    database = TrafficDatabase(
        ROOT / "data" / "traffic.db"
    )

    # ML-based components.
    ml_extractor = LiveFlowExtractor(
        window_seconds=args.window
    )

    ml_engine = MLInferenceEngine()

    sniffer = AsyncSniffer(
        iface=args.interface,
        prn=packet_callback,
        store=False,
    )

    def save_threshold_window(features, description):
        if not features or features.get("packet_count", 0) == 0:
            return

        record_id = database.insert_features(features)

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

    def save_ml_windows(windows, description):
        for features in windows:

            print("\n==========================================")
            print(f"[ML] {description}")
            print(f"Window       : {features.get('window_start')}")
            print(f"Flow count   : {features.get('flow_count')}")
            print("------------------------------------------")
            print("LIVE ML FEATURE VALUES")
            print("------------------------------------------")

            # Display the exact ten values passed to the models.
            for feature_name in ML_MODEL_FEATURES:
                print(
                    f"{feature_name:40s}: "
                    f"{features.get(feature_name, 'MISSING')}"
                )

            print("------------------------------------------")

            try:
                results = ml_engine.predict(features)

                for model_name, result in results.items():

                    print(
                        f"[{model_name}] "
                        f"Prediction: {result['prediction']} | "
                        f"Status: {result['status']}"
                    )

                predictions = [
                    result["prediction"]
                    for result in results.values()
                ]

                if all(p == "ATTACK" for p in predictions):
                    print(
                        "[ML ALERT] Both models classify "
                        "this window as ATTACK."
                    )

                elif all(p == "BENIGN" for p in predictions):
                    print(
                        "[ML STATUS] Both models classify "
                        "this window as BENIGN."
                    )

                else:
                    print(
                        "[ML WARNING] Models disagree. "
                        "Further investigation is required."
                    )

            except Exception as error:
                print(f"[ML ERROR] Prediction failed: {error}")

            print("==========================================")

    try:
        print("\n==========================================")
        print("     LIVE DDOS DETECTION SYSTEM")
        print("==========================================")

        print(f"Interface: {args.interface}")
        print(f"Window duration: {args.window} seconds")
        print("Threshold detection: ENABLED")
        print("Random Forest: ENABLED")
        print("SVC: ENABLED")
        print("ML feature diagnostics: ENABLED")
        print("\nPress Ctrl+C to stop capture.\n")

        sniffer.start()

        while True:

            try:
                packet = packet_queue.get(timeout=0.1)

                # Threshold feature extraction.
                threshold_features = (
                    threshold_extractor.add_packet(packet)
                )

                if threshold_features:
                    save_threshold_window(
                        threshold_features,
                        "Window complete",
                    )

                # ML feature extraction.
                ml_windows = ml_extractor.add_packet(packet)

                if ml_windows:
                    save_ml_windows(
                        ml_windows,
                        "ML window complete",
                    )

            except queue.Empty:
                pass

            # Flush threshold extractor when its window expires.
            threshold_features = (
                threshold_extractor.flush_if_due(time.time())
            )

            if threshold_features:
                save_threshold_window(
                    threshold_features,
                    "Timed window",
                )

            # Expire ML flows and emit ready ML windows.
            ml_windows = ml_extractor.flush(time.time())

            if ml_windows:
                save_ml_windows(
                    ml_windows,
                    "Timed ML window",
                )

    except KeyboardInterrupt:
        print("\nStopping packet capture...")

    finally:

        if sniffer.running:
            sniffer.stop()

        # Process packets remaining in the application queue.
        while True:

            try:
                packet = packet_queue.get_nowait()

            except queue.Empty:
                break

            threshold_features = (
                threshold_extractor.add_packet(packet)
            )

            if threshold_features:
                save_threshold_window(
                    threshold_features,
                    "Final queued window",
                )

            ml_windows = ml_extractor.add_packet(packet)

            if ml_windows:
                save_ml_windows(
                    ml_windows,
                    "Final queued ML window",
                )

        # Save the remaining threshold window.
        remaining_features = threshold_extractor.get_features()

        if remaining_features:
            save_threshold_window(
                remaining_features,
                "Final partial window",
            )

        # Finalize active ML flows and emit remaining windows.
        remaining_ml_windows = ml_extractor.close()

        if remaining_ml_windows:
            save_ml_windows(
                remaining_ml_windows,
                "Final ML window",
            )

        print("\n========== CAPTURE STATISTICS ==========")

        print(
            "Packets dropped by application queue:",
            dropped_packets,
        )

        print(
            "ML extractor statistics:",
            ml_extractor.get_statistics(),
        )

        database.close()

        print("\nDatabase connection closed.")
        print("Live collection stopped.")


if __name__ == "__main__":
    main()
