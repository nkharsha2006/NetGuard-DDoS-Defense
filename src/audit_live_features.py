
import argparse
import json
import queue
import time

from scapy.all import AsyncSniffer

from src.live_flow_extractor import LiveFlowExtractor


def main():
    parser = argparse.ArgumentParser(
        description="Audit live ML feature extraction"
    )

    parser.add_argument("--interface", required=True)
    parser.add_argument("--window", type=float, default=1.0)

    args = parser.parse_args()

    if args.window <= 0:
        parser.error("--window must be greater than zero")

    packet_queue = queue.Queue(maxsize=10000)
    dropped = 0

    def packet_callback(packet):
        nonlocal dropped

        try:
            packet_queue.put_nowait(packet)
        except queue.Full:
            dropped += 1

    extractor = LiveFlowExtractor(
        window_seconds=args.window
    )

    sniffer = AsyncSniffer(
        iface=args.interface,
        prn=packet_callback,
        store=False,
    )

    def display_windows(windows):
        for features in windows:
            print("\n========== LIVE ML FEATURE WINDOW ==========")
            print(json.dumps(features, indent=4))
            print("============================================")

    try:
        print("Starting live feature audit...")
        print("Generate ordinary browsing traffic.")
        print("Run for approximately 60 seconds.")
        print("Press Ctrl+C to stop.")

        sniffer.start()

        while True:
            try:
                packet = packet_queue.get(timeout=0.1)
                windows = extractor.add_packet(packet)
                display_windows(windows)

            except queue.Empty:
                pass

            windows = extractor.flush(time.time())
            display_windows(windows)

    except KeyboardInterrupt:
        print("\nStopping feature audit...")

    finally:
        if sniffer.running:
            sniffer.stop()

        while True:
            try:
                packet = packet_queue.get_nowait()
            except queue.Empty:
                break

            display_windows(extractor.add_packet(packet))

        display_windows(extractor.close())

        print("\n========== AUDIT STATISTICS ==========")
        print(json.dumps(extractor.get_statistics(), indent=4))
        print("Application queue drops:", dropped)


if __name__ == "__main__":
    main()

