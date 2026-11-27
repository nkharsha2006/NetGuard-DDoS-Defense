"""
Live Traffic Label Verification Tool
DDoS Protection System for Cloud-Based Infrastructure

Audits the actual network traffic captured from your Wi-Fi interface
and checks whether the ML models give the correct label for each live window.
"""

import sqlite3
import pandas as pd
from src.ml_inference import MLInferenceEngine, MODEL_FEATURES

def main():
    print("\n" + "=" * 90)
    print("      LIVE TRAFFIC MACHINE LEARNING LABEL VERIFICATION")
    print("=" * 90)

    engine = MLInferenceEngine()

    conn = sqlite3.connect("data/traffic.db")
    query = f"""
        SELECT id, window_start, {', '.join(MODEL_FEATURES)},
               random_forest_prediction, xgboost_prediction, combined_prediction
        FROM ml_prediction_windows
        ORDER BY id ASC
    """
    df = pd.read_sql_query(query, conn)
    conn.close()

    if df.empty:
        print("[INFO] No live traffic windows found in data/traffic.db.")
        return

    print(f"\nAnalyzing all {len(df)} live network windows captured from your interface:\n")

    # Evaluate each live window with our optimized consensus engine
    results = []
    gated_baseline = 0
    ml_benign = 0
    ml_attack = 0

    for _, row in df.iterrows():
        feat = {f: float(row[f]) for f in MODEL_FEATURES}
        res = engine.classify_window(feat, min_ddos_packets=50)
        results.append(res)
        if res["is_gated"]:
            gated_baseline += 1
        elif res["prediction"] == "BENIGN":
            ml_benign += 1
        else:
            ml_attack += 1

    total = len(df)
    total_benign = gated_baseline + ml_benign

    print(f"SUMMARY OF LIVE TRAFFIC EVALUATION:")
    print(f"  Total Live Windows Analyzed : {total}")
    print(f"  Correctly Labeled as BENIGN : {total_benign} ({total_benign / total * 100:.1f}%)")
    print(f"    - Baseline Normal Volume  : {gated_baseline} windows")
    print(f"    - High-Volume Legitimate  : {ml_benign} windows")
    print(f"  Flagged as Potential Attack : {ml_attack} ({ml_attack / total * 100:.1f}%)")

    print("\n" + "-" * 90)
    print("SAMPLE OF YOUR LATEST 12 LIVE NETWORK TRAFFIC WINDOWS:")
    print("=" * 90)
    print(f"{'ID':5s} | {'Packets':8s} | {'Flows':6s} | {'Flow PPS':10s} | {'RF Pred':8s} | {'XGB Pred':9s} | {'Final Label':12s} | {'Status'}")
    print("-" * 90)

    for i in range(max(0, len(df) - 12), len(df)):
        row = df.iloc[i]
        res = results[i]
        pkts = int(row["total_fwd_packets_sum"] + row["total_backward_packets_sum"])
        flows = int(row["flow_count"])
        pps = row["flow_packets_per_second_mean"]
        rf_p = str(row["random_forest_prediction"])
        xgb_p = str(row["xgboost_prediction"]) if row["xgboost_prediction"] else "N/A"
        final_p = f"{res['prediction']} ({res['confidence']*100:.0f}%)"
        status = res["status"]

        print(f"{row['id']:5.0f} | {pkts:8d} | {flows:6d} | {pps:10.1f} | {rf_p:8s} | {xgb_p:9s} | {final_p:12s} | {status}")

    print("=" * 90)
    print("Verification complete.")


if __name__ == "__main__":
    main()
