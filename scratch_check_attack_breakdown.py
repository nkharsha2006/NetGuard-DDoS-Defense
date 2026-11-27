import pandas as pd

df = pd.read_csv("data/processed/combined_window_experiment.csv")
low_pkt_attack = df[(df["label"] == "ATTACK") & (df["total_fwd_packets_sum"] <= 10)]

print("Low-packet attack windows (total_fwd_packets_sum <= 10):", len(low_pkt_attack))
print("Flow count distribution in low-packet attack windows:")
print(low_pkt_attack["flow_count"].value_counts().head(10))

print("\nBreakdown of benign vs attack flow count in these windows:")
print("Windows where attack_flow_count == 1 and benign_flow_count == 0:", len(low_pkt_attack[(low_pkt_attack["attack_flow_count"] == 1) & (low_pkt_attack["benign_flow_count"] == 0)]))
print("Windows where attack_flow_count == 2 and benign_flow_count == 0:", len(low_pkt_attack[(low_pkt_attack["attack_flow_count"] == 2) & (low_pkt_attack["benign_flow_count"] == 0)]))
print("Windows where attack_flow_count > 0 and benign_flow_count > 0:", len(low_pkt_attack[(low_pkt_attack["attack_flow_count"] > 0) & (low_pkt_attack["benign_flow_count"] > 0)]))
