import pandas as pd

df = pd.read_csv("data/processed/combined_window_experiment.csv")

features = [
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

print("CLASS DISTRIBUTION")
print(df["label"].value_counts())

for label in ["BENIGN", "ATTACK"]:
    subset = df[df["label"] == label]

    print("\n" + "=" * 55)
    print("CLASS:", label)
    print("RECORDS:", len(subset))

    print("\nMEDIAN:")
    print(subset[features].median())

    print("\nPERCENTILES:")
    print(subset[features].quantile([0.25, 0.50, 0.75]).T)

    print("\nMINIMUM AND MAXIMUM:")
    print(subset[features].agg(["min", "max"]).T)

print("\nANALYSIS COMPLETED")
