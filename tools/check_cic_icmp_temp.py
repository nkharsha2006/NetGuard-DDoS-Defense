import pandas as pd

path = "data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv"
df = pd.read_csv(path)

print("========== CIC ICMP RECORDS ==========")

icmp = df[df["Protocol"] == 1]
print("Total ICMP records:", len(icmp))

if len(icmp):
    print(icmp.to_string(index=False))

print("\n========== CIC RECORDS AROUND 06:41:38 ==========")

df["timestamp"] = pd.to_datetime(
    df["Timestamp"], dayfirst=True, errors="coerce"
)

target = pd.Timestamp("2026-11-01 06:41:38")

nearby = df[
    (df["timestamp"] >= target - pd.Timedelta(seconds=1)) &
    (df["timestamp"] < target + pd.Timedelta(seconds=2))
]

columns = [
    "Protocol", "Src IP", "Src Port", "Dst IP",
    "Dst Port", "Flow Duration", "Total Fwd Packets",
    "Total Backward Packets"
]

print(nearby[columns].to_string(index=False))
