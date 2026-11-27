import pandas as pd

path = "data/cicflowmeter_test/output/normal_browsing.pcap_Flow.csv"
df = pd.read_csv(path)

print("========== ACTUAL CSV COLUMNS ==========")
for column in df.columns:
    print(repr(column))

print("\n========== RECORDS AROUND 06:41:38 ==========")

df["timestamp"] = pd.to_datetime(
    df["Timestamp"], dayfirst=True, errors="coerce"
)

target = pd.Timestamp("2026-11-01 06:41:38")

nearby = df[
    (df["timestamp"] >= target - pd.Timedelta(seconds=1)) &
    (df["timestamp"] < target + pd.Timedelta(seconds=2))
]

print(nearby.to_string(index=False))
