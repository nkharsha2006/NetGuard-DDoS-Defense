
from pathlib import Path
import pandas as pd

RAW_DIR = Path("data/raw")
PROCESSED_DIR = Path("data/processed")
OUTPUT_FILE = PROCESSED_DIR / "ddos_balanced_dataset.csv"

BENIGN_TARGET = 30_000
ATTACK_TARGET = 30_000
CHUNK_SIZE = 100_000
RANDOM_SEED = 42

# Columns selected for the initial flow-based ML experiment.
FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Packet Length Mean",
    "Packet Length Std",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "Flow IAT Mean",
    "Down/Up Ratio",
]

PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

csv_files = sorted(RAW_DIR.rglob("*.csv"))

if not csv_files:
    raise SystemExit("No CSV files found inside data/raw/.")

benign_parts = []
attack_parts = []
benign_count = 0
attack_count = 0

print(f"Found {len(csv_files)} CSV files.")

for file_path in csv_files:
    if benign_count >= BENIGN_TARGET and attack_count >= ATTACK_TARGET:
        break

    print(f"\nReading: {file_path.name}")

    try:
        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False,
        ):
            chunk.columns = chunk.columns.str.strip()

            required = FEATURES + ["Label"]
            missing = [col for col in required if col not in chunk.columns]

            if missing:
                print(f"Skipping file; missing columns: {missing}")
                break

            # Keep only the selected features and label.
            chunk = chunk[required].copy()
            chunk["Label"] = chunk["Label"].astype(str).str.strip()

            # Convert feature columns to numeric values.
            for col in FEATURES:
                chunk[col] = pd.to_numeric(chunk[col], errors="coerce")

            # Replace infinite values and remove invalid feature rows.
            chunk[FEATURES] = chunk[FEATURES].replace(
                [float("inf"), float("-inf")], float("nan")
            )
            chunk = chunk.dropna(subset=FEATURES)

            # Initial binary classification: BENIGN vs attack.
            benign = chunk[chunk["Label"].str.upper() == "BENIGN"]
            attacks = chunk[chunk["Label"].str.upper() != "BENIGN"]

            # Select benign rows until the target is reached.
            remaining_benign = BENIGN_TARGET - benign_count
            if remaining_benign > 0 and not benign.empty:
                take = benign.head(remaining_benign)
                benign_parts.append(take)
                benign_count += len(take)

            # Select attack rows until the target is reached.
            remaining_attack = ATTACK_TARGET - attack_count
            if remaining_attack > 0 and not attacks.empty:
                take = attacks.head(remaining_attack)
                attack_parts.append(take)
                attack_count += len(take)

            print(
                f"Collected benign: {benign_count:,}/{BENIGN_TARGET:,} | "
                f"attack: {attack_count:,}/{ATTACK_TARGET:,}"
            )

            if benign_count >= BENIGN_TARGET and attack_count >= ATTACK_TARGET:
                break

    except Exception as error:
        print(f"Could not process {file_path.name}: {error}")

if benign_count < BENIGN_TARGET or attack_count < ATTACK_TARGET:
    raise SystemExit(
        f"Not enough valid rows. Benign={benign_count:,}, "
        f"attack={attack_count:,}. Output not saved."
    )

dataset = pd.concat(benign_parts + attack_parts, ignore_index=True)

# Map labels to binary classes.
dataset["Label"] = dataset["Label"].str.upper().apply(
    lambda label: "BENIGN" if label == "BENIGN" else "ATTACK"
)

# Shuffle rows deterministically.
dataset = dataset.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
dataset.to_csv(OUTPUT_FILE, index=False)

print("\nDataset created successfully!")
print(f"Saved to: {OUTPUT_FILE}")
print(f"Total rows: {len(dataset):,}")
print("\nLabel counts:")
print(dataset["Label"].value_counts())
print(f"\nFeature columns: {len(FEATURES)}")
