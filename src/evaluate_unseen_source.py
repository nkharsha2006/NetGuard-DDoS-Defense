
from pathlib import Path
import pandas as pd
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.pipeline import Pipeline

DATA_FILE = Path("data/processed/source_aware_dataset.csv")
TEST_SOURCE = "UDPLag.csv"
CHUNK_SIZE = 250_000
TRAIN_LIMIT_PER_CLASS = 50_000
TEST_LIMIT_PER_CLASS = 20_000
SEED = 42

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

rng = np.random.default_rng(SEED)
train_parts = {"BENIGN": [], "ATTACK": []}
test_parts = {"BENIGN": [], "ATTACK": []}

train_counts = {"BENIGN": 0, "ATTACK": 0}
test_counts = {"BENIGN": 0, "ATTACK": 0}

for chunk in pd.read_csv(
    DATA_FILE,
    usecols=FEATURES + ["Label", "SourceFile"],
    chunksize=CHUNK_SIZE,
    low_memory=False,
):
    chunk["Label"] = chunk["Label"].astype(str).str.upper()

    for feature in FEATURES:
        chunk[feature] = pd.to_numeric(chunk[feature], errors="coerce")

    chunk[FEATURES] = chunk[FEATURES].replace(
        [np.inf, -np.inf], np.nan
    )

    chunk = chunk.dropna(subset=FEATURES)
    chunk = chunk[chunk["Label"].isin(["BENIGN", "ATTACK"])]

    is_test = chunk["SourceFile"].eq(TEST_SOURCE)

    for label in ["BENIGN", "ATTACK"]:
        # Use all eligible source-file rows up to a capped sample.
        test_group = chunk[is_test & (chunk["Label"] == label)]
        remaining = TEST_LIMIT_PER_CLASS - test_counts[label]

        if remaining > 0 and not test_group.empty:
            take = test_group.sample(
                n=min(remaining, len(test_group)),
                random_state=SEED,
            )
            test_parts[label].append(take)
            test_counts[label] += len(take)

        train_group = chunk[~is_test & (chunk["Label"] == label)]
        remaining = TRAIN_LIMIT_PER_CLASS - train_counts[label]

        if remaining > 0 and not train_group.empty:
            take = train_group.sample(
                n=min(remaining, len(train_group)),
                random_state=SEED,
            )
            train_parts[label].append(take)
            train_counts[label] += len(take)

X_train = pd.concat(
    [part[FEATURES] for label in train_parts for part in train_parts[label]],
    ignore_index=True,
)
y_train = pd.concat(
    [part["Label"] for label in train_parts for part in train_parts[label]],
    ignore_index=True,
)

X_test = pd.concat(
    [part[FEATURES] for label in test_parts for part in test_parts[label]],
    ignore_index=True,
)
y_test = pd.concat(
    [part["Label"] for label in test_parts for part in test_parts[label]],
    ignore_index=True,
)

if y_train.nunique() < 2 or y_test.nunique() < 2:
    raise SystemExit(
        "Both classes are required in train and test. "
        f"Train={y_train.value_counts().to_dict()}, "
        f"Test={y_test.value_counts().to_dict()}"
    )

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=SEED,
        class_weight="balanced",
        n_jobs=-1,
    )),
])

print("Training counts:", y_train.value_counts().to_dict())
print("Testing counts:", y_test.value_counts().to_dict())
print(f"Test source: {TEST_SOURCE}")

model.fit(X_train, y_train)
predictions = model.predict(X_test)

print("\nClassification report:")
print(classification_report(y_test, predictions, zero_division=0))
print("Confusion matrix (rows=true, columns=predicted):")
print(confusion_matrix(y_test, predictions, labels=["BENIGN", "ATTACK"]))
