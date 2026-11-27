
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

DATA_FILE = Path("data/processed/ddos_balanced_dataset.csv")
MODEL_DIR = Path("models")
MODEL_FILE = MODEL_DIR / "random_forest_baseline.joblib"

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

if not DATA_FILE.exists():
    raise SystemExit(f"Dataset not found: {DATA_FILE}")

df = pd.read_csv(DATA_FILE)
df.columns = df.columns.str.strip()

required = FEATURES + ["Label"]
missing = [column for column in required if column not in df.columns]

if missing:
    raise SystemExit(f"Missing columns: {missing}")

X = df[FEATURES].apply(pd.to_numeric, errors="coerce")
X = X.replace([float("inf"), float("-inf")], float("nan"))
y = df["Label"].astype(str).str.strip().str.upper()

valid_labels = {"BENIGN", "ATTACK"}
if not set(y.unique()).issubset(valid_labels):
    raise SystemExit(f"Unexpected labels: {y.unique()}")

if y.nunique() != 2:
    raise SystemExit("The dataset must contain both BENIGN and ATTACK.")

# Hold out test data that the model will not train on.
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)

pipeline = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1,
    )),
])

print("Training Random Forest...")
pipeline.fit(X_train, y_train)

predictions = pipeline.predict(X_test)

print("\nAccuracy:", round(accuracy_score(y_test, predictions), 4))
print("\nClassification report:")
print(classification_report(y_test, predictions, zero_division=0))

print("Confusion matrix (rows=true, columns=predicted):")
print(confusion_matrix(y_test, predictions, labels=["BENIGN", "ATTACK"]))

MODEL_DIR.mkdir(parents=True, exist_ok=True)
joblib.dump({"model": pipeline, "features": FEATURES}, MODEL_FILE)

print(f"\nModel saved to: {MODEL_FILE}")
