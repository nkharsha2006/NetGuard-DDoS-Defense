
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

DATA_FILE = Path("data/processed/ddos_cleaned_experiment.csv")
MODEL_FILE = Path("models/random_forest_cleaned.joblib")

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

df = pd.read_csv(DATA_FILE)
df.columns = df.columns.str.strip()

X = df[FEATURES].apply(pd.to_numeric, errors="coerce")
X = X.replace([float("inf"), float("-inf")], float("nan"))
y = df["Label"].astype(str).str.strip().str.upper()

# Remove features that are entirely missing, if any.
usable_features = X.columns[X.notna().any()].tolist()
X = X[usable_features]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1,
    )),
])

print("Training on cleaned experimental dataset...")
model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nAccuracy:", round(accuracy_score(y_test, predictions), 4))
print("\nClassification report:")
print(classification_report(y_test, predictions, zero_division=0))

print("Confusion matrix (rows=true, columns=predicted):")
print(confusion_matrix(y_test, predictions, labels=["BENIGN", "ATTACK"]))

MODEL_FILE.parent.mkdir(parents=True, exist_ok=True)
joblib.dump(
    {"model": model, "features": usable_features},
    MODEL_FILE,
)

print(f"\nSaved model to: {MODEL_FILE}")
print("Feature count:", len(usable_features))
