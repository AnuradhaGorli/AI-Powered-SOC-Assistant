"""
Trains the two ML models used by the SOC assistant:

1. Isolation Forest  -> unsupervised anomaly detection over event features
2. Random Forest      -> supervised classification of known attack types

Run directly to (re)train and save both models to app/models_store/:
    python -m app.ml.train
"""
import os
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib

FEATURES = ["login_attempts", "request_frequency", "payload_size", "session_duration", "failed_ratio"]
ATTACK_TYPES = ["Normal", "Brute Force", "SQL Injection", "XSS", "DDoS", "Port Scan", "Phishing"]

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models_store")
os.makedirs(MODEL_DIR, exist_ok=True)


def _make_row(attack_type: str, rng: np.random.Generator) -> dict:
    """Generate one synthetic feature row with a distribution shaped by attack_type."""
    if attack_type == "Normal":
        return dict(
            login_attempts=rng.integers(1, 3),
            request_frequency=rng.integers(1, 20),
            payload_size=rng.integers(100, 800),
            session_duration=rng.integers(30, 600),
            failed_ratio=round(rng.uniform(0, 0.1), 3),
        )
    if attack_type == "Brute Force":
        return dict(
            login_attempts=rng.integers(20, 80),
            request_frequency=rng.integers(30, 100),
            payload_size=rng.integers(50, 300),
            session_duration=rng.integers(60, 300),
            failed_ratio=round(rng.uniform(0.7, 1.0), 3),
        )
    if attack_type == "SQL Injection":
        return dict(
            login_attempts=rng.integers(1, 5),
            request_frequency=rng.integers(5, 40),
            payload_size=rng.integers(800, 3000),
            session_duration=rng.integers(10, 120),
            failed_ratio=round(rng.uniform(0.1, 0.4), 3),
        )
    if attack_type == "XSS":
        return dict(
            login_attempts=rng.integers(1, 4),
            request_frequency=rng.integers(3, 25),
            payload_size=rng.integers(500, 2000),
            session_duration=rng.integers(10, 150),
            failed_ratio=round(rng.uniform(0.0, 0.3), 3),
        )
    if attack_type == "DDoS":
        return dict(
            login_attempts=rng.integers(0, 2),
            request_frequency=rng.integers(200, 1000),
            payload_size=rng.integers(20, 200),
            session_duration=rng.integers(1, 30),
            failed_ratio=round(rng.uniform(0.0, 0.2), 3),
        )
    if attack_type == "Port Scan":
        return dict(
            login_attempts=rng.integers(0, 2),
            request_frequency=rng.integers(100, 400),
            payload_size=rng.integers(10, 100),
            session_duration=rng.integers(1, 15),
            failed_ratio=round(rng.uniform(0.0, 0.1), 3),
        )
    if attack_type == "Phishing":
        return dict(
            login_attempts=rng.integers(1, 6),
            request_frequency=rng.integers(1, 15),
            payload_size=rng.integers(300, 1200),
            session_duration=rng.integers(60, 400),
            failed_ratio=round(rng.uniform(0.2, 0.6), 3),
        )
    raise ValueError(attack_type)


def build_dataset(n_per_class: int = 300, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    for attack_type in ATTACK_TYPES:
        for _ in range(n_per_class):
            row = _make_row(attack_type, rng)
            row["label"] = attack_type
            row["is_anomaly"] = 0 if attack_type == "Normal" else 1
            rows.append(row)
    return pd.DataFrame(rows)


def train_and_save():
    df = build_dataset()
    X = df[FEATURES].values

    # --- Isolation Forest: unsupervised, trained mostly on normal-looking traffic ---
    scaler = StandardScaler().fit(X)
    X_scaled = scaler.transform(X)
    iso_forest = IsolationForest(
        n_estimators=200, contamination=0.15, random_state=42
    ).fit(X_scaled)

    # --- Random Forest: supervised attack-type classifier ---
    y = df["label"].values
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    rf = RandomForestClassifier(n_estimators=300, max_depth=10, random_state=42)
    rf.fit(X_train, y_train)
    test_accuracy = rf.score(X_test, y_test)

    joblib.dump(scaler, os.path.join(MODEL_DIR, "scaler.joblib"))
    joblib.dump(iso_forest, os.path.join(MODEL_DIR, "isolation_forest.joblib"))
    joblib.dump(rf, os.path.join(MODEL_DIR, "random_forest.joblib"))

    print(f"Trained on {len(df)} synthetic samples across {len(ATTACK_TYPES)} classes.")
    print(f"Random Forest test accuracy: {test_accuracy:.3f}")
    print(f"Models saved to: {os.path.abspath(MODEL_DIR)}")


if __name__ == "__main__":
    train_and_save()
