import os
import numpy as np
import joblib

from .train import FEATURES, MODEL_DIR, train_and_save

_scaler = None
_iso_forest = None
_rf = None


def _paths():
    return {
        "scaler": os.path.join(MODEL_DIR, "scaler.joblib"),
        "iso": os.path.join(MODEL_DIR, "isolation_forest.joblib"),
        "rf": os.path.join(MODEL_DIR, "random_forest.joblib"),
    }


def load_models():
    """Load models from disk, training them on first run if missing."""
    global _scaler, _iso_forest, _rf
    p = _paths()
    if not all(os.path.exists(v) for v in p.values()):
        train_and_save()
    _scaler = joblib.load(p["scaler"])
    _iso_forest = joblib.load(p["iso"])
    _rf = joblib.load(p["rf"])


def _vectorize(features: dict) -> np.ndarray:
    return np.array([[features.get(f, 0) for f in FEATURES]])


def analyze_event(features: dict) -> dict:
    """
    features: dict with keys login_attempts, request_frequency, payload_size,
              session_duration, failed_ratio
    Returns anomaly score/status from Isolation Forest and a classification
    + confidence from Random Forest.
    """
    if _scaler is None or _iso_forest is None or _rf is None:
        load_models()

    X = _vectorize(features)
    X_scaled = _scaler.transform(X)

    # Isolation Forest: decision_function > 0 means "normal", < 0 means "anomalous".
    # We invert + normalize it into a 0-1 "anomaly score" that's easy for a UI to show.
    raw_score = _iso_forest.decision_function(X_scaled)[0]
    anomaly_score = float(np.clip(0.5 - raw_score, 0, 1))
    is_anomaly = bool(_iso_forest.predict(X_scaled)[0] == -1)

    # Random Forest: predicted class + confidence (probability of the winning class)
    proba = _rf.predict_proba(X)[0]
    classes = _rf.classes_
    top_idx = int(np.argmax(proba))
    predicted_class = str(classes[top_idx])
    confidence = float(proba[top_idx])

    risk_score = int(round(max(anomaly_score, confidence if predicted_class != "Normal" else 0) * 100))
    if predicted_class == "Normal" and not is_anomaly:
        status = "Normal"
    elif risk_score >= 80:
        status = "Critical"
    elif risk_score >= 60:
        status = "Suspicious"
    else:
        status = "Low Risk"

    return {
        "anomaly_score": round(anomaly_score, 3),
        "is_anomaly": is_anomaly,
        "predicted_class": predicted_class,
        "confidence": round(confidence * 100, 1),
        "risk_score": risk_score,
        "status": status,
        "class_probabilities": {str(c): round(float(p) * 100, 1) for c, p in zip(classes, proba)},
    }
