from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from backend.detectors.admin_baseline import identify_admin_ips
from backend.ml.features import FEATURE_NAMES, extract_ip_features

ARTIFACT_PATH = Path(__file__).resolve().parent / "artifacts" / "isolation_forest.joblib"


def generate_synthetic_baseline(n_benign: int = 800, seed: int = 42) -> np.ndarray:
    """
    Generate realistic benign SSH/auth behavioral profiles per IP session for
    unsupervised IsolationForest training (normal engineer logins, occasional typo).
    """
    rng = np.random.default_rng(seed)

    total_events = rng.integers(1, 7, size=n_benign).astype(float)
    failed_logins = rng.choice([0.0, 0.0, 0.0, 0.0, 1.0, 2.0], size=n_benign)
    failed_logins = np.minimum(failed_logins, total_events)
    successful_logins = np.maximum(0.0, total_events - failed_logins)
    successful_logins = np.minimum(successful_logins, rng.integers(1, 5, size=n_benign))
    auth_total = np.maximum(failed_logins + successful_logins, 1.0)
    failure_ratio = failed_logins / auth_total
    distinct_users = np.where(rng.random(n_benign) < 0.9, 1.0, 2.0)
    invalid_user_events = np.zeros(n_benign)
    preauth_disconnects = rng.choice([0.0, 0.0, 0.0, 0.0, 1.0], size=n_benign)
    web_payload_hits = np.zeros(n_benign)
    requests_per_minute = rng.uniform(0.1, 3.0, size=n_benign)
    targeted_root = rng.choice([0.0, 1.0], size=n_benign, p=[0.92, 0.08])
    off_hours_ratio = np.clip(rng.normal(0.1, 0.15, size=n_benign), 0.0, 0.6)

    return np.column_stack([
        total_events,
        failed_logins,
        successful_logins,
        failure_ratio,
        distinct_users,
        invalid_user_events,
        preauth_disconnects,
        web_payload_hits,
        requests_per_minute,
        targeted_root,
        off_hours_ratio,
    ])


def train_and_save_model(artifact_path: Path = ARTIFACT_PATH, seed: int = 42) -> Dict:
    """
    Fit StandardScaler + IsolationForest on benign baseline data ONLY.
    Calibrates the anomaly threshold strictly from the training score distribution
    (2nd percentile) to avoid magic numbers and evaluation leakage.
    """
    X_train = generate_synthetic_baseline(n_benign=800, seed=seed)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_train)

    model = IsolationForest(
        n_estimators=200,
        contamination=0.02,
        random_state=seed,
    )
    model.fit(X_scaled)

    train_scores = model.decision_function(X_scaled)
    score_threshold = float(np.percentile(train_scores, 2))
    score_median = float(np.median(train_scores))

    bundle = {
        "scaler": scaler,
        "model": model,
        "feature_names": FEATURE_NAMES,
        "train_means": scaler.mean_,
        "train_stds": np.where(scaler.scale_ == 0, 1.0, scaler.scale_),
        "score_threshold": score_threshold,
        "score_median": score_median,
    }
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, artifact_path)
    global _MODEL_CACHE
    _MODEL_CACHE = bundle
    return bundle


_MODEL_CACHE = None


def load_model(artifact_path: Path = ARTIFACT_PATH) -> Dict:
    global _MODEL_CACHE
    if _MODEL_CACHE is None or "score_threshold" not in _MODEL_CACHE:
        if artifact_path.exists():
            loaded = joblib.load(artifact_path)
            if "score_threshold" in loaded:
                _MODEL_CACHE = loaded
            else:
                _MODEL_CACHE = train_and_save_model(artifact_path)
        else:
            _MODEL_CACHE = train_and_save_model(artifact_path)
    return _MODEL_CACHE


def _explain_deviation(row: np.ndarray, means: np.ndarray, stds: np.ndarray) -> List[str]:
    """Return top 3 behavioral features compared plainly against the benign baseline mean."""
    z_scores = (row - means) / stds
    ranked = sorted(
        [(FEATURE_NAMES[i], float(z_scores[i]), float(row[i]), float(means[i])) for i in range(len(FEATURE_NAMES))],
        key=lambda item: item[1],
        reverse=True,
    )
    explanations = []
    for name, z, val, baseline in ranked[:3]:
        if z >= 1.5 and val > baseline:
            label = name.replace("_", " ")
            explanations.append(f"{label}={val:.1f} (baseline ~{baseline:.1f})")
    return explanations


def score_feature_matrix(X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """
    Score a feature matrix using the calibrated training score distribution.
    Returns `(is_anomaly_bool_array, anomaly_score_0_to_100)`.
    Higher score = more anomalous; threshold maps to ~55/100.
    """
    bundle = load_model()
    X_scaled = bundle["scaler"].transform(X)
    raw_scores = bundle["model"].decision_function(X_scaled)

    threshold = bundle["score_threshold"]
    median = bundle["score_median"]
    spread = max(median - threshold, 1e-6)

    # Map median benign -> 15, calibrated threshold -> 55, deeper outliers -> 95-100
    normalized = np.clip(15.0 + (median - raw_scores) / spread * 40.0, 0.0, 100.0)
    is_anomaly = raw_scores < threshold
    return is_anomaly, normalized


def detect_anomalies_ml(events: List[dict]) -> List[dict]:
    """
    Run unsupervised IsolationForest behavioral anomaly detection per source IP.
    Returns ThreatFinding-compatible dicts explaining the top deviating features.
    """
    ips, X, feature_dicts = extract_ip_features(events)
    if len(ips) == 0:
        return []

    admin_ips = identify_admin_ips(events)
    bundle = load_model()
    is_anomaly, scores = score_feature_matrix(X)
    threats: List[dict] = []

    for idx, ip in enumerate(ips):
        if ip in admin_ips:
            continue
        score = float(scores[idx])
        if not bool(is_anomaly[idx]):
            continue

        reasons = _explain_deviation(X[idx], bundle["train_means"], bundle["train_stds"])
        reason_text = ", ".join(reasons) if reasons else "unusual combination of authentication features"
        feats = feature_dicts[idx]

        ip_events = [e for e in events if e.get("ip") == ip]
        first_ts = ip_events[0].get("timestamp", "Unknown") if ip_events else "Unknown"
        sample_users = sorted({e["user"] for e in ip_events if e.get("user")})

        threats.append({
            "threat": "Anomalous IP Behavior",
            "ip": ip,
            "user": sample_users[0] if len(sample_users) == 1 else None,
            "users": sample_users,
            "failed_attempts": int(feats["failed_logins"]) if feats["failed_logins"] > 0 else None,
            "timestamp": first_ts,
            "confidence": "high" if score >= 75 else "medium",
            "detection_source": "ml_isolation_forest",
            "anomaly_score": round(score, 1),
            "details": (
                f"IsolationForest flagged {ip} as anomalous (score {score:.1f}/100). "
                f"Top deviations vs benign baseline: {reason_text}."
            ),
            "evidence": [e.get("raw_line", e.get("message", "")) for e in ip_events[:4]],
        })

    return threats
