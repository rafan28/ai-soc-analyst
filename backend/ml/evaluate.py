"""
Benchmark comparing:
  1. Naive baseline (failed_logins >= 3)
  2. Unsupervised IsolationForest anomaly detector
  3. Hybrid (Rules OR IsolationForest)

Run with:
    python -m backend.ml.evaluate
"""
from typing import Dict, Tuple

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from backend.ml.anomaly_detector import generate_synthetic_baseline, score_feature_matrix, train_and_save_model


def generate_labeled_eval_set(seed: int = 2026) -> Tuple[np.ndarray, np.ndarray]:
    """
    Create a held-out evaluation dataset containing unseen benign sessions and
    4 realistic attack archetypes (brute force, password spraying, stealth scan, web exploit).
    Uses a completely different random seed than training.
    """
    rng = np.random.default_rng(seed)

    X_benign = generate_synthetic_baseline(n_benign=250, seed=seed)
    y_benign = np.zeros(len(X_benign), dtype=int)

    # 1. Brute Force (high failures, single target user, rapid)
    bf = np.column_stack([
        rng.integers(6, 25, 40).astype(float),
        rng.integers(5, 22, 40).astype(float),
        rng.choice([0.0, 1.0], 40, p=[0.7, 0.3]),
        rng.uniform(0.85, 1.0, 40),
        np.ones(40),
        rng.integers(0, 4, 40).astype(float),
        np.zeros(40),
        np.zeros(40),
        rng.uniform(10.0, 60.0, 40),
        rng.choice([0.0, 1.0], 40, p=[0.3, 0.7]),
        rng.uniform(0.2, 1.0, 40),
    ])

    # 2. Password Spraying (many distinct users, moderate failures)
    spray = np.column_stack([
        rng.integers(5, 18, 35).astype(float),
        rng.integers(4, 15, 35).astype(float),
        rng.choice([0.0, 1.0], 35, p=[0.8, 0.2]),
        rng.uniform(0.8, 1.0, 35),
        rng.integers(4, 12, 35).astype(float),
        rng.integers(2, 8, 35).astype(float),
        np.zeros(35),
        np.zeros(35),
        rng.uniform(5.0, 35.0, 35),
        rng.choice([0.0, 1.0], 35, p=[0.5, 0.5]),
        rng.uniform(0.1, 1.0, 35),
    ])

    # 3. Pre-auth Vulnerability Scanning (0 failed_logins — invisible to naive rule!)
    scan = np.column_stack([
        rng.integers(6, 30, 35).astype(float),
        np.zeros(35),
        np.zeros(35),
        np.zeros(35),
        np.zeros(35),
        np.zeros(35),
        rng.integers(6, 30, 35).astype(float),
        np.zeros(35),
        rng.uniform(15.0, 90.0, 35),
        np.zeros(35),
        rng.uniform(0.2, 1.0, 35),
    ])

    # 4. Low-volume Web Payload Probing (0 failed_logins — invisible to naive rule!)
    web = np.column_stack([
        rng.integers(2, 8, 30).astype(float),
        np.zeros(30),
        np.zeros(30),
        np.zeros(30),
        rng.integers(1, 5, 30).astype(float),
        rng.integers(1, 5, 30).astype(float),
        np.zeros(30),
        rng.integers(1, 5, 30).astype(float),
        rng.uniform(3.0, 25.0, 30),
        np.zeros(30),
        rng.uniform(0.0, 1.0, 30),
    ])

    X_attack = np.vstack([bf, spray, scan, web])
    y_attack = np.ones(len(X_attack), dtype=int)

    X = np.vstack([X_benign, X_attack])
    y = np.concatenate([y_benign, y_attack])
    return X, y


def _metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray = None) -> Dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    out = {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(float(fpr), 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }
    if y_score is not None:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_score)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_true, y_score)), 4)
    return out


def run_benchmark() -> Dict[str, Dict]:
    train_and_save_model()
    X_eval, y_eval = generate_labeled_eval_set()

    # 1. Naive baseline: failed_logins >= 3
    naive_pred = (X_eval[:, 1] >= 3).astype(int)

    # 2. IsolationForest
    is_anom, anom_scores = score_feature_matrix(X_eval)
    ml_pred = ((is_anom) & (anom_scores >= 55.0)).astype(int)

    # 3. Hybrid (Rules baseline OR ML anomaly)
    hybrid_pred = np.maximum(naive_pred, ml_pred)

    return {
        "naive_failed_login_baseline": _metrics(y_eval, naive_pred),
        "isolation_forest_ml": _metrics(y_eval, ml_pred, anom_scores),
        "hybrid_rules_plus_ml": _metrics(y_eval, hybrid_pred, anom_scores),
    }


if __name__ == "__main__":
    results = run_benchmark()
    print("=== Evaluation on Held-Out Set (250 benign + 140 attacks across 4 archetypes) ===")
    for name, m in results.items():
        print(f"\n[{name}]")
        for k, v in m.items():
            print(f"  {k:10s}: {v}")
