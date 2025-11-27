#!/usr/bin/env python3
"""
train_model.py

Train an IsolationForest on benign windows and evaluate on malicious windows.

Usage:
    python train_model.py
"""

import os
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, classification_report
import joblib

# Paths
BENIGN_CSV = "data/dataset/benign.csv"
MAL_CSV = "data/dataset/malicious.csv"
OUT_DIR = "models"
os.makedirs(OUT_DIR, exist_ok=True)

# FEATURES — keep in sync with your CSV columns
FEATURES = [
    "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count", "dns_query_count", "dns_unique_domains",
    "ttl_std"
]

RANDOM_STATE = 42

def load_and_prep(path, features):
    df = pd.read_csv(path)
    # If there are unexpected columns like 'reasons' that are strings, ignore them here
    missing = [f for f in features if f not in df.columns]
    if missing:
        raise ValueError(f"Missing expected features in {path}: {missing}")
    X = df[features].copy()
    # Fill any NaN (shouldn't be present) with zero — or adjust per feature if needed
    X = X.fillna(0)
    return df, X

def train_isolation_forest(X_benign_scaled, contamination=0.01):
    """
    Fit an IsolationForest on benign data.
    contamination: expected fraction of outliers in training data - set small since we train on (mostly) clean data.
    """
    clf = IsolationForest(
        n_estimators=200,
        max_samples="auto",
        contamination=contamination,
        random_state=RANDOM_STATE,
        verbose=0,
        behaviour="new" if hasattr(IsolationForest, "behaviour") else None
    )
    # sklearn may warn about unknown kwargs; behaviour is legacy — but providing safe defaults above.
    # Fit
    clf.fit(X_benign_scaled)
    return clf

def scores_to_labels(scores):
    """
    Convert IsolationForest outputs to binary labels:
      - IsolationForest.predict -> 1 for normal, -1 for anomaly
      - We'll map: anomaly (-1) -> 1 (malicious), normal (1) -> 0 (benign)
    But we will use decision_function for ranking/thresholding if needed.
    """
    # Provided `scores` here are predict outputs (1 or -1)
    return np.array([0 if s == 1 else 1 for s in scores])

def evaluate_model(clf, scaler, X_benign, X_malicious):
    # Scale
    Xb_s = scaler.transform(X_benign)
    Xm_s = scaler.transform(X_malicious)

    # Predictions
    p_b = clf.predict(Xb_s)  # 1 (normal) or -1 (anomaly)
    p_m = clf.predict(Xm_s)

    y_b = np.zeros(len(p_b), dtype=int)  # true benign = 0
    y_m = np.ones(len(p_m), dtype=int)   # true malicious = 1

    ypred_b = scores_to_labels(p_b)
    ypred_m = scores_to_labels(p_m)

    # Combine for aggregate metrics
    y_true = np.concatenate([y_b, y_m])
    y_pred = np.concatenate([ypred_b, ypred_m])

    print("\n=== Evaluation Summary ===")
    cm = confusion_matrix(y_true, y_pred)
    print("Confusion matrix (rows: true, cols: pred):")
    print(cm)
    print()
    print("Classification report:")
    print(classification_report(y_true, y_pred, digits=4))

    # Also show anomaly score distributions for insight
    df_mal_scores = pd.DataFrame({
        "score": clf.decision_function(Xm_s),  # higher = more normal, lower = more anomalous
        "pred": p_m
    })
    print("\nMalicious set: top 10 most anomalous (lowest decision_function):")
    print(df_mal_scores.sort_values("score").head(10))

    df_ben_scores = pd.DataFrame({
        "score": clf.decision_function(Xb_s),
        "pred": p_b
    })
    print("\nBenign set: worst 10 (lowest decision_function among benign):")
    print(df_ben_scores.sort_values("score").head(10))

def main():
    print("[*] Loading datasets...")
    df_ben, X_ben = load_and_prep(BENIGN_CSV, FEATURES)
    df_mal, X_mal = load_and_prep(MAL_CSV, FEATURES)

    print(f"[*] Benign rows: {len(X_ben)}  Malicious rows: {len(X_mal)}")
    if len(X_ben) == 0:
        raise SystemExit("No benign rows to train on. Aborting.")

    # Fit scaler on benign only
    scaler = StandardScaler()
    X_ben_scaled = scaler.fit_transform(X_ben)

    # Train IsolationForest
    print("[*] Training IsolationForest on benign data...")
    # contamination: fraction of anomalies you expect in training set. Since we train on benign only, use small number.
    clf = IsolationForest(n_estimators=200, max_samples="auto", contamination=0.01, random_state=RANDOM_STATE)
    clf.fit(X_ben_scaled)

    # Evaluate
    print("[*] Evaluating model...")
    evaluate_model(clf, scaler, X_ben, X_mal)

    # Save model + scaler
    model_path = os.path.join(OUT_DIR, "if_model.joblib")
    scaler_path = os.path.join(OUT_DIR, "scaler.joblib")
    joblib.dump(clf, model_path)
    joblib.dump(scaler, scaler_path)
    print(f"[*] Saved model to {model_path}")
    print(f"[*] Saved scaler to {scaler_path}")

    # Example: how to run inference on a single row (saved as helper)
    print("""
Example inference snippet:

import joblib, numpy as np
clf = joblib.load('models/if_model.joblib')
scaler = joblib.load('models/scaler.joblib')

# assume `row` is a dict with FEATURES keys; create feature vector:
x = np.array([row[f] for f in FEATURES]).reshape(1, -1)
x_s = scaler.transform(x)
pred = clf.predict(x_s)  # 1 normal, -1 anomaly
label = 'malicious' if pred[0] == -1 else 'benign'
print('pred=', pred, 'label=', label)
""")

if __name__ == "__main__":
    main()
