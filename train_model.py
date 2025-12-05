import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib

# --- CONFIGURATION ---
BENIGN_CSV = "data/dataset/benign.csv"
MAL_CSV = "data/dataset/malicious.csv"
MODEL_DIR = "models"
PLOT_DIR = "analysis/plots"

os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(PLOT_DIR, exist_ok=True)

# MUST match the CSV columns from build_dataset.py (excluding metadata)
FEATURES = [
    "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count", "dns_query_count", "dns_unique_domains",
    "ttl_std",
    
    # --- NEW HIGH-SIGNAL FEATURES ---
    "bytes_per_pkt", 
    "pkt_size_std", 
    "udp_ratio", 
    "iat_std",          # Jitter
    "syn_ack_ratio"     # Scanning Signal
]

def load_data(path):
    if not os.path.exists(path):
        print(f"[!] Error: {path} not found.")
        return None
    df = pd.read_csv(path)
    # Filter only the feature columns
    return df[FEATURES].fillna(0)

def plot_histogram(scores_benign, scores_malicious, save_path):
    plt.figure(figsize=(10, 6))
    sns.histplot(scores_benign, color="blue", label="Benign", kde=True, stat="density", bins=50)
    sns.histplot(scores_malicious, color="red", label="Malicious", kde=True, stat="density", bins=50)
    
    plt.axvline(0, color='k', linestyle='--', label="Default Threshold (0.0)")
    plt.title("Anomaly Score Distribution")
    plt.xlabel("Anomaly Score (Lower = More Anomalous)")
    plt.ylabel("Density")
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    plt.savefig(save_path)
    print(f"[+] Histogram saved to {save_path}")
    plt.close()

def main():
    print("[*] Loading datasets...")
    X_ben = load_data(BENIGN_CSV)
    X_mal = load_data(MAL_CSV)

    if X_ben is None or X_mal is None:
        return

    print(f"[*] Training Data (Benign): {len(X_ben)} rows")
    print(f"[*] Test Data (Malicious):  {len(X_mal)} rows")

    # 1. Scale Data (Fit on Benign Only)
    scaler = StandardScaler()
    X_ben_scaled = scaler.fit_transform(X_ben)
    X_mal_scaled = scaler.transform(X_mal)

    # 2. Train Isolation Forest
    print("[*] Training Isolation Forest...")
    # contamination=0.001 assumes benign data is very clean (which it is now!)
    clf = IsolationForest(n_estimators=200, contamination=0.001, random_state=42, n_jobs=-1)
    clf.fit(X_ben_scaled)

    # 3. Get Scores
    # decision_function: Positive = Normal, Negative = Anomaly
    scores_ben = clf.decision_function(X_ben_scaled)
    scores_mal = clf.decision_function(X_mal_scaled)

    # 4. Evaluation
    y_true = [0] * len(X_ben) + [1] * len(X_mal) # 0=Benign, 1=Malicious
    
    # Default Threshold is 0.0
    preds_ben = [1 if s < 0 else 0 for s in scores_ben]
    preds_mal = [1 if s < 0 else 0 for s in scores_mal]
    y_pred = preds_ben + preds_mal

    print("\n=== CLASSIFICATION REPORT ===")
    print(classification_report(y_true, y_pred, target_names=["Benign", "Malicious"], digits=4))

    print("\n=== CONFUSION MATRIX ===")
    print(confusion_matrix(y_true, y_pred))

    # 5. Save Models
    joblib.dump(clf, os.path.join(MODEL_DIR, "if_model.joblib"))
    joblib.dump(scaler, os.path.join(MODEL_DIR, "scaler.joblib"))
    print(f"\n[+] Model saved to {MODEL_DIR}")

    # 6. Plot
    plot_path = os.path.join(PLOT_DIR, "score_distribution.png")
    plot_histogram(scores_ben, scores_mal, plot_path)

if __name__ == "__main__":
    main()