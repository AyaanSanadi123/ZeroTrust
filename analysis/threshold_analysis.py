import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
import os
from sklearn.metrics import precision_recall_curve, f1_score, confusion_matrix

# --- CONFIGURATION ---
BENIGN_CSV = "data/dataset/benign.csv"
MAL_CSV = "data/dataset/malicious.csv"
MODEL_DIR = "models"
PLOT_DIR = "analysis/plots"

os.makedirs(PLOT_DIR, exist_ok=True)

# --- FIXED: EXACT MATCH WITH TRAIN_MODEL.PY ---
FEATURES = [
    "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count", "dns_query_count", "dns_unique_domains",
    "ttl_std",
    
    # New features at the end (matching your training script)
    "bytes_per_pkt", 
    "pkt_size_std", 
    "udp_ratio", 
    "iat_std",          
    "syn_ack_ratio"     
]

def load_data_subset(path):
    if not os.path.exists(path):
        print(f"[!] Error: {path} not found.")
        return None
    df = pd.read_csv(path)
    # Ensure we strictly pull the correct columns in the correct order
    missing = [f for f in FEATURES if f not in df.columns]
    if missing:
        print(f"[!] Warning: Columns missing in {path}: {missing}")
        return None
    return df[FEATURES].fillna(0)

def main():
    print("[*] Loading datasets and model...")
    X_ben = load_data_subset(BENIGN_CSV)
    X_mal = load_data_subset(MAL_CSV)

    if X_ben is None or X_mal is None:
        return

    try:
        clf = joblib.load(os.path.join(MODEL_DIR, "if_model.joblib"))
        scaler = joblib.load(os.path.join(MODEL_DIR, "scaler.joblib"))
    except Exception as e:
        print(f"[!] Error loading model/scaler: {e}")
        return

    # 1. Calculate Scores
    print("[*] Calculating anomaly scores...")
    # Scale using the loaded scaler
    X_ben_s = scaler.transform(X_ben)
    X_mal_s = scaler.transform(X_mal)

    s_ben = clf.decision_function(X_ben_s)
    s_mal = clf.decision_function(X_mal_s)

    # 2. Plot Histogram
    print("[*] Generating Histogram...")
    plt.figure(figsize=(12, 6))
    sns.histplot(s_ben, color="blue", label="Benign", kde=True, stat="density", bins=50, alpha=0.5)
    sns.histplot(s_mal, color="red", label="Malicious", kde=True, stat="density", bins=50, alpha=0.5)
    plt.axvline(0, color='k', linestyle='--', label="Default Threshold (0.0)")
    plt.title("Score Distribution: Benign vs Malicious")
    plt.xlabel("Anomaly Score (Lower = More Anomalous)")
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    plot_path = os.path.join(PLOT_DIR, "score_distribution_check.png")
    plt.savefig(plot_path)
    print(f"[+] Histogram saved to {plot_path}")

    # 3. Find Optimal Threshold
    print("\n=== Threshold Optimization ===")
    
    # Combined labels (0=Benign, 1=Malicious)
    y_true = np.concatenate([np.zeros(len(s_ben)), np.ones(len(s_mal))])
    y_scores = np.concatenate([s_ben, s_mal])

    prec, recall, thresholds = precision_recall_curve(y_true, -y_scores)

    # Calculate F1 for every possible threshold
    f1_scores = 2 * (prec * recall) / (prec + recall + 1e-10)
    best_idx = np.argmax(f1_scores)
    best_f1 = f1_scores[best_idx]
    
    best_threshold = -thresholds[best_idx]

    print(f"Best Threshold Found: {best_threshold:.4f}")
    print(f"Max F1 Score: {best_f1:.4f}")

    # Apply new threshold
    y_pred_new = [1 if s < best_threshold else 0 for s in y_scores]
    cm = confusion_matrix(y_true, y_pred_new)

    print("\n=== RESULTS WITH OPTIMIZED THRESHOLD ===")
    print(f"Confusion Matrix:\n{cm}")
    
    tn, fp, fn, tp = cm.ravel()
    print(f"Attacks Caught (Recall): {tp}/{tp+fn} ({tp/(tp+fn):.4f})")
    print(f"False Alarms (FP Rate):  {fp}/{fp+tn} ({fp/(fp+tn):.4f})")

if __name__ == "__main__":
    main()