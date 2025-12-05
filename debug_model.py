import pandas as pd
import joblib
import os
import numpy as np

# Load Data
print("[*] Loading data...")
df_ben = pd.read_csv("data/dataset/benign.csv")
df_mal = pd.read_csv("data/dataset/malicious.csv")

# Load Model
clf = joblib.load("models/if_model.joblib")
scaler = joblib.load("models/scaler.joblib")

# --- FIXED: EXACT MATCH WITH TRAIN_MODEL.PY ---
FEATURES = [
    "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count", "dns_query_count", "dns_unique_domains",
    "ttl_std",
    
    # New features must be at the end
    "bytes_per_pkt", 
    "pkt_size_std", 
    "udp_ratio", 
    "iat_std",          
    "syn_ack_ratio"     
]

# Helper to get errors
def analyze_errors(df, true_label, threshold=0.0995): 
    # Filter only the valid features
    X = df[FEATURES].fillna(0)
    
    try:
        X_scaled = scaler.transform(X)
    except ValueError as e:
        print(f"[!] Error scaling data: {e}")
        return

    scores = clf.decision_function(X_scaled)
    
    # Predict based on threshold (Score < Threshold = Malicious/1)
    preds = [1 if s < threshold else 0 for s in scores]
    
    # Identify Errors
    if true_label == 0: # Benign Data
        # False Positives: We said Malicious (1), but it was Benign (0)
        error_mask = [p == 1 for p in preds]
        error_name = "False Positives (Benign flagged as Attack)"
    else: # Malicious Data
        # False Negatives: We said Benign (0), but it was Malicious (1)
        error_mask = [p == 0 for p in preds]
        error_name = "False Negatives (Attacks missed)"

    errors = df[error_mask]
    print(f"\n=== {error_name} ===")
    print(f"Count: {len(errors)}")
    
    if len(errors) > 0:
        print("Average Feature Values for these errors:")
        # Show specific features that likely caused the confusion
        key_features = ["packets", "bytes", "iat_std", "syn_ack_ratio", "udp_ratio", "pkt_size_std"]
        print(errors[key_features].mean().round(4))
        
        print("\nTop 3 Examples:")
        # Show identifying info + key stats
        cols_to_show = ["mac", "reasons"] + key_features
        print(errors[cols_to_show].head(3))

# Run Analysis
analyze_errors(df_ben, true_label=0)
analyze_errors(df_mal, true_label=1)