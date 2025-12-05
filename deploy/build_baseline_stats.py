import pandas as pd
import json
import os

# 1. Setup Paths Relative to this Script
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))

# FIX: Only go up ONE level to get from 'deploy/' to 'zeroTrust/'
PROJECT_ROOT = os.path.dirname(CURRENT_DIR) 

BENIGN_FILE = os.path.join(PROJECT_ROOT, "data", "dataset", "benign.csv")
OUTPUT_FILE = os.path.join(CURRENT_DIR, "baseline_stats.json")

# 2. Define Features (Must match train_model.py)
FEATURES = [
    "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count", "dns_query_count", "dns_unique_domains",
    "ttl_std",
    
    # --- NEW High-Signal Features ---
    "bytes_per_pkt", 
    "pkt_size_std", 
    "udp_ratio", 
    "iat_std", 
    "syn_ack_ratio"
]

def build_baseline_stats():
    print(f"[*] Project Root detected as: {PROJECT_ROOT}")
    print(f"[*] Reading dataset from: {BENIGN_FILE}")
    
    if not os.path.exists(BENIGN_FILE):
        print(f"❌ Error: Could not find {BENIGN_FILE}")
        print("    -> Did you run build_dataset.py first?")
        return

    try:
        df = pd.read_csv(BENIGN_FILE)
    except Exception as e:
        print(f"❌ Error reading CSV: {e}")
        return

    stats = {}

    print("[*] Calculating statistics...")
    for col in FEATURES:
        if col not in df.columns:
            # Silent skip or warning depending on preference
            continue

        series = pd.to_numeric(df[col], errors='coerce').dropna()
        
        if len(series) == 0:
            continue

        stats[col] = {
            "mean": float(series.mean()),
            "std": float(series.std()),
            "min": float(series.min()),
            "max": float(series.max()),
            "p10": float(series.quantile(0.10)),
            "p50": float(series.median()),
            "p90": float(series.quantile(0.90)),
        }

    with open(OUTPUT_FILE, "w") as f:
        json.dump(stats, f, indent=4)

    print(f"✅ Baseline stats saved to: {OUTPUT_FILE}")

if __name__ == "__main__":
    build_baseline_stats()