import joblib
import pandas as pd
import numpy as np
import os
import warnings

# Suppress specific sklearn warnings if they persist
warnings.filterwarnings("ignore", category=UserWarning, module='sklearn')

class DetectorEngine:
    def __init__(self, model_dir="models"):
        # Load the trained model and scaler
        self.clf = joblib.load(os.path.join(model_dir, "if_model.joblib"))
        self.scaler = joblib.load(os.path.join(model_dir, "scaler.joblib"))
        
        # OPTIMIZED THRESHOLD from your analysis
        self.threshold = 0.15 

        # MUST match train_model.py order EXACTLY
        self.features_list = [
            "packets", "bytes", "avg_pkt_size",
            "tcp", "udp", "icmp", "arp",
            "unique_src_ips", "ip_change_count",
            "unique_dest_ips", "dest_port_entropy",
            "syn_count", "ack_count",
            "flow_count", "dns_query_count", "dns_unique_domains",
            "ttl_std",
            
            # New High-Signal Features (Order matters!)
            "bytes_per_pkt", 
            "pkt_size_std", 
            "udp_ratio", 
            "iat_std",          
            "syn_ack_ratio"     
        ]

    def predict(self, feature_dict):
        """
        Takes a raw feature dictionary, scales it, and returns prediction.
        Returns: (is_anomaly (bool), score (float), reasons (list))
        """
        # 1. Convert dict to ordered list
        try:
            vector = [feature_dict.get(f, 0) for f in self.features_list]
        except Exception as e:
            print(f"[!] Error building vector: {e}")
            return False, 0.0, []

        # 2. Convert to DataFrame (Fixes the UserWarning)
        # We pass the column names so the Scaler is happy
        X_df = pd.DataFrame([vector], columns=self.features_list)
        
        # 3. Scale
        X_scaled = self.scaler.transform(X_df)
        
        # 4. Get Score
        score = self.clf.decision_function(X_scaled)[0]
        
        # 5. Threshold Logic
        is_anomaly = score < self.threshold
        
        reasons = []
        if is_anomaly:
            reasons.append(f"Anomaly Score {score:.4f} (Threshold {self.threshold})")
            
            if feature_dict.get("iat_std", 1) < 0.01:
                reasons.append("Machine-like Timing (Low Jitter)")
            if feature_dict.get("syn_ack_ratio", 0) > 5:
                reasons.append("High SYN/ACK Ratio (Scanning)")
            if feature_dict.get("udp_ratio", 0) > 10:
                reasons.append("Excessive UDP Traffic")

        return is_anomaly, score, reasons