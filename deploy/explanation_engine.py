import json
import os
import numpy as np

class ExplanationEngine:
    def __init__(self, stats_path="baseline_stats.json"):
        # Resolve path relative to this script
        current_dir = os.path.dirname(os.path.abspath(__file__))
        full_path = os.path.join(current_dir, stats_path)
        
        self.stats = {}
        if os.path.exists(full_path):
            with open(full_path, "r") as f:
                self.stats = json.load(f)
        else:
            print(f"[!] Warning: Baseline stats not found at {full_path}")

    def explain(self, feature_dict, score, threshold):
        """
        Generates a human-readable explanation for an anomaly.
        """
        reasons = []
        
        # --- 1. EXPERT HEURISTICS (The "Cyber" Logic) ---
        # These explain the "Meaning" of the anomaly based on known attack patterns.
        
        # Jitter Check (Botnets have near-zero jitter)
        jitter = feature_dict.get("iat_std", 1.0)
        if jitter < 0.02:
            reasons.append(f"⚠️ Machine-like Timing (Jitter: {jitter:.4f}s)")

        # Ratio Checks (Scanning/Flooding)
        syn_ack = feature_dict.get("syn_ack_ratio", 0)
        if syn_ack > 10.0:
            reasons.append(f"🔥 Potential SYN Flood/Scan (SYN/ACK Ratio: {syn_ack:.1f})")
            
        udp_r = feature_dict.get("udp_ratio", 0)
        if udp_r > 20.0:
            reasons.append(f"🌊 Massive UDP Volume (UDP/TCP Ratio: {udp_r:.1f})")
            
        # Variance Check (Fixed packet sizes = Scripted)
        pkt_std = feature_dict.get("pkt_size_std", 100)
        if pkt_std < 1.0:
             reasons.append(f"🤖 Identical Packet Sizes (StdDev: {pkt_std:.2f})")

        # --- 2. STATISTICAL DEVIATION (The "Math" Logic) ---
        # Finds which features are mathematically furthest from "Normal".
        deviations = {}
        for name, value in feature_dict.items():
            if name in self.stats:
                baseline = self.stats[name]
                mean = baseline.get("mean", 0)
                std = baseline.get("std", 1)
                
                # Calculate Z-Score (How many standard deviations away?)
                if std > 0:
                    z_score = abs(value - mean) / std
                    deviations[name] = z_score

        # Get top 3 most abnormal features
        top_features = sorted(deviations.items(), key=lambda x: x[1], reverse=True)[:3]
        
        stat_reasons = []
        for name, z in top_features:
            if z > 3.0: # Only report significant deviations
                val = feature_dict[name]
                avg = self.stats[name]['mean']
                stat_reasons.append(f"{name} is {val:.2f} (Normal: {avg:.2f})")

        # --- 3. CONSTRUCT FINAL MESSAGE ---
        
        # If we have expert reasons, put them first (they are more useful)
        if reasons:
            main_cause = " | ".join(reasons)
        elif stat_reasons:
            main_cause = "Statistical Anomalies: " + ", ".join(stat_reasons)
        else:
            main_cause = "Unknown Statistical Anomaly"

        return {
            "score": f"{score:.4f}",
            "threshold": f"{threshold}",
            "explanation": main_cause,
            "top_deviations": stat_reasons
        }