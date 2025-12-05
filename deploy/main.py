import sys
import os
import time
import requests
from scapy.all import sniff

# --- SETUP PATHS ---
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.append(current_dir)

# --- IMPORTS ---
try:
    from packet_features import PacketFeatureExtractor
    from detector_engine import DetectorEngine
    from explanation_engine import ExplanationEngine
    from deployment_rules import DeploymentRules
except ImportError as e:
    print(f"[!] Critical Import Error: {e}")
    print("    Ensure all python files are in the 'deploy' folder.")
    sys.exit(1)

# --- CONFIGURATION ---
WINDOW_SIZE = 5   # Must match training
API_URL = "http://localhost:8000/api"

# PASTE YOUR SPECIFIC INTERFACE STRING HERE
INTERFACE = r"\Device\NPF_{2535303F-0608-4EBA-B742-A327A30AD2F9}" 

def run_live_system():
    print("=========================================")
    print("   ZERO TRUST AI - ACTIVE DEFENSE SYSTEM  ")
    print(f"   (REAL TRAFFIC MODE - {WINDOW_SIZE}s WINDOW)        ")
    print("=========================================")

    try:
        # Initialize Components
        model_dir = os.path.join(os.path.dirname(current_dir), "models")
        
        detector = DetectorEngine(model_dir=model_dir)
        extractor = PacketFeatureExtractor()
        explainer = ExplanationEngine(stats_path="baseline_stats.json")
        rules_engine = DeploymentRules()
        
        print(f"[+] System Initialized.")
        print(f"[+] AI Model Loaded from: {model_dir}")
        print(f"[+] Hard Rules Engine Active.")
        
    except Exception as e:
        print(f"[!] Initialization Error: {e}")
        return

    try:
        while True:
            print(f"\n⏳ Sniffing packets for {WINDOW_SIZE} seconds...", end="", flush=True)
            
            # Reset stats for the new window
            extractor.reset()
            
            # Capture packets (blocking)
            packets = sniff(timeout=WINDOW_SIZE, iface=INTERFACE)
            print(f" Done. Captured {len(packets)} packets.")

            if len(packets) == 0:
                continue

            # Process packets
            for pkt in packets:
                extractor.process_packet(pkt)

            # Get Features (List of Dictionaries)
            device_rows = extractor.compute_features()
            
            if not device_rows:
                # If everything was filtered out as noise
                print("   [zZz] Traffic below noise threshold (Quiet).")
                continue

            print(f"   [*] Analyzing {len(device_rows)} active devices...")

            alerts_this_window = 0

            for row in device_rows:
                mac = row.get('mac', 'Unknown')
                ip = row.get('ip', 'Unknown') 
                
                # --- 1. CHECK HARD RULES FIRST ---
                rule_reasons = rules_engine.check_rules(row)
                is_rule_anomaly = len(rule_reasons) > 0
                
                # --- 2. CHECK AI MODEL ---
                is_ai_anomaly, score, ai_reasons = detector.predict(row)
                
                # --- 3. COMBINE DECISIONS ---
                is_anomaly = is_rule_anomaly or is_ai_anomaly
                
                # Default status (Assume Healthy)
                ui_status = "OK"
                reason_text = "Normal Traffic"
                top_deviations = []

                if is_anomaly:
                    alerts_this_window += 1
                    
                    # Build Explanation
                    final_reasons = []
                    if is_rule_anomaly:
                        final_reasons.append(f"[RULE] {', '.join(rule_reasons)}")
                    
                    if is_ai_anomaly:
                        ai_expl = explainer.explain(row, score, detector.threshold)
                        final_reasons.append(f"[AI] {ai_expl['explanation']}")
                        top_deviations = ai_expl.get('top_deviations', [])

                    reason_text = " | ".join(final_reasons)
                    ui_status = "Blocked" if (score < -0.1 or is_rule_anomaly) else "Suspicious"

                # --- 4. SEND HEARTBEAT TO UI (Always run this!) ---
                try:
                    requests.post(f"{API_URL}/heartbeat", json={
                        "mac": mac,
                        "ip": ip,
                        "score": float(score),
                        "status": ui_status,
                        "reason": reason_text
                    }, timeout=0.1)
                except:
                    pass

                # --- 5. TERMINAL ALERT (Only on Anomaly) ---
                if is_anomaly:
                    timestamp = time.strftime("%H:%M:%S")
                    print(f"\n   [{timestamp}] 🚫 {ui_status.upper()}: {mac} ({ip})")
                    print(f"                 Score: {score:.4f}")
                    print(f"                 Reason: {reason_text}")
                    
                    if top_deviations:
                        print(f"                 Stats:  {', '.join(top_deviations)}")
                    print("-" * 50)

            # End of loop status check
            if alerts_this_window == 0:
                print("   [OK] Network Status: HEALTHY")

    except KeyboardInterrupt:
        print("\n[!] Stopping System.")

if __name__ == "__main__":
    run_live_system()