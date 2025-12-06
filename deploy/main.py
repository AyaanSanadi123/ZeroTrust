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
    sys.exit(1)

# --- CONFIGURATION ---
WINDOW_SIZE = 5
INTERFACE = r"\Device\NPF_{2535303F-0608-4EBA-B742-A327A30AD2F9}" 

# --- API ENDPOINTS ---
API_BASE = "http://localhost:8000/api"
HEARTBEAT_URL = f"{API_BASE}/heartbeat"
BLOCK_URL = f"{API_BASE}/block"

# --- NEW: BLOCKING FUNCTION ---
def trigger_official_block(mac, ip, reason):
    """
    Sends a request to the FastAPI Backend to persist the ban.
    """
    print(f"   [⚡] Sending Block Request to {BLOCK_URL}...")
    try:
        resp = requests.post(BLOCK_URL, json={
            "mac": mac,
            "ip": ip,
            "reason": reason,
            "blocked_by": "ZeroTrust AI"
        }, timeout=1.0)
        
        if resp.status_code == 200:
            print("   [✅] Block Success: UI Updated.")
            return True
        else:
            print(f"   [❌] Block Failed: API returned {resp.status_code}")
            return False
            
    except Exception as e:
        print(f"   [❌] Block Connection Error: {e}")
        return False

def run_live_system():
    print("=========================================")
    print("   ZERO TRUST AI - ACTIVE DEFENSE SYSTEM  ")
    print(f"   (REAL TRAFFIC MODE - {WINDOW_SIZE}s WINDOW)        ")
    print("=========================================")

    try:
        model_dir = os.path.join(os.path.dirname(current_dir), "models")
        detector = DetectorEngine(model_dir=model_dir)
        extractor = PacketFeatureExtractor()
        explainer = ExplanationEngine(stats_path="baseline_stats.json")
        rules_engine = DeploymentRules()
        
        print(f"[+] System Initialized.")
    except Exception as e:
        print(f"[!] Initialization Error: {e}")
        return

    # Cache to prevent spamming the API
    blocked_cache = set() 

    try:
        while True:
            print(f"\n⏳ Sniffing packets for {WINDOW_SIZE} seconds...", end="", flush=True)
            
            extractor.reset()
            packets = sniff(timeout=WINDOW_SIZE, iface=INTERFACE)
            print(f" Done. Captured {len(packets)} packets.")

            if len(packets) == 0:
                continue

            for pkt in packets:
                extractor.process_packet(pkt)

            device_rows = extractor.compute_features()
            
            if not device_rows:
                print("   [zZz] Traffic below noise threshold (Quiet).")
                continue

            print(f"   [*] Analyzing {len(device_rows)} active devices...")

            alerts_this_window = 0

            for row in device_rows:
                mac = row.get('mac', 'Unknown')
                ip = row.get('ip', 'Unknown') 
                
                # 1. Rules
                rule_reasons = rules_engine.check_rules(row)
                is_rule_anomaly = len(rule_reasons) > 0
                
                # 2. AI
                is_ai_anomaly, score, ai_reasons = detector.predict(row)
                
                # 3. Combine
                is_anomaly = is_rule_anomaly or is_ai_anomaly
                
                ui_status = "OK"
                reason_text = "Normal Traffic"
                top_deviations = []

                if is_anomaly:
                    alerts_this_window += 1
                    
                    final_reasons = []
                    if is_rule_anomaly: final_reasons.append(f"[RULE] {', '.join(rule_reasons)}")
                    if is_ai_anomaly:
                        ai_expl = explainer.explain(row, score, detector.threshold)
                        final_reasons.append(f"[AI] {ai_expl['explanation']}")
                        top_deviations = ai_expl.get('top_deviations', [])

                    reason_text = " | ".join(final_reasons)
                    
                    # --- 4. AUTO-BLOCK LOGIC (NEW) ---
                    # If score is very bad OR it broke a hard rule -> BLOCK IT
                    if score < -0.1 or is_rule_anomaly:
                        ui_status = "Blocked"
                        
                        # Only send the DB request once per session
                        if mac not in blocked_cache:
                            success = trigger_official_block(mac, ip, reason_text)
                            if success: 
                                blocked_cache.add(mac)
                    else:
                        ui_status = "Suspicious"

                # 5. LIVE HEARTBEAT (Updates Map)
                try:
                    requests.post(HEARTBEAT_URL, json={
                        "mac": mac,
                        "ip": ip,
                        "score": float(score),
                        "status": ui_status,
                        "reason": reason_text
                    }, timeout=0.1)
                except:
                    pass

                # 6. TERMINAL ALERT
                if is_anomaly:
                    timestamp = time.strftime("%H:%M:%S")
                    print(f"\n   [{timestamp}] 🚫 {ui_status.upper()}: {mac} ({ip})")
                    print(f"                 Score: {score:.4f}")
                    print(f"                 Reason: {reason_text}")
                    if top_deviations:
                        print(f"                 Stats:  {', '.join(top_deviations)}")
                    print("-" * 50)

            if alerts_this_window == 0:
                print("   [OK] Network Status: HEALTHY")

    except KeyboardInterrupt:
        print("\n[!] Stopping System.")

if __name__ == "__main__":
    run_live_system()