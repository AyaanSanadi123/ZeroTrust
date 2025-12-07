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
CONFIG_URL = f"{API_BASE}/config" 

# --- DEFAULT SETTINGS (Fallback) ---
current_settings = {
    "ai_threshold": 0.15,      # Default sensitivity
    "enable_hard_rules": True  # Default ON
}

def sync_settings(detector):
    """
    Fetches the latest settings from the UI/Backend and updates the Engine.
    """
    global current_settings
    try:
        resp = requests.get(CONFIG_URL, timeout=0.2)
        if resp.status_code == 200:
            new_settings = resp.json()
            
            # Update Global State
            current_settings.update(new_settings)
            
            # Apply to Detector Engine
            detector.threshold = float(current_settings["ai_threshold"])
            
            # Optional: Print only on change (to avoid spam)
            # print(f"   [⚙️] Synced Settings: Threshold={detector.threshold}, Rules={current_settings['enable_hard_rules']}")
            
    except:
        # If backend config route isn't ready, just keep using defaults
        pass

def trigger_official_block(mac, ip, reason):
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
        return False
    except Exception as e:
        print(f"   [❌] Block Connection Error: {e}")
        return False

def run_live_system():
    print("=========================================")
    print("   ZERO TRUST AI - ACTIVE DEFENSE SYSTEM  ")
    print(f"   (REAL TRAFFIC MODE - {WINDOW_SIZE}s WINDOW)        ")
    print(f"   (UI CONNECTED TO: {API_BASE})        ")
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

    blocked_cache = set() 

    try:
        while True:
            # 1. SYNC SETTINGS (Live Tuning)
            sync_settings(detector)
            
            print(f"\n⏳ Sniffing packets for {WINDOW_SIZE}s (Thresh: {detector.threshold})...", end="", flush=True)
            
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
                
                # --- 2. CHECK HARD RULES (If Enabled in Settings) ---
                if current_settings["enable_hard_rules"]:
                    rule_reasons = rules_engine.check_rules(row)
                    is_rule_anomaly = len(rule_reasons) > 0
                else:
                    rule_reasons = []
                    is_rule_anomaly = False
                
                # --- 3. CHECK AI MODEL (Uses Dynamic Threshold) ---
                is_ai_anomaly, score, ai_reasons = detector.predict(row)
                
                # --- 4. COMBINE DECISIONS ---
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
                    
                    # BLOCKING LOGIC
                    # If score is very bad (<-0.2) OR a Hard Rule was broken -> BLOCK
                    if score < -0.2 or is_rule_anomaly:
                        ui_status = "Blocked"
                        if mac not in blocked_cache:
                            success = trigger_official_block(mac, ip, reason_text)
                            if success: blocked_cache.add(mac)
                    else:
                        ui_status = "Suspicious"

                # SEND HEARTBEAT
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

                # TERMINAL ALERT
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