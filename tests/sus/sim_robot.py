import sys
import time
import random
from scapy.all import IP, UDP, send

# --- CONFIGURATION ---
TARGET_IP = "8.8.8.8" 
TARGET_PORT = 9999
COUNT = 100

def suspicious_robot():
    print(f"[*] Starting 'Suspicious' Robot (Sloppy Timing)...")
    print(f"    Target: {TARGET_IP}")
    print(f"    Goal:   Jitter > 0.05 (Safe) but < 0.5 (Human)")
    
    packet = IP(dst=TARGET_IP)/UDP(dport=TARGET_PORT)
    
    for i in range(COUNT):
        send(packet, verbose=0)
        print(f"   -> Beacon {i+1}/{COUNT} sent", end="\r")
        
        # --- THE TUNING ---
        # Sleep randomly between 0.06s and 0.15s
        # This creates Jitter ~0.09 (Safe from Hard Rule, Suspicious to AI)
        time.sleep(random.uniform(0.06, 0.15))
        
    print(f"\n[+] Activity Complete.")

if __name__ == "__main__":
    suspicious_robot()