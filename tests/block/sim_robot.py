import sys
import time
from scapy.all import IP, UDP, send

# --- CONFIGURATION ---
# Use an external IP to force traffic through the Wi-Fi card
TARGET_IP = "8.8.8.8" 
TARGET_PORT = 9999
INTERVAL = 0.02  # Seconds (Perfect machine timing)
COUNT = 500      # Enough packets to be statistically significant

def robot_beacon():
    print(f"[*] Starting Robot Beacon on {TARGET_IP}...")
    print(f"    Sending {COUNT} packets at exactly {INTERVAL}s intervals.")
    
    packet = IP(dst=TARGET_IP)/UDP(dport=TARGET_PORT)
    
    # Send packets with perfect machine timing
    for i in range(COUNT):
        send(packet, verbose=0)
        print(f"   -> Beacon {i+1}/{COUNT} sent", end="\r")
        time.sleep(INTERVAL) 
        
    print("\n[+] Robot Sequence Complete.")

if __name__ == "__main__":
    robot_beacon()