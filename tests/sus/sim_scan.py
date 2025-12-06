import sys
import time
import random
from scapy.all import IP, TCP, send

# --- CONFIGURATION ---
TARGET_IP = "8.8.8.8" 
# Hard Rule typically triggers at > 150 SYNs. We stay just under.
PACKET_COUNT = 80 

def suspicious_scan():
    print(f"[*] Starting 'Suspicious' Scan (Low Volume)...")
    print(f"    Target: {TARGET_IP}")
    print(f"    Goal:   High Ratio, but low Volume to avoid Hard Block")
    
    packets = []
    for _ in range(PACKET_COUNT):
        dst_port = random.randint(1024, 65535)
        # TCP SYN flag
        pkt = IP(dst=TARGET_IP)/TCP(dport=dst_port, flags="S")
        packets.append(pkt)
    
    print(f"[*] Sending {len(packets)} packets slowly...")
    
    # Send slowly to look like a "glitchy app" rather than a hack tool
    for p in packets:
        send(p, verbose=0)
        time.sleep(0.05)
        
    print(f"\n[+] Scan Complete.")

if __name__ == "__main__":
    suspicious_scan()