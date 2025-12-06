import sys
import time
import random
from scapy.all import IP, TCP, send

# --- CONFIGURATION ---
# Use an external IP (like Google) to force Windows to use the Wi-Fi adapter.
# We will scan random high ports which are likely closed/ignored.
TARGET_IP = "8.8.8.8" 
PACKET_COUNT = 800  # Enough to trigger the Ratio threshold (> 5)

def scan():
    print(f"[*] Pre-generating {PACKET_COUNT} SYN packets for {TARGET_IP}...")
    
    packets = []
    # Generate packets targeting random ports
    # This triggers both 'syn_ack_ratio' AND 'dest_port_entropy'
    for _ in range(PACKET_COUNT):
        dst_port = random.randint(1024, 65535)
        # TCP SYN flag is "S"
        pkt = IP(dst=TARGET_IP)/TCP(dport=dst_port, flags="S")
        packets.append(pkt)
    
    print(f"[*] Launching Burst Scan...")
    start_time = time.time()
    
    # Send all packets in one batch (Much faster than a loop)
    send(packets, verbose=0)
    
    duration = time.time() - start_time
    rate = PACKET_COUNT / duration if duration > 0 else 0
    
    print(f"[+] Scan Complete.")
    print(f"    Sent: {PACKET_COUNT} SYNs")
    print(f"    Rate: {rate:.0f} packets/sec")

if __name__ == "__main__":
    scan()