import sys
import os
from scapy.all import sniff, conf

# Add current path to find local modules
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Import your actual production feature extractor
from packet_features import PacketFeatureExtractor

def run_test():
    print("=========================================")
    print("   WINDOWS PACKET CAPTURE TEST           ")
    print(f"   Interface: {conf.iface.name}")
    print("=========================================")

    # Initialize your feature extractor
    window = PacketFeatureExtractor()

    try:
        while True:
            print("\n⏳ Sniffing for 10 seconds...", end="", flush=True)
            
            # 1. Capture real packets from Windows Wi-Fi
            packets = sniff(timeout=10)
            print(f" Done. Captured {len(packets)} packets.")

            if len(packets) == 0:
                print("❌ ERROR: 0 Packets. Try running as Administrator.")
                continue

            # 2. Feed them into your logic
            for pkt in packets:
                window.process_packet(pkt)

            # 3. Get the results
            rows = window.compute_features()

            # 4. Print what we found
            print(f"📊 Devices Detected: {len(rows)}")
            for row in rows:
                print(f"   ➤ MAC: {row['mac']} | IP: {row['ip']}")
                print(f"     [Stats] Pkts: {row['packets']}, Bytes: {row['bytes']}")
                print(f"     [Risk Inputs] SYN: {row['syn_count']}, Entropy: {row['dest_port_entropy']:.2f}")

            # 5. Reset
            window.reset()

    except KeyboardInterrupt:
        print("\nTest Stopped.")

if __name__ == "__main__":
    run_test()