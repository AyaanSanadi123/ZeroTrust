import os
import csv
from scapy.all import PcapReader

from src.capture.window_manager import WindowManager


PCAP_DIR = "data/pcaps"          # folder where your pcaps are stored
OUTPUT_CSV = "data/baseline.csv" # output dataset
WINDOW_SIZE = 30                 # 30-second windows


def process_pcap(pcap_path, csv_writer):
    print(f"\n[+] Processing {pcap_path} ...")

    wm = WindowManager(window_size=WINDOW_SIZE)
    packet_count = 0

    try:
        for pkt in PcapReader(pcap_path):
            rows = wm.add_packet(pkt)

            # If a window completed → write its rows
            if rows:
                for r in rows:
                    csv_writer.writerow(r.values())

            packet_count += 1

            # Progress indicator every 50k packets
            if packet_count % 50000 == 0:
                print(f"  Processed {packet_count:,} packets...")
    except Exception as e:
        print(f"[!] Error while reading {pcap_path}: {e}")

    # Write leftover (final partial window)
    final_rows = wm.flush()
    for r in final_rows:
        csv_writer.writerow(r.values())

    print(f"[✓] Finished {pcap_path} — total packets: {packet_count:,}")


def ensure_folders():
    os.makedirs("data", exist_ok=True)
    os.makedirs("data/pcaps", exist_ok=True)


def main():
    ensure_folders()

    pcap_files = [f for f in os.listdir(PCAP_DIR) if f.endswith(".pcap")]

    if not pcap_files:
        print("[-] No PCAP files found in data/pcaps/")
        return

    print("[+] Found PCAP files:", pcap_files)

    # Open CSV file and write header
    with open(OUTPUT_CSV, "w", newline="") as f:
        writer = csv.writer(f)

        # Header — must match FeatureWindow.compute_features()
        writer.writerow([
            "timestamp_start",
            "mac",
            "packets",
            "bytes",
            "tcp",
            "udp",
            "icmp",
            "arp",
            "unique_dest_ips",
            "ttl_std",
            "syn_count",
            "ack_count"
        ])

        # Process each PCAP file
        for pcap in pcap_files:
            process_pcap(os.path.join(PCAP_DIR, pcap), writer)

    print("\n[✓] Dataset saved →", OUTPUT_CSV)


if __name__ == "__main__":
    main()
