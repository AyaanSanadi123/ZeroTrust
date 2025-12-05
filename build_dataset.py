import os
import csv
import json
from scapy.utils import PcapReader
from src.capture.window_manager import WindowManager

# --- CONFIGURATION ---
PCAP_ROOT = "data/pcaps"
BENIGN_DIR = os.path.join(PCAP_ROOT, "benign")
MAL_DIR = os.path.join(PCAP_ROOT, "malicious")

OUT_DIR = "data/dataset"
os.makedirs(OUT_DIR, exist_ok=True)

WINDOW_SIZE = 5
MIN_PACKETS = 10  # <--- CRITICAL: Ignore "Whispers" to prevent confusion

CSV_FIELDS = [
    "mac", "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count",
    "dns_query_count", "dns_unique_domains",
    "ttl_std",
    
    # High-Signal Features
    "bytes_per_pkt", 
    "pkt_size_std", 
    "udp_ratio", 
    "iat_std", 
    "syn_ack_ratio",
    
    "label", "reasons", "extras"
]

def normalize_row(row):
    out = {}
    for f in CSV_FIELDS:
        if f == "reasons":
            r = row.get("reasons", [])
            out["reasons"] = ";".join(r) if isinstance(r, list) else str(r)
        elif f == "extras":
            extra = {k: v for k, v in row.items() if k not in CSV_FIELDS}
            out["extras"] = json.dumps(extra) if extra else ""
        else:
            out[f] = row.get(f, "")
    return out

def process_pcap(pcap_path, writer, label_type, wm):
    filename = os.path.basename(pcap_path)
    print(f"[+] Processing {filename} as {label_type}...")
    
    try:
        reader = PcapReader(pcap_path)
        count = 0
        dropped = 0
        
        def write_batch(rows):
            nonlocal count, dropped
            for row in rows:
                # --- FILTER: Drop Noise ---
                if row["packets"] < MIN_PACKETS:
                    dropped += 1
                    continue
                # --------------------------
                
                row["label"] = label_type
                row["reasons"] = [f"Source: {filename}"]
                writer.writerow(normalize_row(row))
                count += 1

        for pkt in reader:
            rows = wm.add_packet(pkt)
            if rows:
                write_batch(rows)
        
        leftover = wm.flush()
        if leftover:
            write_batch(leftover)
            
        print(f"    -> Wrote {count} rows. (Dropped {dropped} as noise)")
        reader.close()
        
    except Exception as e:
        print(f"    [!] Error processing {filename}: {e}")

def main():
    benign_file = open(os.path.join(OUT_DIR, "benign.csv"), "w", newline="")
    malicious_file = open(os.path.join(OUT_DIR, "malicious.csv"), "w", newline="")

    benign_writer = csv.DictWriter(benign_file, fieldnames=CSV_FIELDS)
    malicious_writer = csv.DictWriter(malicious_file, fieldnames=CSV_FIELDS)

    benign_writer.writeheader()
    malicious_writer.writeheader()

    if os.path.exists(BENIGN_DIR):
        files = [f for f in os.listdir(BENIGN_DIR) if f.endswith(".pcap")]
        print(f"\n--- Found {len(files)} Benign files ---")
        for f in files:
            wm = WindowManager(window_size=WINDOW_SIZE)
            process_pcap(os.path.join(BENIGN_DIR, f), benign_writer, "benign", wm)

    if os.path.exists(MAL_DIR):
        files = [f for f in os.listdir(MAL_DIR) if f.endswith(".pcap")]
        print(f"\n--- Found {len(files)} Malicious files ---")
        for f in files:
            wm = WindowManager(window_size=WINDOW_SIZE)
            process_pcap(os.path.join(MAL_DIR, f), malicious_writer, "malicious", wm)

    benign_file.close()
    malicious_file.close()
    print("\n[*] Dataset generation complete.")

if __name__ == "__main__":
    main()