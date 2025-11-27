# build_dataset.py

import os
import csv
import json
from scapy.utils import PcapReader
from src.capture.window_manager import WindowManager
from src.rules.rules import RuleEngine
from src.stateful.stateful_engine import StatefulEngine

PCAP_DIR = "data/pcaps"
OUT_DIR = "data/dataset"

os.makedirs(OUT_DIR, exist_ok=True)

WINDOW_SIZE = 30

CSV_FIELDS = [
    "mac", "packets", "bytes", "avg_pkt_size",
    "tcp", "udp", "icmp", "arp",
    "unique_src_ips", "ip_change_count",
    "unique_dest_ips", "dest_port_entropy",
    "syn_count", "ack_count",
    "flow_count",
    "dns_query_count", "dns_unique_domains",
    "ttl_std",
    "label", "reasons", "extras"
]

def normalize_row(row):
    out = {}
    for f in CSV_FIELDS:
        if f == "reasons":
            r = row.get("reasons")
            out["reasons"] = ";".join(r) if isinstance(r, list) else ""
        elif f == "extras":
            extra = {k: v for k, v in row.items() if k not in CSV_FIELDS}
            out["extras"] = json.dumps(extra) if extra else ""
        else:
            out[f] = row.get(f, "")
    return out


def process_pcap(pcap_path, benign_writer, malicious_writer, rule_engine, stateful_engine, wm):
    print(f"[+] Processing {pcap_path}")
    reader = PcapReader(pcap_path)

    for pkt in reader:
        rows = wm.add_packet(pkt)
        if not rows:
            continue

        for row in rows:
            print("\n[DEBUG ROW FROM WINDOW]")
            print(row)
            mac = row["mac"]

            # 1 — Stateless check
            s_status, s_reasons = rule_engine.evaluate(row)
            if s_status != "OK":
                row["label"] = "malicious"
                row["reasons"] = s_reasons
                malicious_writer.writerow(normalize_row(row))
                continue

            # 2 — Stateful check
            st_status, st_reasons = stateful_engine.add_and_evaluate(mac, row)
            if st_status != "OK":
                row["label"] = "malicious"
                row["reasons"] = st_reasons
                malicious_writer.writerow(normalize_row(row))
                continue

            # BENIGN ROW
            row["label"] = "benign"
            row["reasons"] = []
            benign_writer.writerow(normalize_row(row))

    reader.close()


def main():
    rule_engine = RuleEngine()
    stateful_engine = StatefulEngine()
    wm = WindowManager(window_size=WINDOW_SIZE)

    benign_file = open(os.path.join(OUT_DIR, "benign.csv"), "w", newline="")
    malicious_file = open(os.path.join(OUT_DIR, "malicious.csv"), "w", newline="")

    benign_writer = csv.DictWriter(benign_file, fieldnames=CSV_FIELDS)
    malicious_writer = csv.DictWriter(malicious_file, fieldnames=CSV_FIELDS)

    benign_writer.writeheader()
    malicious_writer.writeheader()

    pcaps = [p for p in os.listdir(PCAP_DIR) if p.endswith(".pcap")]
    print("[+] PCAPs found:", pcaps)

    for p in pcaps:
        process_pcap(
            os.path.join(PCAP_DIR, p),
            benign_writer,
            malicious_writer,
            rule_engine,
            stateful_engine,
            wm,
        )

    benign_file.close()
    malicious_file.close()


if __name__ == "__main__":
    main()
