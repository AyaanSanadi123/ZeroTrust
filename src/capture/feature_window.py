from collections import defaultdict
import numpy as np
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP
from scapy.layers.dns import DNS, DNSQR

def entropy(values):
    """Calculate entropy of a list of values."""
    if not values:
        return 0.0
    _, counts = np.unique(values, return_counts=True)
    probs = counts / counts.sum()
    return float(-(probs * np.log2(probs)).sum())


class FeatureWindow:
    """
    Aggregates features per MAC address over a fixed window of packets.
    Updated to include High-Signal Features: Jitter, Variance, and Ratios.
    """

    def __init__(self):
        self.devices = defaultdict(lambda: {
            # Basic counts
            "packets": 0,
            "bytes": 0,

            # Protocol counters
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "arp": 0,

            # IP & TTL
            "ttl_values": [],
            "src_ips": set(),
            "last_src_ip": None,
            "ip_change_count": 0,

            # Destination behavior
            "dest_ips": set(),
            "dest_ports": [],

            # TCP flags
            "syn_count": 0,
            "ack_count": 0,

            # DNS
            "dns_query_count": 0,
            "dns_domains": set(),

            # Flow tuples
            "flows": set(),
            
            # --- NEW: Storage for High-Signal Features ---
            "pkt_sizes": [],       # To calc Variance
            "iats": [],            # To calc Jitter (Inter-Arrival Time)
            "last_pkt_time": None, # To track time gaps
        })

    # -----------------------------------------------------------------------

    def process_packet(self, pkt):
        """Process a single packet and update feature counters."""

        # NOTE: Original code filtered strict IP here. 
        # Ideally, we should allow ARP, but for your TCP attack, this is fine.
        if not pkt.haslayer(IP):
            return

        src_mac = pkt.src
        dev = self.devices[src_mac]

        ip = pkt[IP]
        
        # --- NEW: Capture High-Signal Data ---
        # 1. Packet Size Variance
        dev["pkt_sizes"].append(len(pkt))

        # 2. Jitter (Inter-Arrival Time)
        try:
            current_time = float(pkt.time)
            if dev["last_pkt_time"] is not None:
                iat = current_time - dev["last_pkt_time"]
                # Filter out duplicate timestamps (common in fast captures)
                if iat > 0:
                    dev["iats"].append(iat)
            dev["last_pkt_time"] = current_time
        except:
            pass
        # -------------------------------------

        # ---------- Basic Counters ----------
        dev["packets"] += 1
        dev["bytes"] += len(pkt)

        # ---------- IP / TTL ----------
        dev["src_ips"].add(ip.src)
        dev["dest_ips"].add(ip.dst)
        dev["ttl_values"].append(ip.ttl)

        # IP churn tracking
        if dev["last_src_ip"] is None:
            dev["last_src_ip"] = ip.src
        else:
            if ip.src != dev["last_src_ip"]:
                dev["ip_change_count"] += 1
                dev["last_src_ip"] = ip.src

        # ---------- Protocol Counters ----------
        if pkt.haslayer(TCP):
            dev["tcp"] += 1

            tcp = pkt[TCP]
            port = tcp.dport
            dev["dest_ports"].append(port)

            # TCP flags
            flags = tcp.flags
            if flags & 0x02:  # SYN
                dev["syn_count"] += 1
            if flags & 0x10:  # ACK
                dev["ack_count"] += 1

            # Flow tuple
            dev["flows"].add((ip.src, ip.dst, port, "TCP"))

        elif pkt.haslayer(UDP):
            dev["udp"] += 1

            udp = pkt[UDP]
            port = udp.dport
            dev["dest_ports"].append(port)
            dev["flows"].add((ip.src, ip.dst, port, "UDP"))

        elif pkt.haslayer(ICMP):
            dev["icmp"] += 1

            dev["flows"].add((ip.src, ip.dst, 0, "ICMP"))

        elif pkt.haslayer(ARP):
            dev["arp"] += 1

        # ---------- DNS Behavior ----------
        if pkt.haslayer(DNS) and pkt.haslayer(UDP):
            dns = pkt[DNS]

            # Count only DNS queries (QR = 0)
            if dns.qr == 0 and dns.qd is not None:
                dev["dns_query_count"] += 1
                qname = dns.qd.qname.decode(errors="ignore") if isinstance(dns.qd, DNSQR) else None
                if qname:
                    dev["dns_domains"].add(qname)

    # -----------------------------------------------------------------------

    def compute_features(self):
        """Return aggregated feature vectors for all MAC addresses."""
        rows = []

        for mac, d in self.devices.items():

            avg_pkt_size = (d["bytes"] / d["packets"]) if d["packets"] > 0 else 0
            port_entropy = entropy(d["dest_ports"])
            flow_count = len(d["flows"])
            
            # --- NEW: Calculate the High-Signal Features ---
            # 1. Packet Size Variance (std deviation)
            pkt_size_std = np.std(d["pkt_sizes"]) if d["pkt_sizes"] else 0
            
            # 2. Jitter (IAT std deviation)
            iat_std = np.std(d["iats"]) if d["iats"] else 0
            
            # 3. Ratios (Avoid div by zero)
            syn_ack_ratio = d["syn_count"] / (d["ack_count"] + 1)
            udp_ratio = d["udp"] / (d["tcp"] + 1)
            bytes_per_pkt = d["bytes"] / d["packets"] if d["packets"] > 0 else 0
            # -----------------------------------------------

            row = {
                "mac": mac,

                # Basic counts
                "packets": d["packets"],
                "bytes": d["bytes"],
                "avg_pkt_size": avg_pkt_size,

                # --- NEW KEYS MATCHING CSV_FIELDS ---
                "bytes_per_pkt": bytes_per_pkt,
                "pkt_size_std": pkt_size_std,
                "udp_ratio": udp_ratio,
                "iat_std": iat_std,
                "syn_ack_ratio": syn_ack_ratio,
                # ------------------------------------

                # Protocol mix
                "tcp": d["tcp"],
                "udp": d["udp"],
                "icmp": d["icmp"],
                "arp": d["arp"],

                # Identity features
                "unique_src_ips": len(d["src_ips"]),
                "ip_change_count": d["ip_change_count"],

                # Destination features
                "unique_dest_ips": len(d["dest_ips"]),
                "dest_port_entropy": port_entropy,

                # TCP behavior
                "syn_count": d["syn_count"],
                "ack_count": d["ack_count"],

                # Flow behavior
                "flow_count": flow_count,

                # DNS behavior
                "dns_query_count": d["dns_query_count"],
                "dns_unique_domains": len(d["dns_domains"]),

                # TTL behavior
                "ttl_std": float(np.std(d["ttl_values"])) if len(d["ttl_values"]) > 1 else 0.0,
            }

            rows.append(row)

        return rows

    # -----------------------------------------------------------------------

    def reset(self):
        """Clear counters for the next time window."""
        self.devices.clear()