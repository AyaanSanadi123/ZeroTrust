import numpy as np
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP
from scapy.layers.dns import DNS, DNSQR
from collections import defaultdict, Counter
import math

class PacketFeatureExtractor:
    def __init__(self):
        self.reset()

    def reset(self):
        """Resets the counters for a new window."""
        self.devices = defaultdict(lambda: {
            "packets": 0,
            "bytes": 0,
            "tcp": 0, "udp": 0, "icmp": 0, "arp": 0,
            "syn_count": 0, "ack_count": 0,
            "unique_src_ips": set(),
            "unique_dest_ips": set(),
            "dest_ports": [],
            "dns_query_count": 0,
            "dns_unique_domains": set(),
            "ttl_values": [],
            "flows": set(),
            
            # High-Signal Storage
            "pkt_sizes": [],
            "iats": [],
            "last_pkt_time": None
        })

    def process_packet(self, pkt):
        """Updates stats for the specific source MAC of the packet."""
        if not hasattr(pkt, 'src'):
            return 
            
        mac = pkt.src
        d = self.devices[mac] 

        # 1. Basic Stats
        d["packets"] += 1
        pkt_len = len(pkt)
        d["bytes"] += pkt_len
        d["pkt_sizes"].append(pkt_len)

        # 2. Jitter
        try:
            ts = float(pkt.time)
            if d["last_pkt_time"] is not None:
                iat = ts - d["last_pkt_time"]
                if iat > 0:
                    d["iats"].append(iat)
            d["last_pkt_time"] = ts
        except:
            pass

        # 3. Layer Analysis
        if pkt.haslayer(IP):
            ip = pkt[IP]
            d["unique_src_ips"].add(ip.src)
            d["unique_dest_ips"].add(ip.dst)
            d["ttl_values"].append(ip.ttl)
            
            proto = "OTHER"
            sport, dport = 0, 0

            if pkt.haslayer(TCP):
                d["tcp"] += 1
                proto = "TCP"
                tcp = pkt[TCP]
                sport, dport = tcp.sport, tcp.dport
                d["dest_ports"].append(dport)
                if tcp.flags & 0x02: d["syn_count"] += 1
                if tcp.flags & 0x10: d["ack_count"] += 1

            elif pkt.haslayer(UDP):
                d["udp"] += 1
                proto = "UDP"
                udp = pkt[UDP]
                sport, dport = udp.sport, udp.dport
                d["dest_ports"].append(dport)
                if pkt.haslayer(DNS) and pkt.haslayer(UDP):
                    dns = pkt[DNS]
                    if dns.qr == 0 and dns.qd:
                        d["dns_query_count"] += 1
                        try:
                            qname = dns.qd.qname.decode(errors='ignore')
                            d["dns_unique_domains"].add(qname)
                        except:
                            pass

            elif pkt.haslayer(ICMP):
                d["icmp"] += 1
                proto = "ICMP"
            
            d["flows"].add((ip.src, ip.dst, sport, dport, proto))
        
        elif pkt.haslayer(ARP):
            d["arp"] += 1

    def compute_features(self):
        """
        Returns a LIST of dictionaries (one per device).
        """
        rows = []  # <--- WE MUST RETURN THIS LIST
        
        for mac, d in self.devices.items():
            # Noise Filter (Must match training logic)
            if d["packets"] < 5:
                continue

            # Math
            pkt_size_std = np.std(d["pkt_sizes"]) if d["pkt_sizes"] else 0
            iat_std = np.std(d["iats"]) if d["iats"] else 0
            
            syn = d["syn_count"]
            ack = d["ack_count"]
            syn_ack_ratio = syn / (ack + 1)
            
            tcp = d["tcp"]
            udp = d["udp"]
            udp_ratio = udp / (tcp + 1)
            
            bytes_per_pkt = d["bytes"] / d["packets"]
            avg_pkt_size = np.mean(d["pkt_sizes"]) if d["pkt_sizes"] else 0
            
            if not d["dest_ports"]:
                dest_port_entropy = 0.0
            else:
                counts = Counter(d["dest_ports"])
                total = len(d["dest_ports"])
                probs = [c/total for c in counts.values()]
                dest_port_entropy = -sum(p * math.log2(p) for p in probs)

            ttl_std = np.std(d["ttl_values"]) if d["ttl_values"] else 0

            # Build Dictionary
            row = {
                "mac": mac,
                "packets": d["packets"],
                "bytes": d["bytes"],
                "avg_pkt_size": avg_pkt_size,
                "tcp": d["tcp"],
                "udp": d["udp"],
                "icmp": d["icmp"],
                "arp": d["arp"],
                "unique_src_ips": len(d["unique_src_ips"]),
                "ip_change_count": 0,
                "unique_dest_ips": len(d["unique_dest_ips"]),
                "dest_port_entropy": dest_port_entropy,
                "syn_count": d["syn_count"],
                "ack_count": d["ack_count"],
                "flow_count": len(d["flows"]),
                "dns_query_count": d["dns_query_count"],
                "dns_unique_domains": len(d["dns_unique_domains"]),
                "ttl_std": ttl_std,
                "bytes_per_pkt": bytes_per_pkt,
                "pkt_size_std": pkt_size_std,
                "udp_ratio": udp_ratio,
                "iat_std": iat_std,
                "syn_ack_ratio": syn_ack_ratio
            }
            rows.append(row) # Add dict to list
            
        return rows # <--- CRITICAL: Return the list, not the dict