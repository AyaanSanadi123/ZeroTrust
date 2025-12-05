import numpy as np

class FeatureExtractor:
    """
    Aggregates packet stats into a windowed feature vector.
    Now includes High-Signal features: Jitter (iat_std), Ratios, and Variance.
    """
    def __init__(self):
        self.stats = {
            "packets": 0,
            "bytes": 0,
            "tcp": 0, "udp": 0, "icmp": 0, "arp": 0,
            "syn": 0, "ack": 0, "fin": 0,
            "unique_src_ips": set(),
            "unique_dest_ips": set(),
            "dns_query_count": 0,
            "dns_unique_domains": set(),
        }
        self.mac = None
        # --- NEW: Lists for Variance/Jitter ---
        self.packet_sizes = []
        self.global_iats = []
        self.last_pkt_time = None
        self.ip_changes = 0
        self.last_src_ip = None
        self.dest_ports = []
        self.ttl_values = []

    def update(self, packet):
        # 1. Basic Counters
        self.stats["packets"] += 1
        length = len(packet)
        self.stats["bytes"] += length
        
        # --- NEW: Track Packet Size for Variance ---
        self.packet_sizes.append(length)

        # --- NEW: Track Global Inter-Arrival Time (Jitter) ---
        try:
            # Scapy packet time is distinct from system time
            current_time = float(packet.time)
            if self.last_pkt_time is not None:
                iat = current_time - self.last_pkt_time
                if iat > 0:
                    self.global_iats.append(iat)
            self.last_pkt_time = current_time
        except Exception:
            pass

        # 2. Layer Analysis
        if packet.haslayer('IP'):
            ip = packet.getlayer('IP')
            src = ip.src
            dst = ip.dst
            self.stats["unique_src_ips"].add(src)
            self.stats["unique_dest_ips"].add(dst)
            self.ttl_values.append(ip.ttl)
            
            if self.last_src_ip is not None and src != self.last_src_ip:
                self.ip_changes += 1
            self.last_src_ip = src

        if packet.haslayer('TCP'):
            self.stats["tcp"] += 1
            tcp = packet.getlayer('TCP')
            self.dest_ports.append(tcp.dport)
            flags = tcp.flags
            # Scapy flags can be checked via bitmask or string
            if 'S' in str(flags): self.stats["syn"] += 1
            if 'A' in str(flags): self.stats["ack"] += 1
            if 'F' in str(flags): self.stats["fin"] += 1
            
        elif packet.haslayer('UDP'):
            self.stats["udp"] += 1
            if packet.haslayer('DNS'):
                self.stats["dns_query_count"] += 1
                # (Simple extraction of DNS qname if available)
                try:
                    if packet.haslayer('DNSQR'):
                        qname = packet.getlayer('DNSQR').qname
                        self.stats["dns_unique_domains"].add(qname)
                except:
                    pass

        elif packet.haslayer('ICMP'):
            self.stats["icmp"] += 1
        elif packet.haslayer('ARP'):
            self.stats["arp"] += 1

    def finalize(self):
        """
        Calculates final stats and returns a DICTIONARY matching CSV_FIELDS.
        """
        total_pkts = self.stats["packets"] if self.stats["packets"] > 0 else 1
        
        # 1. Packet Size Variance
        pkt_size_std = np.std(self.packet_sizes) if self.packet_sizes else 0
        avg_pkt_size = np.mean(self.packet_sizes) if self.packet_sizes else 0
        
        # 2. Jitter (IAT Standard Deviation)
        iat_std = np.std(self.global_iats) if self.global_iats else 0
        
        # 3. Ratios
        syn = self.stats["syn"]
        ack = self.stats["ack"]
        syn_ack_ratio = syn / (ack + 1)
        
        tcp_c = self.stats["tcp"]
        udp_c = self.stats["udp"]
        udp_ratio = udp_c / (tcp_c + 1)
        
        bytes_per_pkt = self.stats["bytes"] / total_pkts

        # 4. Entropy (Dest Port)
        # Simple Shannon entropy of destination ports
        import math
        from collections import Counter
        if not self.dest_ports:
            dest_port_entropy = 0
        else:
            counts = Counter(self.dest_ports)
            total = len(self.dest_ports)
            dest_port_entropy = -sum((c/total) * math.log2(c/total) for c in counts.values())

        ttl_std = np.std(self.ttl_values) if self.ttl_values else 0

        # Return Dictionary
        return {
            "mac": "00:00:00:00:00:00", # Placeholder, updated by WindowManager usually
            "packets": self.stats["packets"],
            "bytes": self.stats["bytes"],
            
            # -- The High Signal Features --
            "avg_pkt_size": avg_pkt_size,
            "pkt_size_std": pkt_size_std,
            "bytes_per_pkt": bytes_per_pkt,
            "iat_std": iat_std,
            "syn_ack_ratio": syn_ack_ratio,
            "udp_ratio": udp_ratio,
            
            # -- Standard Features --
            "tcp": self.stats["tcp"],
            "udp": self.stats["udp"],
            "icmp": self.stats["icmp"],
            "arp": self.stats["arp"],
            "unique_src_ips": len(self.stats["unique_src_ips"]),
            "ip_change_count": self.ip_changes,
            "unique_dest_ips": len(self.stats["unique_dest_ips"]),
            "dest_port_entropy": dest_port_entropy,
            "syn_count": syn,
            "ack_count": ack,
            "flow_count": 0, # Placeholder if not tracked here
            "dns_query_count": self.stats["dns_query_count"],
            "dns_unique_domains": len(self.stats["dns_unique_domains"]),
            "ttl_std": ttl_std
        }

class RuleEngine:
    """
    Stateless rule checks.
    """
    def __init__(self):
        pass

    def evaluate(self, row):
        """
        Checks a finalized row against hard-coded threshold rules.
        Returns: (status, list_of_reasons)
        """
        reasons = []
        
        # Example Rule 1: Massive SYN Flood
        if row.get('syn_count', 0) > 1000 and row.get('ack_count', 0) < 10:
            reasons.append("High SYN/ACK imbalance")

        # Example Rule 2: UDP Flood
        if row.get('udp', 0) > 2000 and row.get('tcp', 0) < 5:
            reasons.append("Massive UDP Volume")
            
        if reasons:
            return "MALICIOUS", reasons
            
        return "OK", []