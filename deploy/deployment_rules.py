# deployment/deployment_rules.py

class DeploymentRules:
    def __init__(self):
        # --- THRESHOLDS ---
        self.SYN_COUNT_MAX = 100       
        self.ACK_COUNT_MIN = 10
        self.ENTROPY_MAX = 3.5
        
        # UPDATED: Raised to prevent false positives on local Wi-Fi
        self.TTL_STD_MAX = 50.0        
        
        self.PACKET_MAX = 5000
        self.DNS_MAX = 150
        self.ICMP_MAX = 50
        
        # UPDATED: Lowered to 0.01 so only "Perfect Robots" get Hard Blocked
        self.JITTER_MIN = 0.01         
        self.ROBOT_PKT_MIN = 10        

    def check_rules(self, row):
        reasons = []

        syn = row.get("syn_count", 0)
        ack = row.get("ack_count", 0)
        entropy = row.get("dest_port_entropy", 0)
        ttl_std = row.get("ttl_std", 0)
        packets = row.get("packets", 0)
        dns = row.get("dns_query_count", 0)
        icmp = row.get("icmp", 0)
        
        jitter = row.get("iat_std", 1.0) 

        # --- RULE 1: SYN FLOOD ---
        if syn > self.SYN_COUNT_MAX and ack < self.ACK_COUNT_MIN:
            reasons.append(f"Potential SYN Flood (SYN={syn}, ACK={ack})")

        # --- RULE 2: PORT SCANNING ---
        if entropy > self.ENTROPY_MAX:
            reasons.append(f"High Port Entropy ({entropy:.2f}) - Possible Scanning")

        # --- RULE 3: SPOOFING ---
        if ttl_std > self.TTL_STD_MAX:
            reasons.append(f"Unstable TTL ({ttl_std:.2f}) - Possible IP Spoofing")

        # --- RULE 4: VOLUME ANOMALY ---
        if packets > self.PACKET_MAX:
            reasons.append(f"Extreme Traffic Volume ({packets} pkts)")

        # --- RULE 5: ROBOTIC TIMING ---
        if jitter < self.JITTER_MIN and packets > self.ROBOT_PKT_MIN:
            reasons.append(f"Hard Rule: Robotic Timing Detected (Jitter {jitter:.4f}s)")

        # --- RULE 6: ICMP FLOOD ---
        if icmp > self.ICMP_MAX:
            reasons.append(f"ICMP/Ping Flood Detected ({icmp} pkts)")

        return reasons