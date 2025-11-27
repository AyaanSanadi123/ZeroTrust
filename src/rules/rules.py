# src/rules/rules.py

class RuleEngine:
    """
    Stateless rule engine with flexible thresholds.
    Returns ("OK", []) or ("SUSPICIOUS", [reasons]).
    """

    def __init__(self):
        self.LIMITS = {
            "max_unique_src_ips": 3,           # allow minor churn
            "max_ip_change": 3,                # allow small IP changes
            "max_ttl_std": 20,                 # allow moderate TTL variance
            "max_dest_port_entropy": 4.0,      # allow some port diversity
            "max_unique_dest_ips": 70,         # slightly higher than before
            "max_flow_count": 300,             # allow heavier browsing
            "max_syn_count": 120,              # allow bursts of connections
            "syn_ack_ratio": 5,                # flexible SYN/ACK imbalance
            "max_dns_query": 120,              # allow Windows/updates
            "max_dns_domains": 40,
            "max_packets": 9000,
            "max_bytes": 20_000_000,           # allow up to 20MB
            "max_icmp": 120,
        }

    def evaluate(self, row):
        reasons = []

        # Detection helpers
        def check(condition, msg):
            if condition:
                reasons.append(msg)

        # Start applying flexible rules
        check(row["unique_src_ips"] > self.LIMITS["max_unique_src_ips"],
              f"src_ip_churn={row['unique_src_ips']}")

        check(row["ip_change_count"] > self.LIMITS["max_ip_change"],
              f"ip_changes={row['ip_change_count']}")

        check(row["ttl_std"] > self.LIMITS["max_ttl_std"],
              f"ttl_std={row['ttl_std']}")

        check(row["dest_port_entropy"] > self.LIMITS["max_dest_port_entropy"],
              f"high_port_entropy={row['dest_port_entropy']}")

        check(row["unique_dest_ips"] > self.LIMITS["max_unique_dest_ips"],
              f"dest_ip_spike={row['unique_dest_ips']}")

        check(row["flow_count"] > self.LIMITS["max_flow_count"],
              f"flow_burst={row['flow_count']}")

        check(row["dns_query_count"] > self.LIMITS["max_dns_query"],
              f"dns_queries={row['dns_query_count']}")

        check(row["dns_unique_domains"] > self.LIMITS["max_dns_domains"],
              f"dns_domains={row['dns_unique_domains']}")

        check(row["syn_count"] > self.LIMITS["max_syn_count"],
              f"syn_spike={row['syn_count']}")

        if row["ack_count"] > 0:
            check(row["syn_count"] > row["ack_count"] * self.LIMITS["syn_ack_ratio"],
                  f"syn_ack_ratio={row['syn_count']}/{row['ack_count']}")
        else:
            check(row["syn_count"] > 20, "no_ACKs_but_many_SYN")

        check(row["packets"] > self.LIMITS["max_packets"],
              f"packet_burst={row['packets']}")

        check(row["bytes"] > self.LIMITS["max_bytes"],
              f"bytes_spike={row['bytes']}")

        check(row["icmp"] > self.LIMITS["max_icmp"],
              f"icmp_spike={row['icmp']}")

        if reasons:
            return "SUSPICIOUS", reasons

        return "OK", []
