# src/capture/feature_window.py

from collections import defaultdict
import numpy as np
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP

class FeatureWindow:
    """
    Aggregates features per MAC address over a fixed window of packets.
    This converts raw packets into numerical feature vectors suitable for ML.
    """

    def __init__(self):
        # Dictionary keyed by MAC address
        self.devices = defaultdict(lambda: {
            "packets": 0,
            "bytes": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "arp": 0,
            "dest_ips": set(),
            "ttl_values": [],
            "syn_count": 0,
            "ack_count": 0,
        })

    def process_packet(self, pkt):
        """
        Process a single packet and update feature counters.
        """
        # We require Ethernet + IP layer for most features
        if not pkt.haslayer(IP):
            return
        
        src_mac = pkt.src
        dev = self.devices[src_mac]
        
        # Basic packet counters
        dev["packets"] += 1
        dev["bytes"] += len(pkt)

        # Extract IP-level features
        ip = pkt[IP]
        dev["dest_ips"].add(ip.dst)
        dev["ttl_values"].append(ip.ttl)

        # Protocol counters
        if pkt.haslayer(TCP):
            dev["tcp"] += 1
            flags = pkt[TCP].flags

            # SYN flag = 0x02
            if flags & 0x02:
                dev["syn_count"] += 1
            # ACK flag = 0x10
            if flags & 0x10:
                dev["ack_count"] += 1

        elif pkt.haslayer(UDP):
            dev["udp"] += 1

        elif pkt.haslayer(ICMP):
            dev["icmp"] += 1

        elif pkt.haslayer(ARP):
            dev["arp"] += 1

    def compute_features(self):
        """
        Return aggregated feature vectors for all MAC addresses.
        Each row is one device's feature vector for the window.
        """
        rows = []

        for mac, d in self.devices.items():

            # Compute numerical features
            row = {
                "mac": mac,
                "packets": d["packets"],
                "bytes": d["bytes"],
                "tcp": d["tcp"],
                "udp": d["udp"],
                "icmp": d["icmp"],
                "arp": d["arp"],
                "unique_dest_ips": len(d["dest_ips"]),
                "ttl_std": float(np.std(d["ttl_values"])) if len(d["ttl_values"]) > 1 else 0.0,
                "syn_count": d["syn_count"],
                "ack_count": d["ack_count"],
            }

            rows.append(row)

        return rows

    def reset(self):
        """
        Clears stored counters for the next window.
        """
        self.devices.clear()
