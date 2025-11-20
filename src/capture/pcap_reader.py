from scapy.all import rdpcap

def load_pcap(path: str):
    """
    Loads a pcap file and returns a list of Scapy packet objects.
    """
    try:
        packets = rdpcap(path)
        print(f"[+] Loaded {len(packets)} packets from {path}")
        return packets
    except FileNotFoundError:
        print(f"[ERROR] File not found: {path}")
        return []
