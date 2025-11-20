from src.capture.pcap_reader import load_pcap

packets = load_pcap("data/pcaps/sample.pcap")

pkt = packets[0]

print("Layers:", pkt.layers())
print("Source MAC:", pkt.src)
print("Dest MAC:", pkt.dst)

if pkt.haslayer("IP"):
    print("Src IP:", pkt["IP"].src)
    print("Dst IP:", pkt["IP"].dst)

if pkt.haslayer("TCP"):
    print("TCP Flags:", pkt["TCP"].flags)
