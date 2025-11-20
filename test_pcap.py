from src.capture.pcap_reader import load_pcap

pcap_path = "data/pcaps/sample.pcap"

packets = load_pcap(pcap_path)

# Print the first 5 packets
for i, pkt in enumerate(packets[:5]):
    print(f"Packet #{i+1}:")
    print(pkt.summary())
    print("---")
