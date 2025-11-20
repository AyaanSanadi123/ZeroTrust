import sys
import os

# Add the project root directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from capture.pcap_reader import load_pcap
from capture.feature_window import FeatureWindow



pcap_path = "../data/pcaps/sample.pcap"


packets = load_pcap(pcap_path)

fw = FeatureWindow()

for pkt in packets:
    fw.process_packet(pkt)

rows = fw.compute_features()

for row in rows:
    print(row)
