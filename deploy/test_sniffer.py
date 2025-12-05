# deploy/test_sniffer.py
from scapy.all import sniff, get_if_list, conf

def test_capture():
    print("------------------------------------------------")
    print("🕵️  NETWORK INTERFACE DIAGNOSTIC")
    print("------------------------------------------------")
    
    # 1. List all available interfaces
    print(f"[*] Scapy thinks your default interface is: {conf.iface}")
    print("[*] Available interfaces:")
    for iface in get_if_list():
        print(f"    - {iface}")
    
    print("\n------------------------------------------------")
    print("🧪 STARTING TEST CAPTURE (10 Packets)...")
    print("------------------------------------------------")
    
    # 2. Try to capture 10 packets on the default interface
    try:
        # We set store=True so we can count them
        packets = sniff(count=10, timeout=10)
    except Exception as e:
        print(f"❌ CRITICAL ERROR: Sniff failed. {e}")
        return

    # 3. Report Results
    if len(packets) > 0:
        print(f"✅ SUCCESS! Captured {len(packets)} packets.")
        print("Sample Packet Summary:")
        print(packets[0].summary())
    else:
        print("⚠️  WARNING: Captured 0 packets.")
        print("POSSIBLE FIXES:")
        print("1. Are you running as Admin/Root?")
        print("2. Is Npcap installed in 'WinPcap API-compatible Mode'?")
        print("3. Scapy might be listening on the wrong interface (e.g., Loopback).")

if __name__ == "__main__":
    test_capture()