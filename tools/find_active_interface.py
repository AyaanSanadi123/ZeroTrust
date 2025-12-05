from scapy.all import get_if_list, get_if_addr, conf

print("Scanning for the correct interface string...")
print("-" * 50)

# Loop through all interfaces Scapy sees
for iface in get_if_list():
    try:
        # Get the IP address of this interface
        ip = get_if_addr(iface)
        
        # We are looking for the one with your IP (192.168...)
        # Ignore localhost (127.0.0.1) and empty ones (0.0.0.0)
        if ip != "0.0.0.0" and ip != "127.0.0.1":
            print(f"✅ FOUND ACTIVE INTERFACE: {iface}")
            print(f"   IP Address: {ip}")
            print(f"   --> Use this string in main.py: INTERFACE = r'{iface}'")
            print("-" * 50)
    except:
        pass