class StatefulEngine:
    """
    Tracks long-term state across multiple windows.
    (e.g., Is this host persistently generating heavy traffic?)
    """
    def __init__(self):
        self.hosts = {}

    def add_and_evaluate(self, mac, row):
        """
        Updates the state for a MAC address and checks for multi-window anomalies.
        
        Args:
            mac: The MAC address identifier.
            row: The dictionary of features (window summary).
            
        Returns:
            (status, reasons) -> e.g. ("OK", []) or ("MALICIOUS", ["High volume over time"])
        """
        # Ensure we have a string key
        mac_key = str(mac)
        
        if mac_key not in self.hosts:
            self.hosts[mac_key] = {
                "window_count": 0,
                "total_packets": 0
            }
        
        # Update history
        host = self.hosts[mac_key]
        host["window_count"] += 1
        host["total_packets"] += row.get("packets", 0)
        
        reasons = []

        # Placeholder logic:
        # Since we are relying on the Isolation Forest (ML) for the heavy lifting,
        # we can keep this permissive ("OK") so we don't accidentally drop data.
        # If you wanted to block persistent offenders, you would add logic here.
        
        return "OK", reasons