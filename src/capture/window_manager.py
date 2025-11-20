# src/capture/window_manager.py

import time
from src.capture.feature_window import FeatureWindow

class WindowManager:
    def __init__(self, window_size=30):
        self.window_size = window_size
        self.current_window = FeatureWindow()
        self.window_start_ts = None

    def add_packet(self, pkt):
        """
        Returns list of rows when a window ends, or None when still in-window.
        """
        if not hasattr(pkt, "time"):
            return None

        ts = pkt.time

        # First-ever packet
        if self.window_start_ts is None:
            self.window_start_ts = ts

        # Rotate window
        if ts - self.window_start_ts >= self.window_size:
            rows = self.current_window.compute_features()
            self.current_window.reset()

            # advance window
            self.window_start_ts = ts

            return rows

        # Add packet to current feature window
        self.current_window.process_packet(pkt)
        return None

    def flush(self):
        """
        At end of PCAP, return final partial window.
        """
        if self.window_start_ts is None:
            return []

        rows = self.current_window.compute_features()
        self.current_window.reset()
        return rows
