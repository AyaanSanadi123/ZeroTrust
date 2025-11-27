# src/stateful/stateful_engine.py

from collections import deque, defaultdict
import numpy as np

class StatefulEngine:
    """
    Stateful drift detector using per-MAC history.
    Detects slow anomalies that stateless rules miss.
    """

    def __init__(self,
                 history_windows=5,
                 packet_increase_factor=3.0,
                 bytes_increase_factor=3.0,
                 syn_increase_factor=3.0,
                 flow_increase_factor=3.0,
                 rising_windows_threshold=3):

        self.history_windows = history_windows
        self.packet_increase_factor = packet_increase_factor
        self.bytes_increase_factor = bytes_increase_factor
        self.syn_increase_factor = syn_increase_factor
        self.flow_increase_factor = flow_increase_factor
        self.rising_windows_threshold = rising_windows_threshold

        self.hist = defaultdict(lambda: deque(maxlen=self.history_windows))

    def add_and_evaluate(self, mac, row):
        """
        Add new window values and evaluate for drift.
        Returns ("OK", None) or ("SUSPICIOUS", [reasons])
        """

        snapshot = {
            "packets": int(row.get("packets", 0)),
            "bytes": int(row.get("bytes", 0)),
            "syn_count": int(row.get("syn_count", 0)),
            "flow_count": int(row.get("flow_count", row.get("flows", 0))),
        }

        h = self.hist[mac]
        h.append(snapshot)

        if len(h) < 2:
            return ("OK", None)

        reasons = []

        # ------ MEDIAN RATIO DRIFT CHECK ------
        prev_list = list(h)[:-1]
        latest = snapshot

        def median_safe(vals):
            m = float(np.median(vals))
            return m if m > 0 else 1.0

        # packets
        m_packets = median_safe([p["packets"] for p in prev_list])
        if latest["packets"] > m_packets * self.packet_increase_factor:
            reasons.append(f"packet rise: now={latest['packets']} baseline={m_packets:.1f}")

        # bytes
        m_bytes = median_safe([p["bytes"] for p in prev_list])
        if latest["bytes"] > m_bytes * self.bytes_increase_factor:
            reasons.append(f"bytes rise: now={latest['bytes']} baseline={m_bytes:.1f}")

        # syn_count
        m_syn = median_safe([p["syn_count"] for p in prev_list])
        if latest["syn_count"] > m_syn * self.syn_increase_factor:
            reasons.append(f"syn rise: now={latest['syn_count']} baseline={m_syn:.1f}")

        # flow_count
        m_flow = median_safe([p["flow_count"] for p in prev_list])
        if latest["flow_count"] > m_flow * self.flow_increase_factor:
            reasons.append(f"flow rise: now={latest['flow_count']} baseline={m_flow:.1f}")

        # ------ MONOTONIC PACKET GROWTH CHECK ------
        min_growth_ratio = 1.25
        min_absolute_growth = 100

        if len(h) >= self.rising_windows_threshold + 1:
            last_k = list(h)[-(self.rising_windows_threshold + 1):]
            increases = 0

            for i in range(1, len(last_k)):
                prev = last_k[i - 1]["packets"]
                curr = last_k[i]["packets"]

                if curr > prev:
                    if curr >= prev * min_growth_ratio or (curr - prev) >= min_absolute_growth:
                        increases += 1

            if increases >= self.rising_windows_threshold:
                reasons.append(
                    f"significant monotonic packet increase over {self.rising_windows_threshold} windows"
                )

        if reasons:
            return ("SUSPICIOUS", reasons)

        return ("OK", None)

    def clear(self):
        self.hist.clear()
