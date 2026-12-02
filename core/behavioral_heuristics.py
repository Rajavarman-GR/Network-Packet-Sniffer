"""Bounded, explainable observations about traffic sequences."""

from collections import OrderedDict, deque
import math
import time


class BehavioralHeuristics:
    def __init__(self, window_seconds=10, max_sources=4096, max_events=5000,
                 rate_threshold=100, port_threshold=12, syn_threshold=12):
        self.window_seconds = max(1, float(window_seconds))
        self.max_sources = max(1, int(max_sources))
        self.max_events = max(2, int(max_events))
        self.rate_threshold = max(2, int(rate_threshold))
        self.port_threshold = max(2, int(port_threshold))
        self.syn_threshold = max(2, int(syn_threshold))
        self.sources = OrderedDict()

    def clear(self):
        self.sources.clear()

    def observe(self, metadata, timestamp=None, tcp_flags=None):
        metadata = metadata if isinstance(metadata, dict) else {}
        source = str(metadata.get("src") or "")
        if not source:
            return []
        try:
            now = float(time.time() if timestamp is None else timestamp)
        except (TypeError, ValueError, OverflowError):
            return []
        if not math.isfinite(now):
            return []
        events = self.sources.get(source)
        if events is None:
            if len(self.sources) >= self.max_sources:
                self.sources.popitem(last=False)
            events = deque(maxlen=self.max_events)
            self.sources[source] = events
        self.sources.move_to_end(source)
        cutoff = now - self.window_seconds
        while events and events[0][0] < cutoff:
            events.popleft()
        port = metadata.get("dport") if metadata.get("protocol") == "TCP" else None
        flags = str(tcp_flags or "").upper()
        syn_only = "S" in flags and "A" not in flags and "R" not in flags
        events.append((now, port, syn_only))
        findings = []
        if len(events) >= self.rate_threshold:
            findings.append(f"Heuristic: {len(events)} packets from {source} in the last {self.window_seconds:g} seconds (high rate threshold: {self.rate_threshold}).")
        distinct_ports = {item[1] for item in events if item[1] not in (None, "")}
        if len(distinct_ports) >= self.port_threshold:
            findings.append(f"Heuristic: {source} contacted {len(distinct_ports)} distinct TCP destination ports in the last {self.window_seconds:g} seconds; inspect for scan-like behavior.")
        syn_count = sum(item[2] for item in events)
        if syn_count >= self.syn_threshold:
            findings.append(f"Heuristic: {syn_count} TCP SYN attempts from {source} in the last {self.window_seconds:g} seconds; inspect responses before interpreting intent.")
        return findings
