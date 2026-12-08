"""Bounded, explainable observations about traffic sequences."""

from collections import Counter, OrderedDict, deque
from itertools import islice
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

    def observe(self, metadata, timestamp=None, tcp_flags=None, packet_id=None):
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
        state = self.sources.get(source)
        if state is None:
            if len(self.sources) >= self.max_sources:
                self.sources.popitem(last=False)
            state = {"events": deque(), "ports": Counter(), "syn_count": 0}
            self.sources[source] = state
        self.sources.move_to_end(source)
        events = state["events"]
        cutoff = now - self.window_seconds
        while events and events[0][0] < cutoff:
            self._remove_oldest(state)
        flags = str(tcp_flags or "").upper()
        syn_only = "S" in flags and "A" not in flags and "R" not in flags
        # Count attempted destination ports, not ephemeral client ports on
        # response packets or ports used by established connections.
        port = metadata.get("dport") if metadata.get("protocol") == "TCP" and syn_only else None
        if len(events) >= self.max_events:
            self._remove_oldest(state)
        events.append((now, port, syn_only, packet_id))
        if port not in (None, ""):
            state["ports"][port] += 1
        if syn_only:
            state["syn_count"] += 1
        findings = []
        evidence_ids = [str(item[3]) for item in reversed(list(islice(reversed(events), 8))) if item[3] is not None]
        evidence = (" Evidence packet IDs: {}{}".format(
            ", ".join(evidence_ids),
            " (recent sample)" if len(events) > len(evidence_ids) else "")
            if evidence_ids else "")
        if len(events) >= self.rate_threshold:
            findings.append(f"Heuristic: {len(events)} packets from {source} in the last {self.window_seconds:g} seconds (high rate threshold: {self.rate_threshold}).{evidence}")
        distinct_ports = len(state["ports"])
        if distinct_ports >= self.port_threshold:
            findings.append(f"Heuristic: {source} sent SYN attempts to {distinct_ports} distinct TCP destination ports in the last {self.window_seconds:g} seconds; inspect responses and authorization.{evidence}")
        syn_count = state["syn_count"]
        if syn_count >= self.syn_threshold:
            findings.append(f"Heuristic: {syn_count} TCP SYN attempts from {source} in the last {self.window_seconds:g} seconds; inspect responses before interpreting intent.{evidence}")
        return findings

    @staticmethod
    def _remove_oldest(state):
        _, port, syn_only, _ = state["events"].popleft()
        if port not in (None, ""):
            state["ports"][port] -= 1
            if state["ports"][port] <= 0:
                del state["ports"][port]
        if syn_only:
            state["syn_count"] -= 1
