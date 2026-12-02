"""Synthetic V3 heuristic and explanation benchmark; no live capture or model."""

import argparse
import json
import platform
import time
import tracemalloc

from core.behavioral_heuristics import BehavioralHeuristics
from core.packet_intelligence import interpret_packet


def measure(count):
    detector = BehavioralHeuristics()
    rows = []
    start = time.perf_counter()
    tracemalloc.start()
    for index in range(count):
        row = {"id": index + 1, "src": f"192.0.2.{index % 250 + 1}",
               "dst": "198.51.100.1", "protocol": "TCP", "sport": 10000 + index % 50000,
               "dport": 80, "length": 60, "ai_result": {"available": False}}
        row["heuristic_findings"] = detector.observe(row, timestamp=1700000000 + index / 1000, tcp_flags="A")
        rows.append(row)
    heuristic_elapsed = time.perf_counter() - start
    heuristic_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    start = time.perf_counter()
    for row in rows:
        interpret_packet(row, {}, "Beginner")
    explanation_elapsed = time.perf_counter() - start
    return {"packets": count, "heuristic_seconds": round(heuristic_elapsed, 6),
            "explanation_seconds": round(explanation_elapsed, 6),
            "explanation_microseconds_per_packet": round(explanation_elapsed * 1e6 / count, 3),
            "heuristic_python_allocation_peak_bytes": heuristic_peak,
            "memory_scope": "Python allocations with prebuilt row list included; no GUI or packet objects"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scales", nargs="+", type=int, default=[1000, 10000, 50000])
    args = parser.parse_args()
    if any(count <= 0 for count in args.scales):
        parser.error("scales must be positive")
    print(json.dumps({"python": platform.python_version(), "results": [measure(n) for n in args.scales]}, indent=2))
