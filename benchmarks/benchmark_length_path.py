"""Compare preallocated Scapy metadata parsing with the prior length calls."""

import argparse
import json
import statistics
import time

from benchmarks.benchmark_pipeline import build_packets
from core.parser import get_packet_metadata, packet_length


def measure(count=1000, repeats=6):
    packets = build_packets(count)
    samples = {"current": [], "previous": []}

    def current():
        for packet in packets:
            get_packet_metadata(packet)

    def previous():
        for packet in packets:
            packet_length(packet)
            packet_length(packet)
            get_packet_metadata(packet)

    for index in range(repeats):
        order = (("current", current), ("previous", previous)) if index % 2 == 0 else (
            ("previous", previous), ("current", current))
        for name, action in order:
            started = time.perf_counter()
            action()
            samples[name].append(time.perf_counter() - started)
    return {"packets": count, "samples_seconds": samples,
            "median_seconds": {name: statistics.median(values) for name, values in samples.items()},
            "scope": "preallocated synthetic Scapy packets; excludes Tk, capture, and counters"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--packets", type=int, default=1000)
    parser.add_argument("--repeats", type=int, default=6)
    args = parser.parse_args()
    print(json.dumps(measure(args.packets, args.repeats), indent=2))
