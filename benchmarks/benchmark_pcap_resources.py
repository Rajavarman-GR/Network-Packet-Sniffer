"""Measure offline PCAP import ownership and RSS; generation is excluded."""

import argparse
import gc
import json
import os
import platform
import tempfile
import time
import tracemalloc

import scapy.main
scapy.main.SCAPY_CACHE_FOLDER = None
import scapy.config
scapy.config._set_conf_sockets = lambda: None
import scapy.all as scapy
scapy.conf.ifaces.reload = lambda: None
import psutil

from core.packet_manager import PacketManager
from core.parser import get_packet_metadata
from core.pcap import iter_pcap_batches


def measure(count, batch_size, retention, gc_every=0, gc_after_retention=False, gc_generation=2):
    process = psutil.Process()
    with tempfile.TemporaryDirectory(prefix="sniffer-benchmark-", dir=os.getcwd()) as directory:
        path = os.path.join(directory, "capture.pcap")
        with scapy.PcapWriter(path, sync=False) as writer:
            for index in range(count):
                writer.write(scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                             scapy.IP(src=f"192.0.2.{index % 250 + 1}", dst="198.51.100.1") /
                             scapy.UDP(sport=10000 + index % 50000, dport=53) / scapy.Raw(b"payload"))
        gc.collect()
        initial_rss = process.memory_info().rss
        peak_rss = initial_rss
        manager = PacketManager(retention)
        tracemalloc.start()
        started = time.perf_counter()
        read = 0
        gc_pauses = []
        for batch in iter_pcap_batches(path, batch_size):
            peak_rss = max(peak_rss, process.memory_info().rss)
            for packet in batch:
                manager.add(packet, get_packet_metadata(packet))
                read += 1
                if gc_every and read % gc_every == 0 and (not gc_after_retention or read >= retention):
                    gc_started = time.perf_counter()
                    gc.collect(gc_generation)
                    gc_pauses.append(time.perf_counter() - gc_started)
        elapsed = time.perf_counter() - started
        peak_rss = max(peak_rss, process.memory_info().rss)
        _, peak_python = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        retained_rss = process.memory_info().rss
        manager.clear()
        del batch
        gc.collect()
        cleared_rss = process.memory_info().rss
        return {"packets": read, "batch_size": batch_size, "retained": retention,
                "gc_every": gc_every,
                "gc_after_retention": gc_after_retention,
                "gc_generation": gc_generation,
                "gc_collections": len(gc_pauses),
                "gc_total_pause_seconds": sum(gc_pauses),
                "gc_max_pause_seconds": max(gc_pauses, default=0),
                "seconds": elapsed, "packets_per_second": read / elapsed,
                "initial_rss_bytes": initial_rss, "peak_rss_bytes": peak_rss,
                "retained_rss_bytes": retained_rss, "cleared_rss_bytes": cleared_rss,
                "python_allocation_peak_bytes": peak_python}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--packets", type=int, default=10000)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--retention", type=int, default=10000)
    parser.add_argument("--gc-every", type=int, default=0)
    parser.add_argument("--gc-after-retention", action="store_true")
    parser.add_argument("--gc-generation", type=int, choices=(0, 1, 2), default=2)
    args = parser.parse_args()
    print(json.dumps({"platform": platform.platform(), "python": platform.python_version(),
                      "result": measure(args.packets, args.batch_size, args.retention, args.gc_every,
                                        args.gc_after_retention, args.gc_generation)}, indent=2))


if __name__ == "__main__":
    main()
