"""Repeatable offline process and Tk resource measurements.

Run from the repository root: python -m benchmarks.benchmark_resources.
No live packets or model artifacts are created. Startup uses fresh processes;
Tk timings include event-loop servicing and are reported separately.
"""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time


def _child(mode, rows=10000):
    import scapy.main
    scapy.main.SCAPY_CACHE_FOLDER = None
    import scapy.config
    scapy.config._set_conf_sockets = lambda: None
    import scapy.all as scapy
    scapy.conf.ifaces.reload = lambda: None
    import psutil
    import tkinter as tk
    from gui.main_window import PacketSnifferApp

    process = psutil.Process()
    t0 = time.perf_counter()
    root = tk.Tk()
    root.withdraw()
    app = PacketSnifferApp(root)
    root.update()
    startup = time.perf_counter() - t0
    if mode == "startup":
        result = {"startup_seconds": startup, "idle_rss_bytes": process.memory_info().rss,
                  "joblib_loaded": "joblib" in sys.modules, "sklearn_loaded": "sklearn" in sys.modules}
    elif mode == "idle":
        cpu0 = sum(process.cpu_times()[:2])
        t1 = time.perf_counter()
        until = t1 + 3
        while time.perf_counter() < until:
            root.update()
            time.sleep(0.02)
        cpu = sum(process.cpu_times()[:2]) - cpu0
        result = {"startup_seconds": startup, "idle_cpu_core_percent": 100 * cpu / (time.perf_counter() - t1),
                  "idle_rss_bytes": process.memory_info().rss}
    else:
        app.packet_manager.set_max_packets(rows)
        for index in range(rows):
            app.packet_manager.add(None, {"timestamp": "00:00:00", "src": f"192.0.2.{index % 250 + 1}",
                "dst": "198.51.100.1", "protocol": "TCP", "sport": index + 1,
                "dport": 443, "length": 60})
        result = {"rows": rows, "retained": len(app.packet_manager), "startup_seconds": startup}
        for label, action in (("refresh", app._refresh_packet_table),
                              ("filter", lambda: (setattr(app, "search_keyword", "192.0.2.1"), app._refresh_packet_table())),
                              ("sort", lambda: app.sort_by_column("#"))):
            t1 = time.perf_counter()
            action()
            root.update_idletasks()
            result[label + "_seconds"] = time.perf_counter() - t1
        children = app.packet_table.get_children()
        if children:
            t1 = time.perf_counter()
            app.packet_table.selection_set(children[-1])
            root.update()
            result["selection_seconds"] = time.perf_counter() - t1
        result["rss_bytes"] = process.memory_info().rss
    app.on_closing()
    print(json.dumps(result))


def _parent(repeats, rows):
    import psutil
    data = {}
    for mode in ("startup", "idle", "gui"):
        samples = []
        for _ in range(repeats):
            started = time.perf_counter()
            output = subprocess.check_output([sys.executable, "-m", "benchmarks.benchmark_resources",
                                              "--child", mode, "--rows", str(rows)], text=True)
            sample = json.loads(output)
            sample["process_wall_seconds"] = time.perf_counter() - started
            samples.append(sample)
        data[mode] = {"samples": samples, "median": {key: statistics.median(s[key] for s in samples)
                    for key in samples[0] if isinstance(samples[0][key], (int, float))}}
    print(json.dumps({"platform": platform.platform(), "python": platform.python_version(),
                      "logical_cpus": psutil.cpu_count(), "repeats": repeats, "measurements": data}, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", choices=("startup", "idle", "gui"))
    parser.add_argument("--rows", type=int, default=10000)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if args.rows < 1 or args.repeats < 1:
        parser.error("rows and repeats must be positive")
    if args.child:
        _child(args.child, args.rows)
    else:
        _parent(args.repeats, args.rows)


if __name__ == "__main__":
    main()
