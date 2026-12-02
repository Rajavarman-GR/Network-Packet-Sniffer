"""Measure normal desktop startup in fresh processes without capture."""

import argparse
import json
import statistics
import subprocess
import sys
import time

STARTED = time.perf_counter()


def child():
    import psutil
    import tkinter as tk
    from gui.main_window import PacketSnifferApp

    imports_done = time.perf_counter()
    root = tk.Tk()
    root.withdraw()
    app = PacketSnifferApp(root)
    root.update()
    ready = time.perf_counter()
    result = {"imports_seconds": imports_done - STARTED, "tk_init_seconds": ready - imports_done,
              "ready_seconds": ready - STARTED, "rss_bytes": psutil.Process().memory_info().rss,
              "joblib_loaded": "joblib" in sys.modules, "sklearn_loaded": "sklearn" in sys.modules}
    app.on_closing()
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()
    if args.child:
        child()
        return
    samples = []
    for _ in range(args.repeats):
        try:
            output = subprocess.check_output([sys.executable, "-m", "benchmarks.benchmark_startup",
                                              "--child"], text=True, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            print(json.dumps({"startup": "timeout", "timeout_seconds": args.timeout,
                              "completed_samples": samples}, indent=2))
            return
        samples.append(json.loads(output))
    print(json.dumps({"samples": samples, "median": {key: statistics.median(s[key] for s in samples)
                    for key in ("imports_seconds", "tk_init_seconds", "ready_seconds", "rss_bytes")},
                    "note": "first and later fresh-process runs; OS cold cache not controlled"}, indent=2))


if __name__ == "__main__":
    main()
