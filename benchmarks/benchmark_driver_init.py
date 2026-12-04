"""Measure Tk responsiveness while Scapy initializes capture interfaces."""

import json
import threading
import time
import tkinter as tk

from core.scapy_bootstrap import ensure_capture_ready


def main(duration=4.0):
    root = tk.Tk()
    root.withdraw()
    state = {}

    def initialize():
        state["started"] = time.perf_counter()
        try:
            ensure_capture_ready()
            state["status"] = "ready"
        except Exception as exc:
            state["status"] = type(exc).__name__
            state["error"] = str(exc)
        finally:
            state["finished"] = time.perf_counter()

    worker = threading.Thread(target=initialize, daemon=True)
    worker.start()
    gaps = []
    previous = time.perf_counter()
    deadline = previous + duration
    while time.perf_counter() < deadline:
        root.update()
        now = time.perf_counter()
        gaps.append(now - previous)
        previous = now
        time.sleep(0.02)
    root.destroy()
    print(json.dumps({"worker_alive_after_seconds": worker.is_alive(),
                      "duration_seconds": duration, "max_tk_update_gap_seconds": max(gaps),
                      "driver_init_seconds": state.get("finished", 0) - state["started"]
                      if "finished" in state else None,
                      "driver_status": state.get("status", "still_running"),
                      "driver_error": state.get("error")}, indent=2))


if __name__ == "__main__":
    main()
