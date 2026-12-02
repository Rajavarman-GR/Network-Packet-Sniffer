"""Synthetic Tk table refresh benchmark; no host capture or packet payloads."""

import json
import platform
import time
import tracemalloc

import scapy.main
scapy.main.SCAPY_CACHE_FOLDER = None
import scapy.config
scapy.config._set_conf_sockets = lambda: None
import scapy.all as scapy
scapy.conf.ifaces.reload = lambda: None

import tkinter as tk
from gui.main_window import PacketSnifferApp


def measure(count):
    root = tk.Tk()
    root.withdraw()
    app = PacketSnifferApp(root)
    try:
        app.packet_manager.set_max_packets(20000)
        for index in range(count):
            app.packet_manager.add(None, {"timestamp": f"00:00:{index % 60:02d}",
                "src": f"192.0.2.{index % 250 + 1}", "dst": "198.51.100.1", "protocol": "TCP",
                "sport": 10000 + index % 50000, "dport": 443, "length": 60})
        tracemalloc.start()
        start = time.perf_counter()
        app._refresh_packet_table()
        root.update_idletasks()
        refresh_seconds = time.perf_counter() - start
        visible = len(app.packet_table.get_children())
        assert visible == min(2000, len(app.packet_manager))
        start = time.perf_counter()
        app.sort_by_column("#")
        root.update_idletasks()
        sort_seconds = time.perf_counter() - start
        app.search_keyword = "192.0.2.1"
        start = time.perf_counter()
        app._refresh_packet_table()
        root.update_idletasks()
        filter_seconds = time.perf_counter() - start
        selected = app.packet_table.get_children()[-1]
        assert app.packet_manager.get(selected) is not None
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {"input_rows": count, "retained_rows": len(app.packet_manager), "visible_rows": visible,
                "refresh_seconds": round(refresh_seconds, 6), "sort_seconds": round(sort_seconds, 6),
                "filter_seconds": round(filter_seconds, 6), "python_allocation_peak_bytes": peak,
                "scope": "Tk widget operations and Python allocations; synthetic metadata only, no capture or decode"}
    finally:
        app.on_closing()


if __name__ == "__main__":
    print(json.dumps({"python": platform.python_version(),
                      "results": [measure(n) for n in (1000, 10000, 50000)]}, indent=2))
