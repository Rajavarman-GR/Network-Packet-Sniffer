"""Alternate prior and current Treeview deletion under the same Tk process."""

import json
import statistics
import time

import scapy.main
scapy.main.SCAPY_CACHE_FOLDER = None
import scapy.config
scapy.config._set_conf_sockets = lambda: None
import scapy.all as scapy
scapy.conf.ifaces.reload = lambda: None
import tkinter as tk

from gui.main_window import PacketSnifferApp
from gui.packet_table import MAX_VISIBLE_PACKET_ROWS


def old_refresh(app):
    for item in app.packet_table.get_children():
        app.packet_table.delete(item)
    rows = [row for row in app.packet_manager.records() if app._row_matches_display(row)]
    if app.current_sort_col:
        rows = sorted(rows, key=lambda row: app._sort_value(row, app.current_sort_col),
                      reverse=app.current_sort_desc)
    for row in rows[-MAX_VISIBLE_PACKET_ROWS:]:
        app.packet_table.insert("", "end", iid=str(row["id"]),
                                values=app._row_values(row), tags=app._row_tags(row))
    if app.config.get("auto_scroll", True):
        app.packet_table.yview_moveto(1)
    app._update_result_label(min(len(rows), MAX_VISIBLE_PACKET_ROWS))


def main():
    root = tk.Tk()
    root.withdraw()
    app = PacketSnifferApp(root)
    try:
        app.packet_manager.set_max_packets(20000)
        for index in range(20000):
            app.packet_manager.add(None, {"timestamp": "00:00:00", "src": f"192.0.2.{index % 250 + 1}",
                "dst": "198.51.100.1", "protocol": "TCP", "sport": index + 1,
                "dport": 443, "length": 60})
        app.search_keyword = "192.0.2.1"
        samples = {"old": [], "current": []}
        for index in range(10):
            for name, callback in (("old", lambda: old_refresh(app)),
                                   ("current", app._refresh_packet_table)) if index % 2 == 0 else (
                                   ("current", app._refresh_packet_table), ("old", lambda: old_refresh(app))):
                started = time.perf_counter()
                callback()
                root.update_idletasks()
                samples[name].append(time.perf_counter() - started)
        print(json.dumps({"rows": 20000, "matched": len(app.packet_table.get_children()),
                          "samples_seconds": samples,
                          "median_seconds": {name: statistics.median(values)
                                             for name, values in samples.items()}}, indent=2))
    finally:
        app.on_closing()


if __name__ == "__main__":
    main()
