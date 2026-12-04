"""Measure actual Tk PCAP import, GC pauses, selection, and shutdown."""

import argparse
import gc
import json
import statistics
from pathlib import Path
import tempfile
import time
import tkinter as tk
from unittest.mock import patch

import psutil

from gui.main_window import PacketSnifferApp
from core.scapy_bootstrap import scapy


def _percentile(values, fraction):
    if not values:
        return 0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * fraction))]


def measure(count, timeout, profile_callbacks=False):
    with tempfile.TemporaryDirectory(prefix="sniffer-tk-pcap-", dir=Path.cwd()) as directory:
        path = Path(directory) / "capture.pcap"
        with scapy.PcapWriter(str(path), sync=False) as writer:
            for index in range(count):
                packet = scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / scapy.IP(
                    src=f"192.0.2.{index % 250 + 1}", dst="198.51.100.1") / scapy.UDP(
                    sport=10000 + index % 50000, dport=53) / scapy.Raw(b"payload")
                writer.write(packet)
        process = psutil.Process()
        root = tk.Tk()
        root.withdraw()
        app = PacketSnifferApp(root)
        app.packet_manager.set_max_packets(10000)
        app.max_packets = 10000
        initial_rss = process.memory_info().rss
        peak_rss = initial_rss
        callback_gaps = []
        gc_pauses = []
        original_collect = gc.collect
        timings = {}

        def record(name, elapsed):
            timings.setdefault(name, []).append(elapsed)

        if profile_callbacks:
            for name in ("_poll_io_results", "_drain_pcap_batch", "_refresh_packet_table", "_update_statistics",
                         "_update_overview", "_paint_dashboard_charts", "_render_investigation_views",
                         "_start_investigation_render", "show_packet_details",
                         "_set_operation_state", "_process_packet"):
                original = getattr(app, name)

                def timed(*args, _name=name, _original=original, **kwargs):
                    label = _name
                    if _name == "_poll_io_results":
                        with app.io_queue.mutex:
                            if app.io_queue.queue:
                                label += ":" + str(app.io_queue.queue[0][0])
                    tick = time.perf_counter()
                    try:
                        return _original(*args, **kwargs)
                    finally:
                        record(label, time.perf_counter() - tick)

                setattr(app, name, timed)
            original_steps = app._render_investigation_views_steps

            def timed_steps(*args, **kwargs):
                steps = original_steps(*args, **kwargs)
                while True:
                    tick = time.perf_counter()
                    try:
                        value = next(steps)
                    except StopIteration:
                        record("investigation_render_step", time.perf_counter() - tick)
                        return
                    record("investigation_render_step", time.perf_counter() - tick)
                    yield value

            app._render_investigation_views_steps = timed_steps
            for tree_name, tree in (("packet_table", app.packet_table), ("flow_table", app.flow_table),
                                    *(("evidence:" + group, table) for group, table in app.evidence_tables.items())):
                for method_name in ("insert", "delete"):
                    original = getattr(tree, method_name)

                    def timed_tree(*args, _name=tree_name + "." + method_name,
                                   _original=original, **kwargs):
                        tick = time.perf_counter()
                        try:
                            return _original(*args, **kwargs)
                        finally:
                            record(_name, time.perf_counter() - tick)

                    setattr(tree, method_name, timed_tree)

        def collect(*args, **kwargs):
            started = time.perf_counter()
            result = original_collect(*args, **kwargs)
            gc_pauses.append(time.perf_counter() - started)
            if profile_callbacks:
                record("gc.collect", gc_pauses[-1])
            return result

        try:
            with patch("gui.app_controller.gc.collect", side_effect=collect), \
                 patch("gui.app_controller.filedialog.askopenfilename", return_value=str(path)):
                started = time.perf_counter()
                app.open_pcap()
                deadline = started + timeout
                while app.io_busy or app.investigation_busy:
                    if time.perf_counter() > deadline:
                        raise TimeoutError("Tk PCAP load or investigation exceeded benchmark timeout")
                    tick = time.perf_counter()
                    root.update()
                    callback_gaps.append(time.perf_counter() - tick)
                    peak_rss = max(peak_rss, process.memory_info().rss)
                    time.sleep(0.005)
                root.update()
                load_and_investigation = time.perf_counter() - started
            selected = app.packet_table.get_children()
            expected_ids = tuple(str(row["id"]) for row in app.packet_manager.records()[-2000:])
            assert selected == expected_ids, "imported table lost packet ordering"
            selection_seconds = None
            if selected:
                tick = time.perf_counter()
                app.packet_table.selection_set(selected[-1])
                root.update()
                selection_seconds = time.perf_counter() - tick
            app.search_keyword = "192.0.2.1"
            tick = time.perf_counter()
            app._refresh_packet_table()
            root.update_idletasks()
            filter_seconds = time.perf_counter() - tick
            expected_filtered = tuple(str(row["id"]) for row in app.packet_manager.records()
                                      if app._row_matches_display(row))[-2000:]
            assert app.packet_table.get_children() == expected_filtered, "filter omitted retained matches"
            tick = time.perf_counter()
            app.sort_by_column("#")
            root.update_idletasks()
            sort_seconds = time.perf_counter() - tick
            assert app.packet_table.get_children() == expected_filtered, "sort changed filtered packet IDs"
            tick = time.perf_counter()
            app.on_closing()
            shutdown_seconds = time.perf_counter() - tick
            result = {"packets": count, "retained": len(app.packet_manager),
                    "load_and_investigation_seconds": load_and_investigation,
                    "initial_rss_bytes": initial_rss, "peak_sampled_rss_bytes": peak_rss,
                    "gc_collections": len(gc_pauses), "gc_total_pause_seconds": sum(gc_pauses),
                    "gc_max_pause_seconds": max(gc_pauses, default=0),
                    "max_tk_update_seconds": max(callback_gaps, default=0),
                    "selection_seconds": selection_seconds, "shutdown_seconds": shutdown_seconds,
                    "filter_seconds": filter_seconds, "sort_seconds": sort_seconds,
                    "filtered_rows": len(expected_filtered),
                    "investigation_packets": (app.investigation_data or {}).get("packet_count")}
            if profile_callbacks:
                result["callbacks"] = {name: {"count": len(values), "total_seconds": sum(values),
                    "p50_seconds": statistics.median(values), "p95_seconds": _percentile(values, .95),
                    "p99_seconds": _percentile(values, .99), "max_seconds": max(values)}
                    for name, values in timings.items()}
                result["tk_updates"] = {"count": len(callback_gaps),
                    "p50_seconds": statistics.median(callback_gaps),
                    "p95_seconds": _percentile(callback_gaps, .95),
                    "p99_seconds": _percentile(callback_gaps, .99)}
            return result
        finally:
            if not app._closing:
                app.on_closing()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--packets", type=int, default=20000)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--profile-callbacks", action="store_true")
    args = parser.parse_args()
    print(json.dumps(measure(args.packets, args.timeout, args.profile_callbacks), indent=2))
