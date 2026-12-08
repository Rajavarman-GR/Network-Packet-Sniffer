"""AppControllerMixin: owns app controller behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import gc
import queue
import uuid
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import scapy.all as scapy
from ai.feature_extractor import extract_features
from core.capture_diagnostics import describe_capture_error
from core.critical_info import CaptureReview, packet_assessment
from core.filter_engine import build_bpf_filter
from core.interfaces import get_network_interfaces, resolve_scapy_interface
from core.pcap import iter_pcap_batches
from core.scapy_bootstrap import ensure_capture_ready
from core.parser import get_packet_metadata, get_payload_preview, matches_display_filter, packet_length
from core.worker_queue import put_until_stopped
from gui.dialogs import show_capture_error
from utils.logger import log_error, log_warning
from utils.theme import get_tokens
from utils.validator import (
    validate_export_filename,
    validate_interface,
    validate_protocol,
)

_AI_RESET = object()


class AppControllerMixin:

    def analyze_retained_packets(self):
        if self.investigation_busy or self._closing:
            return
        # Freeze record mappings on the GUI thread; AI completion replaces
        # ai_result mappings and cannot change this investigation's evidence.
        records = [dict(record) for record in self.packet_manager.records()]
        self.investigation_generation += 1
        generation = self.investigation_generation
        self.investigation_cancel_event = threading.Event()
        self.investigation_busy = True
        self._set_operation_state("analyzing", "retained packet window")
        self._investigation_thread = threading.Thread(
            target=self._investigation_worker,
            args=(records, generation, self.investigation_cancel_event, self.capture_source_id), daemon=True)
        self._investigation_thread.start()
        self._schedule_io_poll()

    def cancel_pcap_load(self):
        if self.pcap_loading:
            self.pcap_cancel_event.set()
            self._set_operation_state("loading", "cancelling after current batch")

    def _investigation_worker(self, records, generation, cancel_event, source_id):
        try:
            result = self.investigation_engine.analyze(records, cancel_event=cancel_event, source_id=source_id)
            self._post_io_result(("investigation", generation, result, None))
        except Exception as exc:
            self._post_io_result(("investigation", generation, None, exc))

    def _post_io_result(self, result):
        """Avoid leaving workers blocked on a full result queue during shutdown."""
        return put_until_stopped(self.io_queue, result, self.shutdown_event)

    def _start_ai_worker(self):
        if not self.threat_detector.is_available():
            self.stat_labels["AI Status"].config(text="Unavailable")
            return
        self.stat_labels["AI Status"].config(text="Available")
        self.ai_thread = threading.Thread(target=self._ai_worker, daemon=True)
        self.ai_thread.start()
        self.ai_result_after_id = self.root.after(100, self._poll_ai_results)

    def _ai_worker(self):
        while not self.ai_stop_event.is_set():
            try:
                packet_id, packet, metadata = self.ai_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if packet_id is _AI_RESET:
                self.flow_tracker.clear()
                continue
            try:
                packet_time = getattr(packet, "time", None)
                context = self.flow_tracker.observe(packet, metadata, packet_time)
                features = extract_features(packet, metadata, context)
                result = self.threat_detector.predict(features)
            except Exception as exc:
                log_warning("AI packet analysis failed: {}".format(type(exc).__name__))
                result = {"available": False, "label": "UNAVAILABLE", "confidence": None,
                          "risk_score": None, "model_version": None, "status": "PREDICTION_FAILED",
                          "reason": type(exc).__name__}
            try:
                self.ai_result_queue.put_nowait((packet_id, result))
            except queue.Full:
                log_warning("AI result queue full; discarding an analysis result")

    def _poll_ai_results(self):
        if self._closing:
            self.ai_result_after_id = None
            return
        self.ai_result_after_id = None
        updated = False
        for _ in range(250):
            try:
                packet_id, result = self.ai_result_queue.get_nowait()
            except queue.Empty:
                break
            record = self.packet_manager.update(packet_id, {"ai_result": result})
            if record is None:
                continue
            updated = True
            label = result.get("label", "UNAVAILABLE")
            if result.get("available") and label == "SUSPICIOUS":
                self.suspicious_count += 1
            elif result.get("available") and label == "HIGH RISK":
                self.high_risk_count += 1
            if result.get("available") and label in {"SUSPICIOUS", "HIGH RISK"}:
                self.threat_count += 1
            item_id = str(packet_id)
            if self.packet_table.exists(item_id):
                self.packet_table.set(item_id, "AI", self._ai_label(record))
                self.packet_table.set(item_id, "Assessment", packet_assessment(record))
                record_tags = self._row_tags(record)
                self.packet_table.item(item_id, tags=record_tags)
            if self.packet_table.selection() and self.packet_table.selection()[0] == item_id:
                self.show_packet_details(None)
        if updated:
            self._update_statistics()
        if self.ai_thread is not None and not self.ai_stop_event.is_set():
            self.ai_result_after_id = self.root.after(100, self._poll_ai_results)

    def _sync_capture_controls(self):
        if not hasattr(self, "start_button"):
            return
        capturing = self.sniffer.running
        starting = (getattr(self, "capture_start_pending", False)
                    or getattr(self.sniffer, "starting", False) is True
                    or getattr(self.sniffer, "worker_alive", False) is True and not capturing)
        blocked = self._closing or self.pcap_loading or starting
        self.start_button.config(state="disabled" if capturing or blocked else "normal")
        self.stop_button.config(state="normal" if capturing or starting else "disabled")
        tokens = get_tokens(getattr(self, "config", {}).get("theme", "dark"))
        self.start_button.configure(background=tokens["elevated"] if capturing or blocked else tokens["success"])
        self.stop_button.configure(background=tokens["danger"] if capturing or starting else tokens["elevated"])
        if hasattr(self, "open_pcap_button"):
            pcap_blocked = self._closing or self.pcap_loading or (starting and not self.capture_start_cancelled)
            self.open_pcap_button.config(state="disabled" if pcap_blocked else "normal")
        for button_name in ("cancel_load_button", "cancel_pcap_button"):
            button = getattr(self, button_name, None)
            if button is not None:
                button.configure(background=tokens["danger"] if str(button.cget("state")) == "normal" else tokens["elevated"])

    def start_capture(self):
        if self._closing or self.pcap_loading or self.sniffer.running or self.capture_start_pending:
            return
        interface = self.interface_var.get()
        protocol = self.protocol_var.get()

        if not validate_interface(interface):
            messagebox.showerror("Validation Error", "Please select a valid network interface.")
            return

        if not validate_protocol(protocol):
            messagebox.showerror("Validation Error", "Please select a valid protocol.")
            return

        capture_filter = build_bpf_filter(protocol)
        self.capture_start_cancelled = False
        self.capture_start_timeout_reported = False
        self.capture_start_pending = True
        self.capture_start_deadline = time.monotonic() + 8.0
        self._set_operation_state("starting", interface)
        self.capture_start_thread = threading.Thread(target=self._capture_start_worker,
            args=(interface, capture_filter), daemon=True)
        self.capture_start_thread.start()
        self.capture_start_after_id = self.root.after(50, self._poll_capture_start, interface)

    def _capture_start_worker(self, interface, capture_filter):
        try:
            ensure_capture_ready()
            if self.capture_start_cancelled or self.shutdown_event.is_set():
                result = (False, None)
            else:
                capture_interface = resolve_scapy_interface(interface)
                result = (self.sniffer.start(capture_interface, self.packet_callback,
                                             filter_expression=capture_filter), None)
        except Exception as exc:
            result = (False, exc)
        self.capture_start_queue.put_nowait(result)

    def _poll_capture_start(self, interface):
        self.capture_start_after_id = None
        if self._closing:
            return
        try:
            started, error = self.capture_start_queue.get_nowait()
        except queue.Empty:
            if (not self.capture_start_cancelled and not self.capture_start_timeout_reported
                    and self.capture_start_deadline is not None
                    and time.monotonic() >= self.capture_start_deadline):
                self.capture_start_timeout_reported = True
                self.capture_start_cancelled = True
                self._set_operation_state("error", "network initialization timed out; PCAP review available")
                self._sync_capture_controls()
            self.capture_start_after_id = self.root.after(250 if self.capture_start_cancelled else 50,
                                                         self._poll_capture_start, interface)
            return
        self.capture_start_pending = False
        self.capture_start_deadline = None
        if self.capture_start_cancelled:
            if started:
                self.sniffer.stop()
            if self.capture_start_timeout_reported:
                self._set_operation_state("error", "network initialization exceeded timeout; PCAP review available")
            else:
                self._set_operation_state("completed", "capture startup cancelled")
            self._schedule_capture_cleanup_poll()
            return
        if error is not None:
            self._show_capture_error(interface, error)
            self._schedule_capture_cleanup_poll()
            return
        if not started:
            self._set_operation_state("error", "capture worker did not start")
            self._schedule_capture_cleanup_poll()
            return
        self.bandwidth_start_time = time.time()
        self.bandwidth_bytes = 0
        self.capture_start_packets = self.packet_count
        self._set_operation_state("capturing", interface)
        self._update_overview()
        self.health_after_id = self.root.after(300, self._check_capture_health, interface)
        self._schedule_packet_drain()

    def _schedule_capture_cleanup_poll(self):
        self._sync_capture_controls()
        if self._closing or not self.sniffer.worker_alive:
            return
        if self.capture_cleanup_after_id is None:
            self.capture_cleanup_after_id = self.root.after(100, self._poll_capture_cleanup)

    def _poll_capture_cleanup(self):
        self.capture_cleanup_after_id = None
        if self._closing:
            return
        if self.sniffer.worker_alive:
            self.capture_cleanup_after_id = self.root.after(100, self._poll_capture_cleanup)
        else:
            self._sync_capture_controls()

    def _set_status_capture_filter(self):
        self.status.config(text=f"Capture filter ready: {self.protocol_var.get()}")

    def _check_capture_health(self, interface):
        self.health_after_id = None
        if self._closing or not self.sniffer.running:
            return

        capture = self.sniffer.sniffer
        exc = getattr(capture, "exception", None) if capture is not None else None
        if exc is not None:
            self.sniffer.stop()
            self._show_capture_error(interface, exc)
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")
            return

        if capture is None or not getattr(capture, "running", True):
            self.sniffer.stop()
            self._set_operation_state("completed", "capture worker stopped unexpectedly")
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")
            return

        self.health_after_id = self.root.after(300, self._check_capture_health, interface)

    def _show_capture_error(self, interface, exc):
        diagnostic = describe_capture_error(exc, interface)
        log_error("Capture failure on {}: {}".format(interface, type(exc).__name__))
        show_capture_error(self.root, diagnostic)
        self._set_operation_state("error", "capture could not start")

    def stop_capture(self):
        if self.capture_start_pending:
            self.capture_start_cancelled = True
            self.sniffer.stop()
            self._set_operation_state("completed", "capture startup cancelled")
            self._sync_capture_controls()
            return
        if not self.sniffer.running:
            self._cancel_health_check()
            return

        self.sniffer.stop()
        self._cancel_health_check()
        self.bandwidth_start_time = None
        self.capture_start_packets = None
        self._set_operation_state("completed", "capture stopped")
        self._update_overview()
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
        self._schedule_capture_cleanup_poll()

    def packet_callback(self, packet):
        if self.shutdown_event.is_set():
            return
        try:
            self.packet_queue.put_nowait(packet)
        except queue.Full:
            self.dropped_packets += 1
            log_warning("Packet queue full; dropping a packet before GUI processing")

    def _cancel_health_check(self):
        if self.health_after_id is None:
            return
        try:
            self.root.after_cancel(self.health_after_id)
        except tk.TclError:
            pass
        self.health_after_id = None

    def _schedule_packet_drain(self):
        if self.drain_after_id is None and not self._closing:
            self.drain_after_id = self.root.after(50, self._drain_packet_queue)

    def _drain_packet_queue(self):
        if self._closing:
            self.drain_after_id = None
            return
        self.drain_after_id = None
        processed = 0
        for _ in range(200):
            try:
                packet = self.packet_queue.get_nowait()
            except queue.Empty:
                break
            self._process_packet(packet, is_live=True, update_stats=False)
            processed += 1

        if processed:
            self._update_statistics()

        if self.sniffer.running or not self.packet_queue.empty():
            self._schedule_packet_drain()

    def _process_packet(self, packet, is_live=False, refresh=True, update_stats=True):
        self.packet_count += 1
        try:
            metadata = get_packet_metadata(packet, self.config.get("timestamp_format", "%H:%M:%S"))
        except (AttributeError, TypeError, ValueError, IndexError, OverflowError) as exc:
            log_warning("Packet metadata parsing failed: {}".format(type(exc).__name__))
            metadata = get_packet_metadata(None)
            metadata["length"] = packet_length(packet)

        length = metadata["length"]
        self.total_packet_bytes += length
        if is_live:
            self.bandwidth_bytes += length

        record = self._append_packet_row(packet, metadata, refresh=refresh, update_stats=update_stats)
        if self.ai_thread is not None:
            try:
                self.ai_queue.put_nowait((record["id"], packet, metadata))
            except queue.Full:
                log_warning("AI queue full; skipping threat analysis for a packet")
                self.ai_skipped_count += 1
                record["ai_result"] = {"available": False, "label": "UNSCORED", "confidence": None,
                                       "risk_score": None, "model_version": None, "status": "UNSCORED",
                                       "reason": "AI queue saturated"}
                if self.packet_table.exists(str(record["id"])):
                    self.packet_table.set(str(record["id"]), "AI", "Unscored")

    def _append_packet_row(self, packet, metadata, refresh=True, update_stats=True):
        counters = {
            "TCP": "tcp_count",
            "UDP": "udp_count",
            "DNS": "dns_count",
            "ARP": "arp_count",
            "ICMP": "icmp_count",
            "ICMPv6": "icmpv6_count",
        }
        counter_name = counters.get(metadata["protocol"])
        if counter_name:
            setattr(self, counter_name, getattr(self, counter_name) + 1)
        else:
            self.other_count += 1

        record, evicted = self.packet_manager.add(packet, metadata)
        flags = None
        try:
            if packet is not None and packet.haslayer(scapy.TCP):
                flags = str(packet[scapy.TCP].flags)
        except (AttributeError, IndexError, ValueError):
            pass
        record["heuristic_findings"] = self.behavioral_heuristics.observe(metadata, getattr(packet, "time", None),
                                                                           flags, packet_id=record["id"])
        record["ai_result"] = None if self.threat_detector.is_available() else {
            "available": False,
            "label": "UNAVAILABLE",
            "confidence": None,
            "risk_score": None,
            "model_version": None,
        }
        if self.pcap_loading:
            if self.capture_review.observe(record):
                self.packet_manager.pin(record)
        if evicted is not None and self.packet_table.exists(str(evicted["id"])):
            self.packet_table.delete(str(evicted["id"]))

        if refresh and self._row_matches_display(record):
            self._insert_packet_row(record)
        elif refresh:
            self._update_result_label(len(self.packet_table.get_children()))
        if update_stats:
            self._update_statistics()
        return record

    def export_packets(self):
        if self.io_busy:
            return
        rows = self._visible_records()
        if not rows:
            messagebox.showinfo("Export", "No retained packets match the current display filter.")
            return

        filepath = filedialog.asksaveasfilename(defaultextension=".pcap", filetypes=[("PCAP files", "*.pcap"), ("All files", "*.*")])
        if not filepath:
            return

        if not validate_export_filename(filepath):
            messagebox.showerror("Export Error", "Please provide a valid export path.")
            return

        self.io_busy = True
        self.status.config(text=f"Exporting {len(rows):,} filtered packets...")
        self._export_thread = threading.Thread(
            target=self._export_worker,
            args=(filepath, [row["packet"] for row in rows], len(rows)),
            daemon=True,
        )
        self._export_thread.start()
        self._schedule_io_poll()

    def _export_worker(self, filepath, packets, packet_count):
        try:
            scapy.wrpcap(filepath, packets)
            result = ("export", filepath, packet_count, None)
        except Exception as exc:
            result = ("export", filepath, packet_count, exc)
        self._post_io_result(result)

    def _schedule_io_poll(self):
        if self.io_poll_after_id is None and not self._closing:
            self.io_poll_after_id = self.root.after(50, self._poll_io_results)

    def _schedule_io_poll_if_busy(self):
        if self.io_busy or self.investigation_busy:
            self._schedule_io_poll()

    def _drain_pcap_batch(self):
        """Process one bounded slice of a PCAP batch on the Tk thread."""
        self.io_poll_after_id = None
        if self._closing:
            self._pending_pcap_batch = None
            return
        batch, index = self._pending_pcap_batch
        previous_count = self.packet_count
        deadline = time.perf_counter() + 0.015
        processed = 0
        while index < len(batch) and processed < 32:
            self._process_packet(batch[index], refresh=False, update_stats=False)
            index += 1
            processed += 1
            if time.perf_counter() >= deadline:
                break
        if (len(self.packet_manager) >= self.packet_manager.max_packets
                and self.packet_count // 2048 > previous_count // 2048):
            gc.collect()
        now = time.monotonic()
        if now - getattr(self, "_last_pcap_progress_update", 0.0) >= 0.5:
            self._last_pcap_progress_update = now
            self._set_operation_state("loading", "{:,} packets processed".format(self.packet_count))
        if index < len(batch):
            self._pending_pcap_batch = (batch, index)
            self.io_poll_after_id = self.root.after(5, self._drain_pcap_batch)
        else:
            self._pending_pcap_batch = None
            self._schedule_io_poll()

    def _finish_pcap_load(self):
        if self._closing:
            return
        self.io_busy = False
        self.pcap_loading = False
        self._update_statistics()
        suffix = " (cancelled)" if self.pcap_cancel_event.is_set() else ""
        self._set_operation_state("completed", "loaded {:,} packets{}".format(self.packet_count, suffix))
        self.analyze_retained_packets()
        self._schedule_io_poll_if_busy()

    def _poll_io_results(self):
        if self._closing:
            self.io_poll_after_id = None
            return
        self.io_poll_after_id = None
        try:
            operation, filepath, value, error = self.io_queue.get_nowait()
        except queue.Empty:
            if self.io_busy or self.investigation_busy:
                self._schedule_io_poll()
            return

        if operation == "load_start":
            self.pcap_loading = True
            self.new_capture(defer_expensive_ui=True)
            self.cancel_pcap_button.config(state="normal")
            self.cancel_load_button.config(state="normal")
            self.io_poll_after_id = self.root.after(5, self._finish_pcap_load_start_ui)
            return
        if operation == "load_batch":
            self._pending_pcap_batch = (value, 0)
            self._drain_pcap_batch()
            return
        if operation == "load_done":
            self.cancel_pcap_button.config(state="disabled")
            self.cancel_load_button.config(state="disabled")
            self._start_loaded_packet_table_refresh(self._finish_pcap_load)
            return
        if operation == "investigation":
            if filepath != self.investigation_generation:
                self._schedule_io_poll_if_busy()
                return
            if error is not None:
                self.investigation_busy = False
                self._set_operation_state("error", "investigation could not be completed")
                messagebox.showerror("Investigation could not be completed",
                    "Cause:\n{}\n\nSuggested action:\nRetry with the current retained packet window. Detailed cause is shown above.".format(error))
            else:
                self.investigation_data = value
                self._set_operation_state("analyzing", "rendering investigation")
                self._start_investigation_render(value, filepath)
            self._schedule_io_poll_if_busy()
            return

        self.io_busy = False
        if error is not None:
            if operation == "load":
                self.pcap_loading = False
                self.cancel_pcap_button.config(state="disabled")
                self.cancel_load_button.config(state="disabled")
                self._refresh_packet_table()
                self._update_statistics()
            title = "Open PCAP" if operation == "load" else "Export Error"
            if operation == "load":
                body = "PCAP loading could not be completed.\n\nCause:\n{}\n\nSuggested action:\nCheck that the file exists, is readable, and is a valid capture.".format(error)
            else:
                body = "Packet export could not be completed.\n\nCause:\n{}\n\nSuggested action:\nChoose a writable destination and check available disk space.".format(error)
            messagebox.showerror(title, body)
            self._set_operation_state("error", "{} failed".format("PCAP load" if operation == "load" else "export"))
            self._schedule_io_poll_if_busy()
            return

        if operation == "export":
            messagebox.showinfo("Export", f"Exported {value:,} packets from the current display view to {filepath}")
            self.status.config(text="Ready")
        self._schedule_io_poll_if_busy()

    def new_capture(self, defer_expensive_ui=False):
        table_after_id = getattr(self, "_packet_table_refresh_after_id", None)
        if table_after_id is not None:
            self.root.after_cancel(table_after_id)
            self._packet_table_refresh_after_id = None
            self._pending_table_refresh_done = None
            self.io_busy = False
            self.pcap_loading = False
        render_after_id = getattr(self, "_investigation_render_after_id", None)
        if render_after_id is not None:
            self.root.after_cancel(render_after_id)
            self._investigation_render_after_id = None
        self.capture_source_id = uuid.uuid4().hex
        self.stop_capture()
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break
        self.packet_count = 0
        self.total_packet_bytes = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.threat_count = 0
        self.dropped_packets = 0
        self.dns_count = 0
        self.arp_count = 0
        self.other_count = 0
        self.icmpv6_count = 0
        self.suspicious_count = 0
        self.high_risk_count = 0
        self.ai_skipped_count = 0
        self.bandwidth_bytes = 0
        self.bandwidth_start_time = None
        self.packet_manager.clear()
        self.behavioral_heuristics.clear()
        self.investigation_engine.max_records = self.max_packets
        self.investigation_generation += 1
        self.investigation_cancel_event.set()
        self.investigation_cancel_event = threading.Event()
        self.investigation_busy = False
        self.investigation_data = None
        self.capture_review = CaptureReview()
        while not self.ai_queue.empty():
            try:
                self.ai_queue.get_nowait()
            except queue.Empty:
                break
        if self.ai_thread is not None and not self.ai_stop_event.is_set():
            try:
                self.ai_queue.put_nowait((_AI_RESET, None, None))
            except queue.Full:
                log_warning("AI queue full; runtime flow context could not be reset")
        while not self.ai_result_queue.empty():
            try:
                self.ai_result_queue.get_nowait()
            except queue.Empty:
                break
        if defer_expensive_ui:
            self._render_critical_info(None)
            return
        self._render_investigation_views(None)
        self.packet_details.configure(state="normal")
        self.packet_details.delete("1.0", "end")
        self.packet_details.configure(state="disabled")
        self._refresh_packet_table()
        self._update_statistics()
        self._set_operation_state("idle", "new capture prepared")

    def _finish_pcap_load_start_ui(self):
        self.io_poll_after_id = None
        if self._closing:
            return
        self._render_investigation_views(None, refresh_dashboard=False)
        self.io_poll_after_id = self.root.after(5, self._finish_pcap_load_start_ui_last)

    def _finish_pcap_load_start_ui_last(self):
        self.io_poll_after_id = None
        if self._closing:
            return
        self.packet_details.configure(state="normal")
        self.packet_details.delete("1.0", "end")
        self.packet_details.configure(state="disabled")
        self._refresh_packet_table()
        self._update_statistics(refresh_views=False)
        self._set_operation_state("loading", "0 packets processed")
        self._last_pcap_progress_update = time.monotonic()
        self._schedule_io_poll()

    def open_pcap(self):
        if self.io_busy or self._closing or (self.capture_start_pending and not self.capture_start_cancelled):
            return
        filepath = filedialog.askopenfilename(defaultextension=".pcap", filetypes=[("PCAP files", "*.pcap"), ("All files", "*.*")])
        if not filepath:
            return

        if self.sniffer.running:
            self.stop_capture()
        self.io_busy = True
        self.pcap_loading = True
        self.cancel_pcap_button.config(state="normal")
        self.cancel_load_button.config(state="normal")
        self.pcap_cancel_event.clear()
        self._set_operation_state("loading", "starting PCAP reader")
        self._sync_capture_controls()
        self._pcap_thread = threading.Thread(target=self._load_pcap_worker, args=(filepath,), daemon=True)
        self._pcap_thread.start()
        self._schedule_io_poll()

    def _load_pcap_worker(self, filepath):
        try:
            if not self._post_io_result(("load_start", filepath, None, None)):
                return
            count = 0
            for batch in iter_pcap_batches(filepath, cancel_event=self.pcap_cancel_event):
                if not self._post_io_result(("load_batch", filepath, batch, None)):
                    return
                count += len(batch)
            self._post_io_result(("load_done", filepath, count, None))
        except Exception as exc:
            self._post_io_result(("load", filepath, None, exc))

    def on_closing(self):
        if self._closing:
            return
        self._closing = True
        self._pending_pcap_batch = None
        self._pending_table_refresh_done = None
        self.shutdown_event.set()
        self.pcap_cancel_event.set()
        self.investigation_cancel_event.set()
        self.ai_stop_event.set()
        try:
            self.stop_capture()
        except Exception as exc:
            log_error("Shutdown error: {}".format(type(exc).__name__))
        for callback_id in (self.ai_result_after_id, getattr(self, "capture_start_after_id", None),
                            getattr(self, "capture_cleanup_after_id", None), self.drain_after_id,
                            self.health_after_id, self.io_poll_after_id,
                            getattr(self, "_investigation_render_after_id", None),
                            getattr(self, "_packet_table_refresh_after_id", None)):
            if callback_id is not None:
                try:
                    self.root.after_cancel(callback_id)
                except tk.TclError:
                    pass
        for worker in (self.ai_thread, getattr(self, "capture_start_thread", None), getattr(self, "_pcap_thread", None),
                       getattr(self, "_investigation_thread", None),
                       getattr(self, "_export_thread", None)):
            if worker is not None and worker.is_alive():
                worker.join(timeout=0.15)
        self.root.destroy()
