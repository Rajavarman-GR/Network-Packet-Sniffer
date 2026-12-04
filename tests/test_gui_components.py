"""Headless regression coverage of extracted GUI callback contracts."""
import queue
import threading
import unittest
from unittest.mock import MagicMock, patch

from core.packet_manager import PacketManager
from gui.main_window import PacketSnifferApp
from gui.app_controller import AppControllerMixin
from gui.packet_table import PacketTableMixin


class ComponentTests(unittest.TestCase):
    def host(self):
        app = PacketSnifferApp.__new__(PacketSnifferApp)
        app.root = MagicMock()
        app.sniffer = MagicMock(running=False)
        app._closing = False
        app.pcap_loading = False
        app.start_button, app.stop_button, app.open_pcap_button = [MagicMock() for _ in range(3)]
        return app

    def test_host_uses_extracted_contracts(self):
        self.assertTrue(issubclass(PacketSnifferApp, AppControllerMixin))
        self.assertTrue(issubclass(PacketSnifferApp, PacketTableMixin))

    def test_capture_controls_follow_capture_and_load(self):
        app = self.host()
        app._sync_capture_controls()
        app.start_button.config.assert_called_with(state='normal')
        app.sniffer.running = True
        app._sync_capture_controls()
        app.stop_button.config.assert_called_with(state='normal')
        app.pcap_loading = True
        app._sync_capture_controls()
        app.open_pcap_button.config.assert_called_with(state='disabled')

    def test_progress_updates_do_not_reconfigure_capture_controls(self):
        app = self.host()
        app.operation_state = "loading"
        app.status = MagicMock()
        app.overview_state = MagicMock()
        app._sync_capture_controls = MagicMock()
        app._set_operation_state("loading", "2,048 packets processed")
        app._sync_capture_controls.assert_not_called()
        app.status.config.assert_called_once()

    def test_cancelled_capture_start_keeps_pcap_open_available(self):
        app = self.host()
        app.capture_start_pending = True
        app.capture_start_cancelled = True
        app._sync_capture_controls()
        app.open_pcap_button.config.assert_called_with(state='normal')

    def test_capture_worker_initializes_driver_before_resolving_interface(self):
        app = self.host()
        app.capture_start_cancelled = False
        app.shutdown_event = threading.Event()
        app.capture_start_queue = queue.Queue(1)
        app.packet_callback = MagicMock()
        sequence = []
        with patch("gui.app_controller.ensure_capture_ready", side_effect=lambda: sequence.append("ready")), \
             patch("gui.app_controller.resolve_scapy_interface", side_effect=lambda name: (sequence.append("resolve"), name)[1]):
            app.sniffer.start.side_effect = lambda *args, **kwargs: (sequence.append("start"), True)[1]
            app._capture_start_worker("Ethernet", "tcp")
        self.assertEqual(["ready", "resolve", "start"], sequence)
        self.assertEqual((True, None), app.capture_start_queue.get_nowait())

    def test_cancelled_capture_worker_does_not_open_device(self):
        app = self.host()
        app.capture_start_cancelled = True
        app.shutdown_event = threading.Event()
        app.capture_start_queue = queue.Queue(1)
        with patch("gui.app_controller.ensure_capture_ready"):
            app._capture_start_worker("Ethernet", "tcp")
        app.sniffer.start.assert_not_called()
        self.assertEqual((False, None), app.capture_start_queue.get_nowait())

    def test_slow_driver_reports_timeout_and_keeps_pcap_available(self):
        app = self.host()
        app.capture_start_queue = queue.Queue(1)
        app.capture_start_cancelled = False
        app.capture_start_timeout_reported = False
        app.capture_start_deadline = 1.0
        app._set_operation_state = MagicMock()
        app._sync_capture_controls = MagicMock()
        with patch("gui.app_controller.time.monotonic", return_value=2.0):
            app._poll_capture_start("Ethernet")
        self.assertTrue(app.capture_start_cancelled)
        self.assertTrue(app.capture_start_timeout_reported)
        app._sync_capture_controls.assert_called_once()
        app.root.after.assert_called_with(250, app._poll_capture_start, "Ethernet")

    def test_capture_callback_only_enqueues_and_shutdown_discards(self):
        app = self.host()
        app.shutdown_event = threading.Event()
        app.packet_queue = queue.Queue(1)
        packet = object()
        app.packet_callback(packet)
        self.assertIs(app.packet_queue.get_nowait(), packet)
        app.root.assert_not_called()
        app.shutdown_event.set()
        app.packet_callback(packet)
        self.assertTrue(app.packet_queue.empty())

    def test_processing_reuses_parsed_length_for_counters(self):
        app = self.host()
        app.packet_count = app.total_packet_bytes = app.bandwidth_bytes = 0
        app.config = {"timestamp_format": "%H:%M:%S"}
        app.ai_thread = None
        app._append_packet_row = MagicMock()
        with patch("gui.app_controller.get_packet_metadata", return_value={"length": 73}) as parse, \
             patch("gui.app_controller.packet_length") as length:
            app._process_packet(object(), is_live=True)
        parse.assert_called_once()
        length.assert_not_called()
        self.assertEqual((1, 73, 73), (app.packet_count, app.total_packet_bytes, app.bandwidth_bytes))

    def test_processing_parse_failure_preserves_wire_length(self):
        app = self.host()
        app.packet_count = app.total_packet_bytes = app.bandwidth_bytes = 0
        app.config = {}
        app.ai_thread = None
        app._append_packet_row = MagicMock()
        with patch("gui.app_controller.get_packet_metadata", side_effect=[ValueError("bad"), {"length": 0}]), \
             patch("gui.app_controller.packet_length", return_value=42):
            app._process_packet(object(), is_live=True)
        self.assertEqual((1, 42, 42), (app.packet_count, app.total_packet_bytes, app.bandwidth_bytes))
        self.assertEqual(42, app._append_packet_row.call_args.args[1]["length"])

    def test_pcap_batches_collect_only_at_bounded_intervals(self):
        app = self.host()
        app.io_queue = queue.Queue()
        app.packet_count = 2044
        app._schedule_io_poll = MagicMock()
        app._set_operation_state = MagicMock()
        app._process_packet = MagicMock(side_effect=lambda *args, **kwargs: setattr(app, "packet_count", app.packet_count + 1))
        app.packet_manager = MagicMock(max_packets=2048)
        app.packet_manager.__len__.return_value = 2048
        with patch("gui.app_controller.gc.collect") as collect:
            app.io_queue.put(("load_batch", "capture.pcap", [object()] * 3, None))
            app._poll_io_results()
            collect.assert_not_called()
            app.io_queue.put(("load_batch", "capture.pcap", [object()] * 3, None))
            app._poll_io_results()
            collect.assert_called_once()

    def test_pcap_batch_skips_collection_before_retention_is_full(self):
        app = self.host()
        app.io_queue = queue.Queue()
        app.io_queue.put(("load_batch", "capture.pcap", [object()] * 3, None))
        app.packet_count = 2047
        app.packet_manager = MagicMock(max_packets=10000)
        app.packet_manager.__len__.return_value = 2050
        app._process_packet = MagicMock(side_effect=lambda *args, **kwargs: setattr(app, "packet_count", app.packet_count + 1))
        app._set_operation_state = MagicMock()
        app._schedule_io_poll = MagicMock()
        with patch("gui.app_controller.gc.collect") as collect:
            app._poll_io_results()
        collect.assert_not_called()

    def test_pcap_batch_yields_after_bounded_packet_slice(self):
        app = self.host()
        app.packet_count = 0
        app.packet_manager = MagicMock(max_packets=10000)
        app.packet_manager.__len__.return_value = 0
        app._last_pcap_progress_update = float("inf")
        app._schedule_io_poll = MagicMock()
        seen = []
        app._process_packet = MagicMock(side_effect=lambda packet, **kwargs: (seen.append(packet), setattr(app, "packet_count", app.packet_count + 1)))
        app._pending_pcap_batch = (list(range(40)), 0)
        with patch("gui.app_controller.time.perf_counter", return_value=0.0):
            app._drain_pcap_batch()
            self.assertEqual(list(range(32)), seen)
            self.assertEqual(32, app._pending_pcap_batch[1])
            app._drain_pcap_batch()
        self.assertEqual(list(range(40)), seen)
        self.assertIsNone(app._pending_pcap_batch)
        app._schedule_io_poll.assert_called_once()

    def test_investigation_render_yields_and_finishes(self):
        app = self.host()
        app.investigation_generation = 3
        app.investigation_busy = True
        app._investigation_render_after_id = None
        app._render_investigation_views_steps = MagicMock(return_value=iter([None, None]))
        app._set_operation_state = MagicMock()
        ticks = iter(i * 0.01 for i in range(20))
        with patch("gui.investigation_view.time.perf_counter", side_effect=lambda: next(ticks)):
            app._start_investigation_render({"packet_count": 7}, 3)
            self.assertTrue(app.investigation_busy)
            for _ in range(2):
                callback = app.root.after.call_args.args[1]
                callback()
        self.assertFalse(app.investigation_busy)
        app._set_operation_state.assert_called_with("completed", "analyzed 7 retained packets")

    def test_imported_table_refresh_yields_and_finishes_once(self):
        app = self.host()
        app.capture_source_id = "source-1"
        app._packet_table_refresh_after_id = None
        app._refresh_packet_table_steps = MagicMock(return_value=iter([None, None]))
        done = MagicMock()
        ticks = iter(i * 0.01 for i in range(20))
        with patch("gui.packet_table.time.perf_counter", side_effect=lambda: next(ticks)):
            app._start_loaded_packet_table_refresh(done)
            self.assertIsNotNone(app._packet_table_refresh_after_id)
            for _ in range(2):
                callback = app.root.after.call_args.args[1]
                callback()
        done.assert_called_once()
        self.assertIsNone(app._packet_table_refresh_after_id)

    def test_filter_refresh_finishes_pending_import_render(self):
        app = self.host()
        app._packet_table_refresh_after_id = "pending"
        app._pending_table_refresh_done = MagicMock()
        done = app._pending_table_refresh_done
        app._refresh_packet_table_steps = MagicMock(return_value=iter([None]))
        app._refresh_packet_table()
        app.root.after_cancel.assert_called_once_with("pending")
        done.assert_called_once()
        self.assertIsNone(app._pending_table_refresh_done)

    def test_packet_navigation_switches_workspace(self):
        app = self.host()
        app.packet_table = MagicMock()
        app.packet_table.exists.return_value = True
        app.workspace, app.packet_view = MagicMock(), object()
        app.show_packet_details = MagicMock()
        app._jump_to_packet(17)
        app.workspace.select.assert_called_with(app.packet_view)
        app.packet_table.selection_set.assert_called_with('17')
        app.show_packet_details.assert_called_once_with(None)

    def test_table_refresh_preserves_ids_and_sort_order(self):
        app = self.host()
        app.packet_table = MagicMock()
        app.packet_table.get_children.return_value = ()
        app.packet_manager = PacketManager()
        for length in (90, 20):
            app.packet_manager.add(None, dict(timestamp='0', src='a', dst='b', protocol='TCP',
                sport=1, dport=2, length=length, ai_result=None))
        app._row_matches_display = lambda row: True
        app.current_sort_col, app.current_sort_desc = 'Length', False
        app.config = {'auto_scroll': False}
        app.result_label = MagicMock()
        app._refresh_packet_table()
        self.assertEqual(['2', '1'], [c.kwargs['iid'] for c in app.packet_table.insert.call_args_list])

    def test_close_signals_workers_and_cancels_callbacks_once(self):
        app = self.host()
        for name in ('shutdown_event', 'pcap_cancel_event', 'investigation_cancel_event', 'ai_stop_event'):
            setattr(app, name, threading.Event())
        app.stop_capture = MagicMock()
        app.ai_thread = MagicMock()
        app.ai_thread.is_alive.return_value = True
        app.ai_result_after_id, app.drain_after_id = 'ai', 'drain'
        app.health_after_id = app.io_poll_after_id = None
        app.on_closing()
        app.on_closing()
        self.assertTrue(app.investigation_cancel_event.is_set())
        app.ai_thread.join.assert_called_once_with(timeout=0.15)
        app.root.destroy.assert_called_once()
        self.assertEqual(2, app.root.after_cancel.call_count)
