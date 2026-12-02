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
        app.packet_count = 1020
        app._schedule_io_poll = MagicMock()
        app._set_operation_state = MagicMock()
        app._process_packet = MagicMock(side_effect=lambda *args, **kwargs: setattr(app, "packet_count", app.packet_count + 1))
        with patch("gui.app_controller.gc.collect") as collect:
            app.io_queue.put(("load_batch", "capture.pcap", [object()] * 3, None))
            app._poll_io_results()
            collect.assert_not_called()
            app.io_queue.put(("load_batch", "capture.pcap", [object()] * 3, None))
            app._poll_io_results()
            collect.assert_called_once()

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
