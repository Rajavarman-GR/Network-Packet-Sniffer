import threading
import time
import unittest
from unittest.mock import patch

from core.sniffer import PacketSniffer


class _DelayedAsyncSniffer:
    """Model Scapy's gap between thread launch and capture-loop readiness."""

    instance = None

    def __init__(self, **kwargs):
        self.running = False
        self.exception = None
        self.continue_sniff = None
        self.stop_cb = lambda: None
        self.ready_gate = threading.Event()
        self.stopped = threading.Event()
        self.started = threading.Event()
        self.thread = None
        type(self).instance = self

    def start(self):
        def run():
            self.running = True
            self.stop_cb = self.stopped.set
            self.started.set()
            self.ready_gate.wait(2)
            self.continue_sniff = True
            self.stopped.wait(2)
            self.running = False

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_cb()
        if self.thread is not None:
            self.thread.join(1)


class PacketSnifferLifecycleTests(unittest.TestCase):
    def test_constructor_failure_does_not_leave_starting_state(self):
        sniffer = PacketSniffer()
        with patch("core.sniffer.scapy.AsyncSniffer", side_effect=OSError("capture device missing")):
            with self.assertRaisesRegex(OSError, "capture device missing"):
                sniffer.start("missing", lambda packet: None)
        self.assertFalse(sniffer.starting)
        self.assertFalse(sniffer.running)

    def test_stop_during_startup_prevents_duplicate_and_allows_restart(self):
        class LateReady(_DelayedAsyncSniffer):
            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                self.started_callback = kwargs["started_callback"]

            def start(self):
                def run():
                    self.running = True
                    self.started.set()
                    self.ready_gate.wait(2)
                    self.continue_sniff = True
                    self.started_callback()
                    self.stopped.wait(2)
                    self.running = False
                self.thread = threading.Thread(target=run, daemon=True)
                self.thread.start()

            def stop(self, join=True):
                self.stopped.set()
                if join:
                    self.thread.join(1)

        sniffer = PacketSniffer(readiness_timeout=1)
        results = []
        with patch("core.sniffer.scapy.AsyncSniffer", LateReady):
            caller = threading.Thread(target=lambda: results.append(sniffer.start("test", lambda packet: None)))
            caller.start()
            fake = LateReady.instance
            deadline = time.monotonic() + 1
            while fake is None and time.monotonic() < deadline:
                time.sleep(.001)
                fake = LateReady.instance
            self.assertIsNotNone(fake)
            self.assertTrue(fake.started.wait(1))
            self.assertFalse(sniffer.start("test", lambda packet: None))
            sniffer.stop()
            caller.join(1)
            self.assertEqual(results, [False])
            self.assertTrue(sniffer.worker_alive)
            fake.ready_gate.set()
            fake.thread.join(1)
            self.assertFalse(fake.thread.is_alive())
            self.assertFalse(sniffer.worker_alive)
            self.assertFalse(sniffer.running)
            next_results = []
            retry = threading.Thread(target=lambda: next_results.append(sniffer.start("test", lambda packet: None)))
            retry.start()
            deadline = time.monotonic() + 1
            while LateReady.instance is fake and time.monotonic() < deadline:
                time.sleep(.001)
            replacement = LateReady.instance
            self.assertIsNot(replacement, fake)
            replacement.ready_gate.set()
            retry.join(1)
            self.assertEqual(next_results, [True])
            sniffer.stop()
            replacement.thread.join(1)
            self.assertFalse(replacement.thread.is_alive())

    def test_timed_out_start_is_stopped_when_capture_becomes_ready(self):
        class LateReady(_DelayedAsyncSniffer):
            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                self.started_callback = kwargs['started_callback']

            def start(self):
                def run():
                    self.running = True
                    self.ready_gate.wait(2)
                    self.continue_sniff = True
                    self.started_callback()
                    self.stopped.wait(2)
                    self.running = False
                self.thread = threading.Thread(target=run, daemon=True)
                self.thread.start()

            def stop(self, join=True):
                self.stopped.set()
                if join:
                    self.thread.join(1)

        sniffer = PacketSniffer(readiness_timeout=.01)
        with patch('core.sniffer.scapy.AsyncSniffer', LateReady):
            with self.assertRaises(TimeoutError):
                sniffer.start('test-interface', lambda packet: None)
            capture = sniffer.sniffer
            try:
                self.assertFalse(sniffer.start('test-interface', lambda packet: None))
                capture.ready_gate.set()
                capture.thread.join(1)
                self.assertTrue(capture.stopped.is_set())
                self.assertFalse(capture.thread.is_alive())
            finally:
                capture.ready_gate.set()
                capture.stopped.set()
                capture.thread.join(1)

    def test_start_waits_for_capture_readiness_before_immediate_stop(self):
        sniffer = PacketSniffer()
        errors = []
        result = []

        def start_capture():
            try:
                result.append(sniffer.start("test-interface", lambda packet: None))
            except Exception as exc:  # surfaced in the assertion below
                errors.append(exc)

        with patch("core.sniffer.scapy.AsyncSniffer", _DelayedAsyncSniffer):
            _DelayedAsyncSniffer.instance = None
            caller = threading.Thread(target=start_capture)
            caller.start()
            deadline = time.monotonic() + 1
            while _DelayedAsyncSniffer.instance is None and time.monotonic() < deadline:
                time.sleep(0.001)
            fake = _DelayedAsyncSniffer.instance
            self.assertIsNotNone(fake)
            self.assertTrue(fake.started.wait(1))
            time.sleep(0.03)
            self.assertTrue(caller.is_alive(), "start returned before Scapy was ready")

            fake.ready_gate.set()
            caller.join(1)
            try:
                self.assertFalse(caller.is_alive())
                self.assertEqual([], errors)
                self.assertEqual([True], result)
                worker = fake.thread
                sniffer.stop()
                self.assertFalse(worker.is_alive(), "immediate stop left the capture worker alive")
                self.assertFalse(sniffer.running)
            finally:
                fake.ready_gate.set()
                fake.stopped.set()
                caller.join(1)


if __name__ == "__main__":
    unittest.main()
