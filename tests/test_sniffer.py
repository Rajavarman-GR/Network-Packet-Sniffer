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
