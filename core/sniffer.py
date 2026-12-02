import threading
import time
import math

import scapy.all as scapy

from utils.logger import log_error


class PacketSniffer:

    def __init__(self, readiness_timeout=5.0):
        if not math.isfinite(float(readiness_timeout)) or readiness_timeout <= 0:
            raise ValueError('Capture readiness timeout must be positive and finite')
        self.readiness_timeout = float(readiness_timeout)
        self.sniffer = None
        self.running = False
        self.filter_expression = None
        self._lock = threading.RLock()
        self._starting = False
        self._start_cancel = None

    @property
    def starting(self):
        with self._lock:
            return self._starting

    @property
    def worker_alive(self):
        worker = getattr(self.sniffer, "thread", None)
        return bool(worker is not None and worker.is_alive())

    def start(self, interface, callback, filter_expression=None):
        with self._lock:
            if self.running or self._starting:
                return False
            # A timed-out OS capture initialization may still be in progress.
            prior = getattr(self.sniffer, 'thread', None)
            if prior is not None and prior.is_alive():
                return False
            self._starting = True
            cancelled = threading.Event()
            self._start_cancel = cancelled

        def stop_if_cancelled():
            if cancelled.is_set():
                try:
                    self._stop_handle(capture)
                except Exception as exc:
                    log_error('Late capture startup cleanup failed: {}'.format(type(exc).__name__))

        capture = None
        try:
            self.filter_expression = filter_expression or ""
            capture = scapy.AsyncSniffer(
                iface=interface, prn=callback, store=False,
                filter=self.filter_expression, started_callback=stop_if_cancelled,
            )
            self.sniffer = capture
            capture.start()
            # AsyncSniffer.start() only launches its thread. On Windows, a
            # stop issued before _run installs stop_cb/continue_sniff can be
            # lost while the worker enters its blocking Npcap wait. Wait for
            # Scapy's capture loop readiness before exposing a started state.
            deadline = time.monotonic() + self.readiness_timeout
            while not getattr(capture, "continue_sniff", False):
                if cancelled.is_set():
                    return False
                if capture.exception is not None:
                    raise capture.exception
                worker = capture.thread
                if worker is None or not worker.is_alive():
                    raise RuntimeError("Capture worker exited before becoming ready")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Capture worker did not become ready")
                time.sleep(0.001)
        except Exception:
            cancelled.set()
            if capture is not None and getattr(capture, 'continue_sniff', False):
                stop_if_cancelled()
            worker = getattr(capture, 'thread', None)
            if worker is None or not worker.is_alive():
                self.sniffer = None
            self.filter_expression = None
            raise
        finally:
            with self._lock:
                self._starting = False
                self._start_cancel = None
        if cancelled.is_set():
            self._stop_handle(capture)
            return False
        with self._lock:
            self.running = True
        return True

    def stop(self):
        """Stop packet capture safely."""
        with self._lock:
            if self._start_cancel is not None:
                self._start_cancel.set()
            capture = self.sniffer
            was_running = self.running
            self.running = False
            self.filter_expression = None
        if not was_running:
            if capture is not None and getattr(capture, "continue_sniff", False):
                self._stop_handle(capture)
            return
        try:
            if capture is not None and getattr(capture, "running", True):
                self._stop_handle(capture)
        except Exception as exc:
            log_error(f"Capture stop error: {exc}")
        finally:
            if capture is not None and not getattr(getattr(capture, "thread", None), "is_alive", lambda: False)():
                self.sniffer = None

    @staticmethod
    def _stop_handle(capture):
        try:
            capture.stop(join=False)
        except TypeError:
            capture.stop()
        worker = getattr(capture, "thread", None)
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=1.0)
