import threading
import time

import scapy.all as scapy

from utils.logger import log_error


class PacketSniffer:

    def __init__(self):
        self.sniffer = None
        self.running = False
        self.filter_expression = None

    def start(self, interface, callback, filter_expression=None):
        if self.running:
            return False

        self.filter_expression = filter_expression or ""
        self.sniffer = scapy.AsyncSniffer(
            iface=interface,
            prn=callback,
            store=False,
            filter=self.filter_expression
        )

        try:
            self.sniffer.start()
            # AsyncSniffer.start() only launches its thread. On Windows, a
            # stop issued before _run installs stop_cb/continue_sniff can be
            # lost while the worker enters its blocking Npcap wait. Wait for
            # Scapy's capture loop readiness before exposing a started state.
            deadline = time.monotonic() + 5.0
            while not getattr(self.sniffer, "continue_sniff", False):
                if self.sniffer.exception is not None:
                    raise self.sniffer.exception
                worker = self.sniffer.thread
                if worker is None or not worker.is_alive():
                    raise RuntimeError("Capture worker exited before becoming ready")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Capture worker did not become ready")
                time.sleep(0.001)
        except Exception:
            self.sniffer = None
            self.filter_expression = None
            raise
        self.running = True
        return True

    def stop(self):
        """Stop packet capture safely."""
        if not self.running:
            return

        try:
            if self.sniffer is not None and getattr(self.sniffer, "running", True):
                self.sniffer.stop()
        except Exception as exc:
            log_error(f"Capture stop error: {exc}")
        finally:
            self.sniffer = None
            self.running = False
            self.filter_expression = None
