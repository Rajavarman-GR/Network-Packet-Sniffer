"""Keep Scapy's Windows driver reload off the desktop startup path.

Scapy packet APIs are needed for offline PCAP review. On Windows its import
also reloads Npcap interfaces, which can block in native code. Defer only that
socket setup until live capture; invoke Scapy's own setup function unchanged.
"""

import sys
import threading

import scapy.config as scapy_config

_set_conf_sockets = scapy_config._set_conf_sockets
_capture_ready = "scapy.all" in sys.modules
_capture_init_lock = threading.Lock()

if not _capture_ready:
    scapy_config._set_conf_sockets = lambda: None
    try:
        import scapy.all as scapy
    finally:
        scapy_config._set_conf_sockets = _set_conf_sockets
else:
    import scapy.all as scapy


def ensure_capture_ready():
    """Initialize Scapy's real sockets once, from a background worker."""
    global _capture_ready
    if _capture_ready:
        return
    if not _capture_init_lock.acquire(blocking=False):
        raise RuntimeError("Network interface initialization is already in progress")
    try:
        if not _capture_ready:
            _set_conf_sockets()
            _capture_ready = True
    finally:
        _capture_init_lock.release()
