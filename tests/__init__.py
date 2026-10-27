"""Offline test environment setup.

Scapy 2.7 initializes its interface list and service cache while importing
``scapy.all``. The unit tests use only synthetic packets, so give Scapy an
empty interface list and disable its optional on-disk cache for this process.
Keep temporary fixtures under the repository so test execution does not rely
on a user-specific system temp directory.
"""

import atexit
import shutil
import tempfile
from pathlib import Path

_TEMP_ROOT = Path(__file__).resolve().parent / ".test-tmp"
_TEMP_ROOT.mkdir(exist_ok=True)
tempfile.tempdir = str(_TEMP_ROOT)
atexit.register(shutil.rmtree, _TEMP_ROOT, ignore_errors=True)

# Scapy 2.7 exposes these configuration objects. Import its lower-level
# modules first so test packet construction does not discover host interfaces
# or touch the per-user service cache.
import scapy.main

scapy.main.SCAPY_CACHE_FOLDER = None

import scapy.config
from scapy.interfaces import NetworkInterfaceDict

_test_interfaces = NetworkInterfaceDict()
_test_interfaces.reload = lambda: None
scapy.config.conf.ifaces = _test_interfaces
