"""Fresh-process check that offline packet APIs do not initialize capture."""

import json
import subprocess
import sys
import unittest
from unittest.mock import patch


class StartupBootstrapTests(unittest.TestCase):
    def test_driver_setup_runs_once(self):
        from core import scapy_bootstrap as bootstrap
        with patch.object(bootstrap, "_capture_ready", False), \
             patch.object(bootstrap, "_set_conf_sockets") as setup:
            bootstrap.ensure_capture_ready()
            bootstrap.ensure_capture_ready()
        setup.assert_called_once()

    def test_gui_import_keeps_capture_initialization_deferred(self):
        code = ("import json; import gui.main_window; "
                "from core import scapy_bootstrap as b; "
                "print(json.dumps({'ready': b._capture_ready, 'packet_api': hasattr(b.scapy, 'PcapReader')}))")
        result = subprocess.check_output([sys.executable, "-c", code], text=True, timeout=15)
        state = json.loads(result)
        self.assertFalse(state["ready"])
        self.assertTrue(state["packet_api"])
