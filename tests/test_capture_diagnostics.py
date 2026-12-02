import unittest

from core.capture_diagnostics import describe_capture_error


class CaptureDiagnosticsTests(unittest.TestCase):
    def test_known_failure_categories(self):
        cases = ((TimeoutError("late"), "timed out"),
                 (PermissionError("Access denied"), "permission"),
                 (OSError("Npcap missing"), "driver"),
                 (ValueError("filter syntax error"), "filter"),
                 (OSError("No such interface"), "interface"))
        for error, expected in cases:
            self.assertIn(expected, describe_capture_error(error, "loopback")["title"].lower())

    def test_unclassified_error_has_safe_fallback(self):
        result = describe_capture_error(RuntimeError("worker exited"), "test")
        self.assertIn("Capture worker failed", result["title"])
        self.assertIn("RuntimeError", result["detail"])
