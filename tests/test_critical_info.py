import unittest
import sys
from types import SimpleNamespace
from unittest.mock import patch

from core.critical_info import CaptureReview, packet_assessment, review_investigation


class CriticalInfoTests(unittest.TestCase):
    def test_model_absence_is_not_a_safe_verdict(self):
        self.assertEqual("ML: unavailable", packet_assessment({"ai_result": {"available": False}}))
        self.assertEqual("Review: heuristic", packet_assessment({
            "ai_result": {"available": False}, "heuristic_findings": ["Review sequence"]}))

    def test_review_prioritizes_evidence_and_limits_references(self):
        data = {"packet_count": 3, "flows": [{"source": "a", "destination": "b", "packet_count": 2}],
                "findings": [{"source_type": "ai", "packet_id": 2,
                              "details": {"label": "SUSPICIOUS"}},
                             {"source_type": "decoder_heuristic", "packet_id": 99,
                              "details": {"message": "Inspect DNS response"}}],
                "streams": [{"gaps": 1}], "limitations": {"missing_ai_results": 1}}
        records = [{"id": 2, "heuristic_findings": ["Repeated SYNs"]}]
        result = review_investigation(data, records)
        self.assertIn("retained packets", result["summary"])
        self.assertEqual(1, len(result["flows"]))
        self.assertEqual(2, result["cards"][0]["packet_id"])
        self.assertTrue(any(c["packet_id"] is None for c in result["cards"]))
        self.assertTrue(any(c["kind"] == "Data quality" for c in result["cards"]))

    def test_groups_repeated_alerts_with_traceable_rule_and_model_separation(self):
        records = [
            {"id": 1, "src": "10.0.0.1", "dst": "10.0.0.2", "timestamp": "10:00",
             "heuristic_findings": ["10 TCP SYN attempts from 10.0.0.1. Evidence packet IDs: 1"]},
            {"id": 2, "src": "10.0.0.1", "dst": "10.0.0.3", "timestamp": "10:01",
             "heuristic_findings": ["11 TCP SYN attempts from 10.0.0.1. Evidence packet IDs: 1, 2"]},
        ]
        data = {"packet_count": 2, "flows": [{"source": "10.0.0.1", "destination": "10.0.0.2",
                "packet_ids": [1], "packet_count": 1, "total_bytes": 64}],
                "dns": [{"packet_id": 1, "queried_domain": "example.test", "record_type": "A"}], "findings": [
            {"source_type": "ai", "packet_id": 2, "kind": "SUSPICIOUS",
             "details": {"label": "SUSPICIOUS"}}]}
        cases = review_investigation(data, records)["cards"]
        self.assertEqual(2, len(cases))
        self.assertEqual("Behavioral heuristic", cases[0]["kind"])
        self.assertEqual([1, 2], cases[0]["packet_ids"])
        self.assertEqual(64, cases[0]["related_flows"][0]["total_bytes"])
        self.assertIn("example.test", cases[0]["observations"][0])
        self.assertEqual("Observed tcp syn attempts: 10", cases[0]["threshold"])
        self.assertEqual("ML prediction", cases[1]["kind"])
        self.assertIn("not a confirmed attack", cases[1]["trigger"])

    def test_empty_review(self):
        self.assertEqual([], review_investigation(None)["cards"])

    def test_full_capture_retains_signal_counts_but_only_links_retained_packets(self):
        capture = CaptureReview()
        payload = SimpleNamespace(analyze_payload_findings=lambda packet: [])
        with patch.dict(sys.modules, {"core.decoder": payload}):
            for pid, signal in ((1, "20 TCP SYN attempts from a."),
                                (2, "a contacted 20 distinct TCP destination ports."),
                                (3, "101 packets from a (high rate threshold: 100).")):
                capture.observe({"id": pid, "src": "a", "dst": "b", "timestamp": "10:00",
                                 "heuristic_findings": [signal], "packet": None})
        report = {"packet_count": 1, "flows": [], "findings": []}
        cases = review_investigation(report, [{"id": 3}], capture_review=capture.snapshot())
        self.assertIn("3 imported packets", cases["summary"])
        self.assertEqual("Review first", cases["cards"][0]["priority"])
        self.assertIn("correlated observations", cases["cards"][0]["priority_reason"])
        self.assertIsNone(cases["cards"][0]["packet_id"])
        self.assertEqual("Context", cases["cards"][-1]["priority"])

    def test_capture_review_pins_early_credential_sample(self):
        capture = CaptureReview()
        packet = SimpleNamespace(time=10)
        payload = SimpleNamespace(analyze_payload_findings=lambda packet: [{
            "category": "cleartext_credentials", "message": "Cleartext FTP USER command detected."}])
        with patch.dict(sys.modules, {"core.decoder": payload}):
            self.assertTrue(capture.observe({"id": 1, "packet": packet, "length": 64,
                "src": "a", "dst": "b", "heuristic_findings": []}))
        case = review_investigation({"packet_count": 1, "flows": [], "findings": []},
                                    [], capture_review=capture.snapshot())["cards"][0]
        self.assertEqual("Investigate", case["priority"])
        self.assertEqual(1, case["packet_id"])

    def test_modbus_write_is_an_investigation_lead(self):
        capture = CaptureReview()
        payload = SimpleNamespace(analyze_payload_findings=lambda packet: [{
            "category": "industrial_control_write",
            "message": "Modbus write request for single coil observed; device outcome requires response verification.",
            "evidence": "function 5, transaction 3"}])
        with patch.dict(sys.modules, {"core.decoder": payload}):
            capture.observe({"id": 1, "src": "client", "dst": "controller", "packet": None,
                             "length": 60, "heuristic_findings": []})
        case = review_investigation({"packet_count": 1, "flows": [], "findings": []},
                                    [{"id": 1}], capture_review=capture.snapshot())["cards"][0]
        self.assertEqual("Investigate", case["priority"])
        self.assertIn("response", case["priority_reason"])

    def test_capture_review_group_cap_reports_omission_without_losing_count(self):
        capture = CaptureReview(max_groups=2)
        payload = SimpleNamespace(analyze_payload_findings=lambda packet: [])
        with patch.dict(sys.modules, {"core.decoder": payload}):
            for pid in range(1, 5):
                capture.observe({"id": pid, "src": f"2001:db8::{pid}", "dst": "2001:db8::ff",
                                 "packet": None, "length": 60,
                                 "heuristic_findings": ["101 packets (high rate threshold: 100)."]})
        snapshot = capture.snapshot()
        self.assertEqual(4, snapshot["packet_count"])
        self.assertEqual(2, len(snapshot["cases"]))
        self.assertEqual(2, snapshot["omitted_groups"])

    def test_missing_supporting_packet_is_not_presented_as_openable(self):
        capture = CaptureReview()
        payload = SimpleNamespace(analyze_payload_findings=lambda packet: [])
        with patch.dict(sys.modules, {"core.decoder": payload}):
            capture.observe({"id": 7, "src": "2001:db8::1", "dst": "2001:db8::2",
                             "packet": None, "length": 60,
                             "heuristic_findings": ["101 packets (high rate threshold: 100)."]})
        case = review_investigation({"packet_count": 0, "flows": [], "findings": []},
                                    [], capture_review=capture.snapshot())["cards"][0]
        self.assertIsNone(case["packet_id"])
        self.assertEqual([], case["packet_ids"])

    def test_nonoverlapping_rule_bursts_are_not_correlated(self):
        capture = CaptureReview()
        payload = SimpleNamespace(analyze_payload_findings=lambda packet: [])
        events = ((1, 0, "a contacted 12 distinct TCP destination ports."),
                  (2, 50, "12 TCP SYN attempts from a."),
                  (3, 100, "a contacted 12 distinct TCP destination ports."))
        with patch.dict(sys.modules, {"core.decoder": payload}):
            for pid, epoch, finding in events:
                capture.observe({"id": pid, "src": "a", "dst": "b",
                                 "packet": SimpleNamespace(time=epoch), "length": 60,
                                 "heuristic_findings": [finding]})
        cards = review_investigation({"packet_count": 0, "flows": [], "findings": []},
                                     [], capture_review=capture.snapshot())["cards"]
        self.assertEqual(2, len(cards))
        self.assertTrue(all(card["priority"] == "Investigate" for card in cards))


if __name__ == "__main__":
    unittest.main()
