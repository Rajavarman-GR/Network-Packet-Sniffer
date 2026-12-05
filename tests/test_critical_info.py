import unittest

from core.critical_info import packet_assessment, review_investigation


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


if __name__ == "__main__":
    unittest.main()
