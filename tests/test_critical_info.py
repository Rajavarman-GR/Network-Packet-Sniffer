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
        self.assertTrue(any(c["kind"] == "Capture limitation" for c in result["cards"]))

    def test_empty_review(self):
        self.assertEqual([], review_investigation(None)["cards"])


if __name__ == "__main__":
    unittest.main()
