import unittest

from core.packet_intelligence import interpret_packet


class PacketIntelligenceTests(unittest.TestCase):
    def test_dns_facts_and_missing_model(self):
        row = {"protocol": "DNS", "src": "192.0.2.1", "dst": "192.0.2.53",
               "sport": 50000, "dport": 53, "length": 74}
        decoded = {"application": {"protocol": "DNS", "kind": "query", "queried_domain": "example.org"}}
        result = interpret_packet(row, decoded)
        self.assertIn("example.org", " ".join(result["facts"]))
        self.assertIn("Not configured", " ".join(result["security"]))
        self.assertNotIn("malicious", result["summary"].lower())

    def test_missing_metadata_is_graceful(self):
        for mode in ("Beginner", "Analyst", "Technical"):
            result = interpret_packet({}, {}, mode)
            self.assertIn("unknown", " ".join(result["facts"]).lower())
            self.assertTrue(result["guidance"])

    def test_prediction_is_distinct_from_fact(self):
        result = interpret_packet({"ai_result": {"available": True, "label": "SUSPICIOUS",
                                                "confidence": 0.8}}, {})
        self.assertIn("model output", " ".join(result["security"]))
        self.assertNotIn("SUSPICIOUS", " ".join(result["facts"]))

    def test_technical_flags_and_malformed_layers(self):
        decoded = {"layers": [{"name": "TCP", "fields": [("flags", "S")]}]}
        result = interpret_packet({}, decoded, "Technical")
        self.assertIn("TCP flags: S", result["facts"])
        self.assertTrue(interpret_packet({}, {"layers": None}, "Technical")["summary"])
