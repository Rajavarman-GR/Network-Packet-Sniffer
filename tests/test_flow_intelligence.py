import unittest

from core.flow_intelligence import explain_flow


class FlowIntelligenceTests(unittest.TestCase):
    def test_references_only_matching_stream(self):
        flow = {"source": "192.0.2.1", "destination": "198.51.100.1", "protocol": "TCP",
                "packet_count": 2, "total_bytes": 120, "duration": 1.5, "packet_ids": [1, 2]}
        streams = [{"stream_id": "s1", "packet_ids": [2], "properties": ["GAP_DETECTED"], "gaps": 1},
                   {"stream_id": "s2", "packet_ids": [9], "properties": [], "gaps": 0}]
        result = explain_flow(flow, streams)
        text = " ".join(result["facts"])
        self.assertIn("s1", text)
        self.assertNotIn("s2", text)
        self.assertIn("1, 2", text)

    def test_missing_flow_is_cautious(self):
        result = explain_flow(None)
        self.assertIn("unknown", result["summary"])
        self.assertIn("retained", result["limitations"])
