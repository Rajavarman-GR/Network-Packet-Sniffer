import unittest

from core.behavioral_heuristics import BehavioralHeuristics


class BehavioralHeuristicsTests(unittest.TestCase):
    def test_sequence_required_and_window_expires(self):
        detector = BehavioralHeuristics(window_seconds=5, rate_threshold=4,
                                        port_threshold=3, syn_threshold=3)
        for index in range(2):
            result = detector.observe({"src": "192.0.2.1", "protocol": "TCP", "dport": 100 + index},
                                      timestamp=index, tcp_flags="S")
            self.assertEqual(result, [])
        result = detector.observe({"src": "192.0.2.1", "protocol": "TCP", "dport": 102},
                                  timestamp=2, tcp_flags="S")
        self.assertEqual(len(result), 2)
        result = detector.observe({"src": "192.0.2.1", "protocol": "TCP", "dport": 80},
                                  timestamp=20, tcp_flags="A")
        self.assertEqual(result, [])

    def test_high_rate_and_bounded_sources(self):
        detector = BehavioralHeuristics(max_sources=2, max_events=3, rate_threshold=3)
        for index in range(3):
            result = detector.observe({"src": "a", "protocol": "UDP"}, timestamp=index)
        self.assertIn("high rate", result[0])
        detector.observe({"src": "b"}, timestamp=3)
        detector.observe({"src": "c"}, timestamp=4)
        self.assertEqual(len(detector.sources), 2)
        self.assertNotIn("a", detector.sources)

    def test_findings_reference_observed_packet_ids(self):
        detector = BehavioralHeuristics(rate_threshold=2)
        detector.observe({"src": "192.0.2.1"}, timestamp=1, packet_id=7)
        findings = detector.observe({"src": "192.0.2.1"}, timestamp=2, packet_id=8)
        self.assertIn("7, 8", findings[0])
