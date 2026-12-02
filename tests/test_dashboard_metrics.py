import unittest
from types import SimpleNamespace

from core.dashboard_metrics import chart_data


class DashboardMetricsTests(unittest.TestCase):
    def test_aggregates_only_observed_records(self):
        rows = [
            {"packet": SimpleNamespace(time=10), "length": 60, "protocol": "TCP", "src": "a", "dst": "b"},
            {"packet": SimpleNamespace(time=11), "length": 40, "protocol": "UDP", "src": "a", "dst": "c"},
        ]
        result = chart_data(rows, bucket_count=2)
        self.assertEqual(sum(result["packets"]), 2)
        self.assertEqual(sum(result["bytes"]), 100)
        self.assertEqual(result["sources"][0], ("a", 2))
        self.assertEqual(len(result["pairs"]), 2)

    def test_missing_time_does_not_invent_series(self):
        result = chart_data([{"protocol": "ARP", "src": "a", "dst": "b"}])
        self.assertEqual(sum(result["packets"]), 0)
        self.assertEqual(result["protocols"], [("ARP", 1)])
        self.assertEqual(result["time_range"], (None, None))
