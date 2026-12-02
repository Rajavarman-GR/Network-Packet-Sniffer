import json
import threading
import unittest

from core.investigation import InvestigationEngine
from core.investigation_export import build_export
from core.parser import get_packet_metadata
from tests.test_reassembly import packet


class EvidenceTests(unittest.TestCase):
    def records(self):
        parts = [b'GET /private?token=secret HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nHo', b'st: example.test\r\n\r\n']
        p1, p2 = packet(1, parts[0]), packet(1+len(parts[0]), parts[1])
        return [{'id': i+10, 'packet': p, **get_packet_metadata(p)} for i,p in enumerate((p1,p2))]

    def test_stable_ids_and_packet_stream_connection_reverse_links(self):
        records = self.records()
        engine = InvestigationEngine()
        a = engine.analyze(records, source_id='capture-1')
        b = engine.analyze(records, source_id='capture-1')
        self.assertEqual([e['evidence_id'] for e in a['evidence']], [e['evidence_id'] for e in b['evidence']])
        self.assertNotEqual(a['evidence'][0]['evidence_id'], engine.analyze(records, source_id='other')['evidence'][0]['evidence_id'])
        sid = a['packet_streams']['10'][0]
        self.assertEqual(a['streams'][0]['connection_id'], a['stream_connections'][sid])
        self.assertEqual([10,11], a['stream_observations'][0]['packet_ids'])
        self.assertEqual('example.test', a['stream_observations'][0]['host'])
        self.assertTrue(a['flows'][0]['finding_ids'])
        self.assertTrue(all(f['stream_ids'] for f in a['findings']))

    def test_export_allowlist_excludes_credentials_and_payloads(self):
        result = InvestigationEngine().analyze(self.records())
        raw = build_export(result)
        decoded = json.loads(raw)
        self.assertEqual('network-investigation/v1', decoded['schema'])
        for secret in (b'user:pass', b'dXNlcjpwYXNz', b'Authorization', b'/private', b'body_preview'):
            self.assertNotIn(secret, raw)
        self.assertEqual(2, decoded['packet_count'])
        self.assertTrue(decoded['evidence'][0]['packet_ids'])
        with self.assertRaisesRegex(ValueError, 'byte limit'):
            build_export(result, 10)

    def test_retention_cancel_and_absent_ai_limitations(self):
        result = InvestigationEngine(max_records=1).analyze(self.records())
        self.assertEqual(1, result['limitations']['omitted_records'])
        self.assertEqual(1, result['limitations']['missing_ai_results'])
        self.assertNotIn('10', result['packet_streams'])
        event = threading.Event(); event.set()
        result = InvestigationEngine().analyze(self.records(), event)
        self.assertTrue(result['limitations']['cancelled'])
        self.assertEqual([], result['evidence'])

    def test_no_fabricated_packet_ids(self):
        with self.assertRaisesRegex(ValueError, 'source packet IDs'):
            InvestigationEngine().analyze([{'packet': packet(1)}])

    def test_real_pcap_decimal_timestamps_export_as_numbers(self):
        from scapy.utils import EDecimal
        records = self.records()
        records[0]['packet'].time = EDecimal('123.456789')
        report = InvestigationEngine().analyze(records)
        decoded = json.loads(build_export(report))
        self.assertEqual(123.456789, decoded['evidence'][0]['timestamp'])
