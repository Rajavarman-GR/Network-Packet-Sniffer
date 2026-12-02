import threading
import unittest

from scapy.all import IP, IPv6, TCP, Raw
from core.reassembly import ReassemblyLimits, StreamManager
from core.reassembly.protocols import decode_stream


def packet(seq, data=b'', flags='A', reverse=False, ipv6=False):
    src, dst = ('2001:db8::1', '2001:db8::2') if ipv6 else ('192.0.2.1', '192.0.2.2')
    if reverse:
        src, dst = dst, src
    ip = IPv6(src=src, dst=dst) if ipv6 else IP(src=src, dst=dst)
    p = ip / TCP(sport=80 if reverse else 10000, dport=10000 if reverse else 80, seq=seq, flags=flags)
    if data:
        p /= Raw(data)
    p.time = 100
    return p


class ReassemblyTests(unittest.TestCase):
    def assemble(self, segments, **limits):
        manager = StreamManager(ReassemblyLimits(**limits))
        for i, p in enumerate(segments):
            manager.add(p, i+1)
            self.assertLessEqual(manager.buffered_bytes, manager.limits.max_total_bytes)
            self.assertEqual(manager.buffered_bytes, sum(s.byte_count for c in
                list(manager.active.values()) + list(manager.completed) for s in c['streams'].values()))
        return manager, manager.snapshots()[0]

    def test_ordered_fin_and_packet_associations(self):
        _, s = self.assemble([packet(99, flags='S'), packet(100, b'abc'), packet(103, b'def'), packet(106, flags='F')])
        self.assertEqual(b'abcdef', s['data'])
        self.assertIn('COMPLETE', s['properties'])
        self.assertEqual([1,2,3,4], s['packet_ids'])

    def test_out_of_order_and_wraparound(self):
        for base in (99, 2**32-3):
            _, s = self.assemble([packet(base, flags='S'), packet((base+4)%2**32, b'def'), packet((base+1)%2**32, b'abc')])
            self.assertEqual(b'abcdef', s['data'])
            self.assertEqual([], s['gaps'])

    def test_duplicate_partial_and_conflicting_overlaps_first_seen_wins(self):
        _, s = self.assemble([packet(10, b'abcd'), packet(10, b'abcd'), packet(12, b'cdEF'), packet(11, b'XXXX')])
        self.assertEqual(b'abcdEF', s['data'])
        self.assertEqual(4, len(s['packet_ids']))
        self.assertGreater(s['retransmissions'], 0)
        self.assertIn('CONFLICTING_OVERLAP', s['properties'])

    def test_gap_never_becomes_fake_contiguous_message(self):
        _, s = self.assemble([packet(0, flags='S'), packet(1, b'GET '), packet(10, b'HTTP/1.1\r\n\r\n'), packet(26, flags='F')])
        self.assertEqual(b'GET ', s['data'])
        self.assertIn('GAP_DETECTED', s['properties'])
        self.assertEqual([], decode_stream(s))

    def test_midstream_reorder_and_ipv6(self):
        _, s = self.assemble([packet(5, b'ef', ipv6=True), packet(1, b'abcd', ipv6=True)])
        self.assertEqual(b'abcdef', s['data'])
        self.assertIn('MIDSTREAM_CAPTURE', s['properties'])

    def test_connection_directions_and_tuple_reuse(self):
        m, _ = self.assemble([packet(0, flags='S'), packet(100, flags='SA', reverse=True),
            packet(1, b'a', flags='F'), packet(101, flags='F', reverse=True), packet(500, flags='S')])
        streams = m.snapshots()
        self.assertEqual(3, len(streams))
        self.assertEqual(streams[0]['connection_id'], streams[1]['connection_id'])
        self.assertNotEqual(streams[0]['connection_id'], streams[2]['connection_id'])

    def test_syn_retransmission_does_not_create_lifetime(self):
        m, _ = self.assemble([packet(0, flags='S'), packet(0, flags='S'), packet(5, flags='S')])
        self.assertEqual(2, len(m.snapshots()))
        self.assertIn('TUPLE_REUSED', m.snapshots()[0]['properties'])

    def test_reset_expiration_completed_and_connection_limits(self):
        m, s = self.assemble([packet(0, b'a', flags='R')], max_completed=1)
        self.assertIn('RESET', s['properties'])
        m.add(packet(2, b'b'), 2)
        m.expire(401)
        self.assertEqual(1, len(m.snapshots()))
        self.assertEqual(1, m.discarded_connections)
        self.assertIn('EXPIRED', m.snapshots()[0]['properties'])
        m = StreamManager(ReassemblyLimits(max_connections=1))
        m.add(packet(1), 1)
        p = packet(2); p[TCP].sport = 123
        m.add(p, 2)
        self.assertEqual(1, len(m.active))
        self.assertIn('EVICTED', m.snapshots()[0]['properties'])

    def test_accounting_across_lifetimes_and_cancellation(self):
        m = StreamManager(ReassemblyLimits(max_connections=1, max_completed=1,
                                           max_total_bytes=5, inactive_seconds=1))
        def check(expected):
            actual = sum(s.byte_count for c in list(m.active.values()) + list(m.completed)
                         for s in c['streams'].values())
            self.assertEqual(expected, m.buffered_bytes)
            self.assertEqual(actual, m.buffered_bytes)

        m.add(packet(1, b'abc'), 1, timestamp=100); check(3)
        m.add(packet(2, b'bc'), 2, timestamp=100); check(3)
        m.add(packet(4, b'de', flags='R'), 3, timestamp=100); check(5)
        m.add(packet(10, b'xy'), 4, timestamp=100); check(2)
        event = threading.Event(); event.set()
        m.add(packet(12, b'z'), 5, timestamp=100, cancel_event=event); check(2)
        m.expire(102); check(2)
        other = packet(1, b'123'); other[TCP].sport = 123
        m.add(other, 6, timestamp=102); check(5)
        third = packet(1, b'k'); third[TCP].sport = 124
        m.add(third, 7, timestamp=102); check(4)

    def test_expiration_is_not_delayed_by_recent_sweep(self):
        m = StreamManager(ReassemblyLimits(inactive_seconds=1))
        m.add(packet(1, b'a'), 1, timestamp=100)
        other = packet(1); other[TCP].sport = 123
        m.add(other, 2, timestamp=100.8)
        m.add(packet(2, b'b'), 3, timestamp=101.1)
        self.assertEqual(2, len([s for s in m.snapshots() if s['source'][1] == 10000]))

    def test_byte_output_segment_and_reference_limits(self):
        _, s = self.assemble([packet(1, b'abcdef'), packet(7, b'gh')], max_stream_bytes=4, max_total_bytes=4,
                             max_output_bytes=2, max_packet_refs=1)
        self.assertEqual(4, s['buffered_bytes'])
        self.assertEqual(b'ab', s['data'])
        self.assertTrue({'TRUNCATED','OUTPUT_TRUNCATED','REFERENCES_TRUNCATED'}.issubset(s['properties']))
        _, s = self.assemble([packet(1, b'a'), packet(5, b'b')], max_segments=1)
        self.assertEqual(b'a', s['data'])
        self.assertIn('TRUNCATED', s['properties'])

    def test_invalid_limits_malformed_packets_and_cancellation(self):
        for value in (0, -1, float('nan'), True, 1.5):
            with self.assertRaises(ValueError):
                ReassemblyLimits(max_connections=value)
        m = StreamManager()
        self.assertIsNone(m.add(None, 1))
        self.assertEqual(1, m.malformed_packets)
        event = threading.Event(); event.set()
        self.assertIsNone(m.add(packet(1), 1, cancel_event=event))
        self.assertTrue(m.cancelled)
        self.assertEqual([], m.snapshots())

    def test_fragmented_http_headers_and_incomplete_message(self):
        first = b'GET /test HTTP/1.1\r\nHo'
        _, s = self.assemble([packet(1, first), packet(1 + len(first), b'st: example.test\r\n\r\n')])
        app = decode_stream(s)[0]
        self.assertEqual('example.test', app['host'])
        self.assertFalse(app['incomplete'])
        _, s = self.assemble([packet(1, b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx')])
        self.assertTrue(decode_stream(s)[0]['incomplete'])

    def test_fragmented_tls_handshake_across_records_and_segments(self):
        name = b'example.test'
        names = b'\x00' + len(name).to_bytes(2,'big') + name
        ext = b'\x00\x00' + (len(names)+2).to_bytes(2,'big') + len(names).to_bytes(2,'big') + names
        body = b'\x03\x03' + b'0'*32 + b'\x00\x00\x02\x13\x01\x01\x00' + len(ext).to_bytes(2,'big') + ext
        hs = b'\x01' + len(body).to_bytes(3,'big') + body
        record = lambda data: b'\x16\x03\x03' + len(data).to_bytes(2,'big') + data
        wire = record(hs[:15]) + record(hs[15:])
        _, s = self.assemble([packet(1,wire[:9]), packet(10,wire[9:])])
        self.assertEqual('example.test', decode_stream(s)[0]['server_name'])
        _, s = self.assemble([packet(1,wire[:-2])])
        self.assertTrue(decode_stream(s)[-1]['incomplete'])

    def test_malformed_stream_content_is_bounded(self):
        _, s = self.assemble([packet(1,b'\x16\x03\x03\xff\xff')])
        self.assertTrue(decode_stream(s)[0]['malformed'])
