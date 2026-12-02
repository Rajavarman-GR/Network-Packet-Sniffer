"""Bounded connection lifetimes and directional streams for IPv4/IPv6 TCP."""
from collections import OrderedDict, deque
import math

import scapy.all as scapy

from .models import ReassemblyLimits
from .tcp_stream import TCPStream


class StreamManager:
    def __init__(self, limits=None, source_id='retained-window'):
        self.limits = limits or ReassemblyLimits()
        self.source_id = str(source_id)[:256]
        self.active = OrderedDict()
        self.completed = deque()
        self.next_connection = 1
        self.watermark = 0.0
        self.discarded_connections = self.malformed_packets = 0
        self.cancelled = False
        self._buffered_bytes = 0

    @property
    def buffered_bytes(self):
        return self._buffered_bytes

    def _discard_completed(self):
        connection = self.completed.popleft()
        self._buffered_bytes -= sum(s.byte_count for s in connection['streams'].values())
        self.discarded_connections += 1

    def _retire(self, key, reason):
        connection = self.active.pop(key)
        for stream in connection['streams'].values():
            if reason:
                stream.properties.add(reason)
        if len(self.completed) >= self.limits.max_completed:
            self._discard_completed()
        self.completed.append(connection)

    def expire(self, timestamp):
        if not math.isfinite(float(timestamp)):
            raise ValueError('timestamp must be finite')
        self.watermark = max(self.watermark, float(timestamp))
        for key, connection in list(self.active.items()):
            if self.watermark - connection['last_seen'] > self.limits.inactive_seconds:
                self._retire(key, 'EXPIRED')

    def add(self, packet, packet_id, timestamp=None, cancel_event=None):
        if cancel_event is not None and cancel_event.is_set():
            self.cancelled = True
            return None
        try:
            if packet_id is None:
                raise ValueError('source packet ID is required')
            hash(packet_id)
            if not packet.haslayer(scapy.TCP):
                return None
            ip = packet.getlayer(scapy.IP) or packet.getlayer(scapy.IPv6)
            if ip is None:
                return None
            tcp = packet[scapy.TCP]
            src, dst = (str(ip.src), int(tcp.sport)), (str(ip.dst), int(tcp.dport))
            seq, flags = int(tcp.seq), int(tcp.flags)
            now = float(timestamp if timestamp is not None else packet.time)
            if not math.isfinite(now):
                raise ValueError('nonfinite timestamp')
            # IP fragments are not complete TCP segments. Never interpret them
            # as contiguous application bytes without IP reassembly.
            if packet.haslayer(scapy.IP) and (int(ip.frag) or int(ip.flags) & 1):
                raise ValueError('IP fragmentation is unsupported')
            if packet.haslayer(scapy.IPv6ExtHdrFragment):
                raise ValueError('IPv6 fragmentation is unsupported')
            payload = bytes(tcp.payload)
        except (AttributeError, ValueError, TypeError, IndexError, OverflowError):
            self.malformed_packets += 1
            return None
        self.expire(now)
        key = ('TCP', *sorted((src, dst)))
        direction = (src, dst)
        connection = self.active.get(key)
        if connection is not None and flags & 2 and not flags & 16:
            prior = connection['streams'].get(direction)
            if prior is not None and (prior.syn_sequence != seq or prior.fin_end is not None):
                self._retire(key, 'TUPLE_REUSED')
                connection = None
        if connection is None:
            if len(self.active) >= self.limits.max_connections:
                self._retire(next(iter(self.active)), 'EVICTED')
            cid = '{}:tcp:{}'.format(self.source_id, self.next_connection)
            self.next_connection += 1
            connection = dict(connection_id=cid, streams={}, last_seen=now)
            self.active[key] = connection
        self.active.move_to_end(key)
        connection['last_seen'] = max(now, connection['last_seen'])
        stream = connection['streams'].get(direction)
        if stream is None:
            stream = TCPStream(connection['connection_id'] + ':' + str(len(connection['streams'])),
                connection['connection_id'], src, dst, seq, self.limits)
            connection['streams'][direction] = stream
        # Completed records count against the same payload budget. Drop oldest
        # completed data before truncating the current stream.
        while self.completed and self.buffered_bytes + len(payload) > self.limits.max_total_bytes:
            self._discard_completed()
        budget = max(0, self.limits.max_total_bytes - self.buffered_bytes)
        before = stream.byte_count
        stream.insert(seq, payload, flags, packet_id, now, budget)
        self._buffered_bytes += stream.byte_count - before
        if flags & 4 or (len(connection['streams']) == 2 and
                         all(s.fin_end is not None for s in connection['streams'].values())):
            self._retire(key, 'RESET' if flags & 4 else None)
        return stream.stream_id

    def snapshots(self):
        return [s.snapshot() for c in list(self.completed) + list(self.active.values())
                for s in c['streams'].values()]
