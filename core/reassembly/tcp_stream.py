"""Directional interval assembler with deterministic first-observed-byte policy."""
from .sequence_tracking import relative_sequence


class TCPStream:
    def __init__(self, stream_id, connection_id, source, destination, sequence, limits):
        self.stream_id, self.connection_id = stream_id, connection_id
        self.source, self.destination = source, destination
        self.anchor, self.limits = int(sequence), limits
        self.segments = []
        self.packet_ids = []
        self._packet_ids = set()
        self.properties = set()
        self.syn_start = self.fin_end = None
        self.syn_sequence = None
        self.byte_count = self.retransmissions = self.conflicts = 0
        self.first_timestamp = self.last_timestamp = None

    def insert(self, sequence, payload, flags, packet_id, timestamp, budget):
        if packet_id not in self._packet_ids:
            if len(self.packet_ids) < self.limits.max_packet_refs:
                self.packet_ids.append(packet_id)
                self._packet_ids.add(packet_id)
            else:
                self.properties.add('REFERENCES_TRUNCATED')
        self.first_timestamp = timestamp if self.first_timestamp is None else min(timestamp, self.first_timestamp)
        self.last_timestamp = timestamp if self.last_timestamp is None else max(timestamp, self.last_timestamp)
        offset = relative_sequence(sequence, self.anchor)
        if flags & 2:
            self.syn_sequence = int(sequence)
            self.syn_start = offset + 1
            offset += 1
        if flags & 1:
            self.fin_end = offset + len(payload)
        if flags & 4:
            self.properties.add('RESET')
        if not payload:
            return
        # Subtract all accepted ranges from this insertion; compare overlaps
        # before discarding them. Conflicting bytes never replace old evidence.
        pending = [(offset, payload)]
        for start, data in self.segments:
            end = start + len(data)
            following = []
            for pos, chunk in pending:
                stop = pos + len(chunk)
                left, right = max(pos, start), min(stop, end)
                if left < right:
                    self.retransmissions += 1
                    if chunk[left-pos:right-pos] != data[left-start:right-start]:
                        self.conflicts += 1
                        self.properties.add('CONFLICTING_OVERLAP')
                    if pos < left:
                        following.append((pos, chunk[:left-pos]))
                    if right < stop:
                        following.append((right, chunk[right-pos:]))
                else:
                    following.append((pos, chunk))
            pending = following
            if not pending:
                break
        allowance = min(budget, self.limits.max_stream_bytes - self.byte_count)
        accepted = []
        for pos, chunk in pending:
            if len(chunk) > allowance:
                self.properties.add('TRUNCATED')
                chunk = chunk[:allowance]
            if chunk:
                accepted.append((pos, chunk))
                allowance -= len(chunk)
        combined = sorted(self.segments + accepted)
        merged = []
        for pos, chunk in combined:
            if merged and merged[-1][0] + len(merged[-1][1]) == pos:
                oldpos, oldchunk = merged[-1]
                merged[-1] = (oldpos, oldchunk + chunk)
            else:
                merged.append((pos, chunk))
        if len(merged) > self.limits.max_segments:
            # Reject the entire insertion rather than silently dropping old bytes.
            self.properties.add('TRUNCATED')
            return
        self.segments = merged
        self.byte_count = sum(len(chunk) for _, chunk in merged)

    def snapshot(self):
        properties = set(self.properties)
        gaps = []
        start = self.syn_start
        if start is None:
            properties.add('MIDSTREAM_CAPTURE')
            start = self.segments[0][0] if self.segments else 0
        cursor = start
        chunks = []
        remaining = self.limits.max_output_bytes
        for offset, data in self.segments:
            if offset > cursor:
                gaps.append((cursor, offset))
            if offset < start:
                properties.add('BEFORE_SYN_DATA')
            cursor = max(cursor, offset + len(data))
            if remaining:
                shown = data[:remaining]
                chunks.append({'offset': offset, 'data': shown})
                remaining -= len(shown)
        if self.fin_end is not None and cursor < self.fin_end:
            gaps.append((cursor, self.fin_end))
        if gaps:
            properties.add('GAP_DETECTED')
        if self.byte_count > self.limits.max_output_bytes:
            properties.add('OUTPUT_TRUNCATED')
        complete = (self.syn_start is not None and self.fin_end == cursor and not gaps
                    and not properties.intersection({'TRUNCATED', 'RESET', 'EVICTED', 'BEFORE_SYN_DATA', 'CONFLICTING_OVERLAP'}))
        properties.add('COMPLETE' if complete else 'PARTIAL')
        # Never bridge gaps for application parsing. Return only the contiguous
        # prefix at the expected origin, with all other chunks separately located.
        prefix = chunks[0]['data'] if chunks and chunks[0]['offset'] == start else b''
        return dict(stream_id=self.stream_id, connection_id=self.connection_id,
            source=self.source, destination=self.destination, packet_ids=list(self.packet_ids),
            first_timestamp=self.first_timestamp, last_timestamp=self.last_timestamp,
            properties=sorted(properties), gaps=gaps, chunks=chunks, data=prefix,
            buffered_bytes=self.byte_count, retransmissions=self.retransmissions, conflicts=self.conflicts)
