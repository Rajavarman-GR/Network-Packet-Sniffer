"""HTTP header and TLS handshake interpretation of contiguous stream prefixes."""
from core.decoders.http import _parse_http
from core.decoders.tls import _extract_sni, _HANDSHAKE_TYPES


def decode_stream(stream):
    """Return bounded observations; never join bytes across missing ranges."""
    data = stream.get('data', b'')[:65536]
    common = dict(stream_id=stream['stream_id'], connection_id=stream['connection_id'],
                  packet_ids=list(stream['packet_ids']), properties=list(stream['properties']))
    http = _parse_http(data)
    if http:
        # Report message framing conservatively; HTTP pipelining and chunked
        # bodies are outside this header-oriented interpreter.
        return [{**common, **http, 'incomplete': not http['headers_complete'] or http['body_incomplete']}]
    if not data or data[0] not in (20, 21, 22, 23):
        return []
    pos, pending, observations = 0, bytearray(), []
    incomplete = False
    for _ in range(128):
        if pos == len(data):
            break
        if len(data) - pos < 5:
            incomplete = True
            break
        kind, major = data[pos], data[pos+1]
        size = int.from_bytes(data[pos+3:pos+5], 'big')
        if kind not in (20, 21, 22, 23) or major != 3 or size > 18432:
            observations.append({**common, 'protocol': 'TLS', 'malformed': True})
            break
        if pos + 5 + size > len(data):
            incomplete = True
            break
        if kind == 22:
            pending.extend(data[pos+5:pos+5+size])
            while len(pending) >= 4 and len(observations) < 128:
                length = int.from_bytes(pending[1:4], 'big')
                if length > 65532 or len(pending) < length + 4:
                    break
                handshake_type = pending[0]
                item = {**common, 'protocol': 'TLS', 'handshake_type': _HANDSHAKE_TYPES.get(handshake_type, 'Unknown'),
                        'handshake_length': length, 'incomplete': False}
                if handshake_type == 1:
                    try:
                        name = _extract_sni(pending[4:4+length])
                    except (IndexError, ValueError):
                        name = None
                        item['malformed'] = True
                    if name:
                        item['server_name'] = name
                observations.append(item)
                del pending[:4+length]
        elif pending:
            incomplete = True
            break
        pos += 5 + size
    else:
        incomplete = pos < len(data)
    if pending or incomplete:
        observations.append({**common, 'protocol': 'TLS', 'incomplete': True,
                             'handshake_type': 'Incomplete handshake/record'})
    return observations[:128]
