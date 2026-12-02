"""Privacy-minimized JSON export with a fixed schema and exclusive creation."""
import json
from pathlib import Path


def build_export(report, max_bytes=4 * 1024 * 1024):
    # Explicit allowlists: never serialize raw analysis dictionaries, decoder
    # findings, HTTP headers/URLs or payloads. Even finding messages may contain
    # credentials and must not cross this boundary.
    evidence = []
    for item in report.get('evidence', ()):
        evidence.append({k: item.get(k) for k in ('evidence_id', 'source_id', 'category',
            'origin', 'packet_ids', 'stream_ids', 'connection_ids', 'stream_id', 'connection_id',
            'timestamp', 'first_timestamp', 'last_timestamp', 'protocol', 'properties', 'explanation')})
        if item.get('category') == 'ai_prediction':
            evidence[-1].update({k:item.get(k) for k in ('label','confidence','model_version')})
    streams = [{k: s.get(k) for k in ('stream_id', 'connection_id', 'source', 'destination',
        'packet_ids', 'properties', 'gaps', 'buffered_bytes', 'retransmissions', 'conflicts',
        'first_timestamp', 'last_timestamp')} for s in report.get('streams', ())]
    result = dict(schema='network-investigation/v1', source_id=report.get('source_id'),
        packet_count=report.get('packet_count'), total_bytes=report.get('total_bytes'),
        conversation_count=len(report.get('flows', ())), limitations=report.get('limitations', {}),
        evidence=evidence, streams=streams,
        privacy='Payloads, headers, URLs, finding messages and AI feature values omitted; endpoints remain sensitive.')
    encoded = json.dumps(result, ensure_ascii=True, allow_nan=False, indent=2).encode('utf-8')
    if len(encoded) > max_bytes:
        raise ValueError('Investigation export exceeds configured byte limit; reduce retained scope')
    return encoded + b'\n'


def export_investigation(report, path, max_bytes=4 * 1024 * 1024):
    encoded = build_export(report, max_bytes)
    destination = Path(path)
    # Exclusive creation prevents silent replacement of earlier evidence.
    with destination.open('xb') as handle:
        handle.write(encoded)
    return len(encoded)
