"""Traceable retained-window evidence without additional packet payload copies."""
import hashlib
import json
import math

from core.reassembly.protocols import decode_stream


def evidence_id(source_id, category, packet_ids, discriminator=''):
    encoded = json.dumps([source_id, category, packet_ids, discriminator], sort_keys=True,
                         default=str, separators=(',', ':')).encode('utf-8')
    return 'e:' + hashlib.sha256(encoded).hexdigest()[:24]


def correlate(report, manager, source_id, cancelled=False, omitted_records=0):
    streams = manager.snapshots()
    packet_streams, stream_connections = {}, {}
    for stream in streams:
        stream_connections[stream['stream_id']] = stream['connection_id']
        for pid in stream['packet_ids']:
            packet_streams.setdefault(str(pid), []).append(stream['stream_id'])
    evidence = []
    packet_evidence = {}
    for analysis in report['analyses']:
        pid = analysis['packet_id']
        related = packet_streams.get(str(pid), [])
        try:
            timestamp = float(analysis['timestamp'])
            if not math.isfinite(timestamp):
                timestamp = None
        except (ValueError, TypeError, OverflowError):
            timestamp = None
        item = dict(evidence_id=evidence_id(source_id, 'packet_fact', [pid]),
            source_id=source_id, category='packet_fact', packet_ids=[pid],
            stream_ids=related, connection_ids=sorted({stream_connections[s] for s in related}),
            timestamp=timestamp, origin='core.analysis',
            protocol=analysis['metadata'].get('protocol'),
            source=analysis['metadata'].get('src'), destination=analysis['metadata'].get('dst'),
            source_port=analysis['metadata'].get('sport'), destination_port=analysis['metadata'].get('dport'),
            explanation='Captured packet metadata; retained window only.')
        evidence.append(item)
        packet_evidence[str(pid)] = item['evidence_id']
    for finding in report['findings']:
        pid = finding['packet_id']
        category = 'ai_prediction' if finding['source_type'] == 'ai' else 'decoder_heuristic'
        related = packet_streams.get(str(pid), [])
        eid = evidence_id(source_id, category, [pid], json.dumps(finding['details'], sort_keys=True, default=str))
        finding.update(evidence_id=eid, category=category, source_id=source_id,
            packet_ids=[pid], stream_ids=related,
            connection_ids=sorted({stream_connections[s] for s in related}))
        if category == 'ai_prediction':
            finding.update(label=finding['details'].get('label'), confidence=finding['details'].get('confidence'),
                           model_version=finding['details'].get('model_version'))
        evidence.append({**finding, 'origin': 'runtime_model' if category == 'ai_prediction' else 'packet_decoder',
                         'explanation': 'Observation, not confirmation of malicious activity.'})
    observations = []
    for stream in streams:
        for index, observation in enumerate(decode_stream(stream)):
            observation.update(evidence_id=evidence_id(source_id, 'stream_observation', stream['packet_ids'],
                stream['stream_id'] + ':' + str(index)), source_id=source_id,
                category='stream_observation', origin='tcp_stream_decoder',
                packet_id=stream['packet_ids'][0] if stream['packet_ids'] else None,
                first_timestamp=stream['first_timestamp'], last_timestamp=stream['last_timestamp'],
                explanation='Decoded contiguous captured bytes; consult completeness properties.')
            evidence.append(observation)
            observations.append(observation)
            report['timeline'].append(dict(timestamp=stream['first_timestamp'] or 0,
                event_type='stream_observation', packet_id=observation['packet_id'],
                description=observation['protocol'] + ' stream observation',
                evidence_id=observation['evidence_id'], context=dict(stream_id=stream['stream_id'])))
    findings_by_packet = {}
    for finding in report['findings']:
        findings_by_packet.setdefault(str(finding['packet_id']), []).append(finding['evidence_id'])
    for flow in report['flows']:
        flow['connection_ids'] = sorted({stream_connections[s] for pid in flow['packet_ids']
                                         for s in packet_streams.get(str(pid), [])})
        flow['evidence_ids'] = [packet_evidence[str(pid)] for pid in flow['packet_ids']]
        flow['finding_ids'] = [eid for pid in flow['packet_ids'] for eid in findings_by_packet.get(str(pid), ())]
    for event in report['timeline']:
        event.setdefault('evidence_id', event.get('context', {}).get('evidence_id') or packet_evidence.get(str(event['packet_id'])))
    report.update(source_id=source_id, streams=streams, stream_observations=observations,
        evidence=evidence, packet_streams=packet_streams, stream_connections=stream_connections,
        limitations=dict(retained_window_only=True, cancelled=cancelled,
            omitted_records=omitted_records, discarded_connections=manager.discarded_connections,
            malformed_tcp_packets=manager.malformed_packets,
            missing_ai_results=sum(not a['ai'].get('available') for a in report['analyses'])))
    return report
