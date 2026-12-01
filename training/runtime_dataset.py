"""Build explicitly labeled runtime features from authorized PCAP sessions.

Run: python -m training.runtime_dataset manifest.json output.csv
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

from ai.feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from ai.flow_tracker import FlowTracker
from core.parser import get_packet_metadata
from core.pcap import iter_pcap_batches
from training.dataset_adapter import normalize_label, _parse_numeric

COLUMNS = (*FEATURE_NAMES, 'label', 'group_id', 'capture_id', 'packet_sha256')
MAX_ROWS = 200000


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _check_cancel(event):
    if event is not None and event.is_set():
        raise InterruptedError('Runtime dataset preparation cancelled')


def build_dataset(manifest_path, output_path, cancel_event=None, max_rows=MAX_ROWS):
    manifest_path, output_path = Path(manifest_path), Path(output_path)
    if manifest_path.stat().st_size > 1024 * 1024:
        raise ValueError('Manifest exceeds 1 MiB')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    captures = manifest.get('captures', [])
    if not isinstance(captures, list) or not captures or len(captures) > 1000:
        raise ValueError('Manifest needs 1 to 1000 captures')
    if not str(manifest.get('provenance', '')).strip():
        raise ValueError('Document label provenance and collection authorization')
    sidecar = output_path.with_suffix(output_path.suffix + '.metadata.json')
    if output_path.exists() or sidecar.exists():
        raise FileExistsError('Dataset or metadata already exists')
    sources, count, ids = [], 0, set()
    minimum, maximum = [float('inf')] * 23, [float('-inf')] * 23
    created = []
    try:
        with output_path.open('x', newline='', encoding='utf-8') as destination:
            created.append(output_path)
            writer = csv.writer(destination)
            writer.writerow(COLUMNS)
            for capture in captures:
                _check_cancel(cancel_event)
                cid, group = str(capture.get('capture_id', '')).strip(), str(capture.get('group_id', '')).strip()
                if not cid or not group or cid in ids or max(len(cid), len(group)) > 256:
                    raise ValueError('Unique capture_id and nonempty group_id (up to 256 characters) required')
                ids.add(cid)
                pcap = (manifest_path.parent / capture['path']).resolve()
                if 'label' not in capture and not isinstance(capture.get('packet_labels'), dict):
                    raise ValueError('Supply explicit capture label or 1-based packet_labels')
                tracker, last_timestamp, capture_count = FlowTracker(), None, 0
                for batch in iter_pcap_batches(pcap, cancel_event=cancel_event):
                    for packet in batch:
                        _check_cancel(cancel_event)
                        capture_count += 1
                        timestamp = float(packet.time)
                        if not math.isfinite(timestamp) or (last_timestamp is not None and timestamp < last_timestamp):
                            raise ValueError('Capture timestamps must be finite and nondecreasing; packet file order is preserved')
                        last_timestamp = timestamp
                        raw_label = capture.get('packet_labels', {}).get(str(capture_count), capture.get('label'))
                        label = normalize_label(raw_label)
                        metadata = get_packet_metadata(packet)
                        values = extract_features(packet, metadata, tracker.observe(packet, metadata, timestamp))
                        if len(values) != 23 or not all(math.isfinite(v) for v in values):
                            raise ValueError('Runtime extractor returned invalid features')
                        count += 1
                        if count > min(MAX_ROWS, max_rows):
                            raise ValueError('Dataset exceeds configured row limit')
                        for index, value in enumerate(values):
                            minimum[index], maximum[index] = min(minimum[index], value), max(maximum[index], value)
                        writer.writerow([*values, label, group, cid, hashlib.sha256(bytes(packet)).hexdigest()])
                _check_cancel(cancel_event)
                if not capture_count:
                    raise ValueError('Capture is empty')
                sources.append(dict(capture_id=cid, group_id=group, packet_count=capture_count,
                                    filename=pcap.name, sha256=sha256_file(pcap)))
        if not count:
            raise ValueError('Dataset is empty')
        metadata = dict(schema='runtime-dataset/v1', feature_schema_version=FEATURE_SCHEMA_VERSION,
            features=list(FEATURE_NAMES), row_count=count, sha256=sha256_file(output_path),
            provenance=manifest['provenance'], sources=sources,
            context='FlowTracker defaults; fresh context per capture; recorded packet order; no missing feature imputation',
            distributions={name: dict(min=minimum[i], max=maximum[i]) for i,name in enumerate(FEATURE_NAMES)})
        with sidecar.open('x', encoding='utf-8') as handle:
            created.append(sidecar)
            json.dump(metadata, handle, indent=2, allow_nan=False)
        return metadata
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def load_grouped_dataset(path, max_rows=MAX_ROWS):
    path = Path(path)
    sidecar = path.with_suffix(path.suffix + '.metadata.json')
    if sidecar.stat().st_size > 2 * 1024 * 1024:
        raise ValueError('Dataset metadata exceeds 2 MiB')
    provenance = json.loads(sidecar.read_text(encoding='utf-8'))
    if (provenance.get('schema') != 'runtime-dataset/v1' or provenance.get('features') != list(FEATURE_NAMES)
            or provenance.get('feature_schema_version') != FEATURE_SCHEMA_VERSION
            or provenance.get('sha256') != sha256_file(path)):
        raise ValueError('Dataset provenance/schema/hash mismatch')
    rows = []
    with path.open(newline='', encoding='utf-8') as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(COLUMNS):
            raise ValueError('Runtime columns must match exact feature order and grouping schema')
        for line, row in enumerate(reader, 2):
            if len(rows) >= min(MAX_ROWS, max_rows):
                raise ValueError('Dataset exceeds row limit')
            if None in row or any(value is None for value in row.values()):
                raise ValueError('Malformed row width')
            values = [_parse_numeric(row[n], n, line) for n in FEATURE_NAMES]
            group, capture, digest = row['group_id'].strip(), row['capture_id'].strip(), row['packet_sha256']
            if not group or not capture or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
                raise ValueError('Missing/invalid group, capture or packet hash')
            rows.append(dict(features=values, label=normalize_label(row['label']), group=group,
                             capture=capture, packet_sha256=digest))
    if not rows or len(rows) != provenance.get('row_count'):
        raise ValueError('Dataset row count mismatch or empty dataset')
    capture_groups = {}
    for row in rows:
        previous = capture_groups.setdefault(row['capture'], row['group'])
        if previous != row['group']:
            raise ValueError('A capture cannot belong to multiple split groups')
    return rows, provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    print(json.dumps(build_dataset(args.manifest, args.output), indent=2))


if __name__ == '__main__':
    main()
