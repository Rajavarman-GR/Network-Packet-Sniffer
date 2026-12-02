"""Aggregate retained packet records for factual dashboard visualizations."""

from collections import Counter
import math


def chart_data(records, bucket_count=20):
    rows = list(records or ())
    protocols = Counter(str(row.get("protocol") or "OTHER") for row in rows)
    sources = Counter(str(row.get("src")) for row in rows if row.get("src"))
    pairs = Counter((str(row.get("src")), str(row.get("dst"))) for row in rows
                    if row.get("src") and row.get("dst"))
    samples = []
    for row in rows:
        try:
            timestamp = float(getattr(row.get("packet"), "time", None))
            length = max(0, int(row.get("length") or 0))
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(timestamp):
            samples.append((timestamp, length))
    count = max(1, int(bucket_count))
    packet_bins = [0] * count
    byte_bins = [0] * count
    if samples:
        low = min(item[0] for item in samples)
        high = max(item[0] for item in samples)
        span = max(high - low, 1e-9)
        for timestamp, length in samples:
            index = min(count - 1, int((timestamp - low) / span * count))
            packet_bins[index] += 1
            byte_bins[index] += length
    return {"packets": packet_bins, "bytes": byte_bins,
            "protocols": protocols.most_common(8), "sources": sources.most_common(8),
            "pairs": pairs.most_common(8), "time_range": (min((s[0] for s in samples), default=None),
                                                      max((s[0] for s in samples), default=None))}
