"""Conservative summaries of retained investigation conversation records."""


def explain_flow(flow, streams=()):
    flow = flow if isinstance(flow, dict) else {}
    packet_ids = flow.get("packet_ids") if isinstance(flow.get("packet_ids"), (list, tuple)) else ()
    source = str(flow.get("source") or "unknown")
    destination = str(flow.get("destination") or "unknown")
    protocol = str(flow.get("protocol") or "unknown")
    facts = [f"Participants: {source} and {destination}", f"Protocol: {protocol}"]
    for label, key, suffix in (("Packets", "packet_count", ""), ("Bytes", "total_bytes", ""),
                               ("Observed duration", "duration", " seconds")):
        if flow.get(key) is not None:
            facts.append(f"{label}: {flow[key]}{suffix}")
    if packet_ids:
        facts.append(f"Evidence packet IDs: {', '.join(str(item) for item in packet_ids[:20])}" +
                     (" (additional IDs omitted from this view)" if len(packet_ids) > 20 else ""))
    related = [stream for stream in streams if isinstance(stream, dict)
               and set(packet_ids).intersection(stream.get("packet_ids", ()))]
    for stream in related[:5]:
        facts.append(f"TCP stream {stream.get('stream_id', 'unknown')}: "
                     f"{', '.join(str(item) for item in stream.get('properties', ()))}; "
                     f"gaps: {stream.get('gaps', 'unknown')}")
    return {"summary": f"Observed {protocol} conversation between {source} and {destination}.",
            "facts": facts, "limitations": "Only retained packets are represented. Missing segments, capture loss, and encryption can limit interpretation.",
            "guidance": "Inspect the referenced packets and any associated TCP stream observations."}
