"""Evidence-based review cards for the retained investigation window."""

from collections import Counter


def packet_assessment(record):
    """A navigation hint, never a declaration that traffic is safe or malicious."""
    result = record.get("ai_result") or {}
    if result.get("available") and result.get("label") in {"SUSPICIOUS", "HIGH RISK"}:
        return "ML: " + str(result["label"])
    if record.get("heuristic_findings"):
        return "Review: heuristic"
    if result.get("status") == "PREDICTION_FAILED":
        return "ML: failed"
    if result.get("available"):
        return "ML: " + str(result.get("label", "scored"))
    return "ML: pending" if record.get("ai_result") is None else "ML: unavailable"


def review_investigation(data, records=(), limit=100):
    """Prioritize distinct observed issues and retain only navigable packet references."""
    if not data:
        return {"cards": [], "flows": [], "summary": "Open a PCAP to analyze retained packets automatically."}
    retained = {str(row["id"]) for row in records}
    cards = []
    seen = set()

    def add(kind, title, detail, packet_id, priority):
        key = (kind, title, detail)
        if key in seen:
            return
        seen.add(key)
        cards.append({"kind": kind, "title": title, "detail": detail,
                      "packet_id": packet_id if str(packet_id) in retained else None,
                      "priority": priority})

    for row in records:
        for finding in row.get("heuristic_findings", ()):
            add("Behavioral heuristic", "Traffic pattern to review", str(finding), row["id"], 0)
    for finding in data.get("findings", ()):
        detail = finding.get("details") or {}
        if not isinstance(detail, dict):
            continue
        is_model = finding.get("source_type") == "ai"
        title = str(detail.get("label") if is_model else detail.get("message") or finding.get("kind") or "Observation")
        add("ML prediction" if is_model else "Decoder heuristic", title,
            "Model output; verify against packet and flow evidence." if is_model else
            "Decoder observation; inspect related traffic before drawing a conclusion.",
            finding.get("packet_id"), 0 if is_model else 1)
    gaps = sum(bool(stream.get("gaps")) for stream in data.get("streams", ()))
    if gaps:
        add("Capture limitation", "Incomplete TCP reconstruction",
            f"{gaps} stream(s) contain gaps; application interpretation may be incomplete.", None, 1)
    limits = data.get("limitations") or {}
    if limits.get("missing_ai_results"):
        add("Analysis limitation", "ML results missing",
            f"{limits['missing_ai_results']} packet(s) lack a model result; this is not a benign classification.", None, 1)
    if limits.get("discarded_connections"):
        add("Capture limitation", "TCP connection lifetimes discarded",
            f"{limits['discarded_connections']} lifetime(s) exceeded reconstruction limits.", None, 1)
    flows = sorted(data.get("flows", ()), key=lambda flow: (-flow.get("packet_count", 0), -flow.get("total_bytes", 0)))
    counts = Counter(card["kind"] for card in cards)
    summary = (f"Automatically analyzed {data.get('packet_count', 0):,} retained packets and "
               f"{len(flows):,} conversations. {counts['ML prediction']} ML predictions, "
               f"{counts['Behavioral heuristic'] + counts['Decoder heuristic']} distinct heuristic observations, "
               f"{counts['Capture limitation'] + counts['Analysis limitation']} limitations. "
               "These are review leads, not confirmed threats; an empty list does not establish safety.")
    return {"cards": sorted(cards, key=lambda card: card["priority"])[:limit],
            "flows": flows[:12], "summary": summary}
