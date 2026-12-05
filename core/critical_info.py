"""Evidence-grounded triage of retained packet and conversation observations."""

from collections import Counter
from datetime import datetime
import re


_RULES = (
    ("high_rate", "High packet rate", "Packet rate", r"high rate threshold: (\d+)",
     "Check whether the burst corresponds to normal application traffic or repeated attempts."),
    ("port_diversity", "Many destination ports", "Distinct TCP ports", r"contacted (\d+) distinct TCP destination ports",
     "Review destination ports, SYN responses, and whether connections completed."),
    ("syn_attempts", "Repeated TCP connection attempts", "TCP SYN attempts", r"(\d+) TCP SYN attempts",
     "Inspect SYN-ACK and RST responses before interpreting connection intent."),
)


def packet_assessment(record):
    """Navigation hint; absence of an alert does not establish safety."""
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


def _time(record):
    try:
        value = float(getattr(record.get("packet"), "time", None))
        return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError, OverflowError, OSError):
        return str(record.get("timestamp") or "Time unavailable")


def _rule(text):
    for key, title, metric, pattern, guidance in _RULES:
        if key == "high_rate" and "high rate threshold:" not in text:
            continue
        if key == "port_diversity" and "distinct TCP destination ports" not in text:
            continue
        if key == "syn_attempts" and "TCP SYN attempts" not in text:
            continue
        match = re.search(pattern, text)
        threshold = re.search(r"threshold: (\d+)", text) if key == "high_rate" else None
        context = ("Configured threshold: " + threshold.group(1)) if threshold else (
            "Observed " + metric.lower() + ": " + match.group(1) if match else "See observation")
        return key, title, context, guidance
    return "other", "Behavioral observation", "Rule condition unavailable", "Inspect nearby packets and compare against known traffic."


def review_investigation(data, records=(), limit=100):
    """Group repeated alerts into review cases with time, cause and packet references."""
    if not data:
        return {"cards": [], "flows": [], "summary": "Open a PCAP to analyze retained packets automatically."}
    records = list(records)
    by_id = {str(row["id"]): row for row in records}
    groups = {}

    def add(key, kind, title, trigger, threshold, guidance, pid, evidence_id=None):
        row = by_id.get(str(pid))
        case = groups.setdefault(key, {"kind": kind, "title": title, "trigger": trigger,
            "threshold": threshold, "guidance": guidance, "packet_ids": [], "source": str(row.get("src") or "Unknown") if row else "Unknown",
            "destination": str(row.get("dst") or "Unknown") if row else "Unknown", "times": [], "evidence_ids": []})
        if row and pid not in case["packet_ids"]:
            case["packet_ids"].append(pid)
            case["times"].append(_time(row))
        if evidence_id and evidence_id not in case["evidence_ids"]:
            case["evidence_ids"].append(evidence_id)

    for row in records:
        for observation in row.get("heuristic_findings", ()):
            text = str(observation)
            rule, title, context, guidance = _rule(text)
            add(("behavior", rule, str(row.get("src") or "?")), "Behavioral heuristic", title,
                text.split(" Evidence packet IDs:")[0], context, guidance, row["id"])
    for finding in data.get("findings", ()):
        detail = finding.get("details") or {}
        if not isinstance(detail, dict):
            continue
        is_model = finding.get("source_type") == "ai"
        pid = finding.get("packet_id")
        title = str(detail.get("label") if is_model else detail.get("message") or finding.get("kind") or "Observation")
        # Decoder findings are grouped by their category and observed source;
        # model predictions are grouped by label and source, never conflated.
        source = str(by_id.get(str(pid), {}).get("src") or "?")
        key = ("model" if is_model else "decoder", finding.get("kind") if not is_model else title, source)
        add(key, "ML prediction" if is_model else "Decoder heuristic", title,
            ("Model predicted " + title + ". This is not a confirmed attack.") if is_model else title,
            "Model-specific threshold unavailable" if is_model else "Decoder rule; inspect technical fields",
            "Compare related packets and the model's documented evaluation." if is_model else
            "Inspect decoded fields and the full conversation before reaching a conclusion.",
            pid, finding.get("evidence_id"))
    cards = []
    for case in groups.values():
        packet_ids = case.pop("packet_ids")
        times = case.pop("times")
        evidence_ids = case.pop("evidence_ids")
        cards.append({**case, "packet_id": packet_ids[-1] if packet_ids else None,
                      "packet_ids": packet_ids[-20:], "count": len(packet_ids),
                      "first_seen": min(times) if times else "Time unavailable",
                      "last_seen": max(times) if times else "Time unavailable",
                      "evidence_ids": evidence_ids[:10]})
    limits = data.get("limitations") or {}
    if any(stream.get("gaps") for stream in data.get("streams", ())):
        cards.append({"kind": "Data quality", "title": "TCP stream gaps", "trigger":
            "One or more TCP streams contain missing bytes. Application decoding may be incomplete.",
            "threshold": "Observed stream gaps", "guidance": "Inspect TCP Streams and compare against the original capture.",
            "packet_id": None, "packet_ids": [], "source": "—", "destination": "—", "count": 0,
            "first_seen": "—", "last_seen": "—", "evidence_ids": []})
    if limits.get("cancelled") or limits.get("omitted_records"):
        cards.append({"kind": "Data quality", "title": "Incomplete analysis window", "trigger":
            "Analysis was cancelled or packets were omitted by retention limits.", "threshold": "Incomplete evidence",
            "guidance": "Review capture limits and repeat analysis if the missing interval matters.",
            "packet_id": None, "packet_ids": [], "source": "—", "destination": "—", "count": 0,
            "first_seen": "—", "last_seen": "—", "evidence_ids": []})
    cards.sort(key=lambda case: ({"Behavioral heuristic": 0, "Decoder heuristic": 1,
                                 "ML prediction": 2, "Data quality": 3}.get(case["kind"], 4), -case["count"]))
    flows = sorted(data.get("flows", ()), key=lambda flow: (-flow.get("packet_count", 0), -flow.get("total_bytes", 0)))
    for case in cards:
        ids = {str(pid) for pid in case["packet_ids"]}
        case["related_flows"] = [flow for flow in flows if ids.intersection(
            str(pid) for pid in flow.get("packet_ids", ()))][:3]
        observations = []
        for category, fields in (("DNS", ("queried_domain", "record_type")),
                                 ("HTTP", ("method", "host", "path")),
                                 ("TLS", ("server_name", "handshake_type"))):
            for item in data.get(category.lower(), ()):
                if str(item.get("packet_id")) in ids:
                    observed = ", ".join(f"{field}: {item[field]}" for field in fields if item.get(field))
                    if observed:
                        observations.append(f"{category} packet #{item['packet_id']}: {observed}")
                if len(observations) >= 5:
                    break
        case["observations"] = observations[:5]
    counts = Counter(case["kind"] for case in cards)
    return {"cards": cards[:limit], "flows": flows[:12],
            "summary": (f"Automatically analyzed {data.get('packet_count', 0):,} retained packets · "
                        f"{len(flows):,} conversations · {counts['Behavioral heuristic'] + counts['Decoder heuristic']} "
                        f"heuristic review cases · {counts['ML prediction']} model prediction groups · "
                        f"{counts['Data quality']} data quality notices. "
                        "Review leads are not confirmed attacks; no alert does not mean safe traffic.")}
