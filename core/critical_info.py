"""Evidence-grounded triage of retained packet and conversation observations."""

from collections import Counter
from datetime import datetime
import math
import re



_RULES = (
    ("high_rate", "High packet rate", "Packet rate", r"high rate threshold: (\d+)",
     "Check whether the burst corresponds to normal application traffic or repeated attempts."),
    ("port_diversity", "Many destination ports", "Distinct TCP SYN target ports", r"(?:contacted|sent SYN attempts to) (\d+) distinct TCP destination ports",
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


def _epoch(record):
    try:
        value = float(getattr(record.get("packet"), "time", None))
        return value if math.isfinite(value) else None
    except (ValueError, TypeError, OverflowError):
        return None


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


class CaptureReview:
    """Bounded evidence summaries for the entire imported PCAP, including evicted packets."""

    def __init__(self, max_groups=512):
        self.max_groups = max_groups
        self.groups = {}
        self.samples = set()
        self.omitted_groups = 0
        self.packet_count = 0

    def observe(self, record):
        from core.decoder import analyze_payload_findings
        self.packet_count += 1
        sampled = False
        source = str(record.get("src") or "Unknown")
        for text in record.get("heuristic_findings", ()):
            rule, title, context, guidance = _rule(str(text))
            sampled |= self._add(("Behavioral heuristic", rule, source), record, title,
                                 str(text).split(" Evidence packet IDs:")[0], context, guidance,
                                 sample=rule in {"port_diversity", "syn_attempts"})
        for finding in analyze_payload_findings(record.get("packet")):
            category = finding.get("category") or "other"
            message = str(finding.get("message") or category)
            # Preserve distinct command and file types; collapse variable length base64 matches.
            rule = category if category == "encoded_data" else category + ":" + message
            sampled |= self._add(("Decoder heuristic", rule, source), record,
                                 message, message,
                                 "Payload pattern or protocol command; inspect the supporting packet.",
                                 "Check the full conversation and authorized activity before reaching a conclusion.",
                                 sample=category in {"cleartext_credentials", "embedded_file", "industrial_control_write"})
        return sampled

    def _add(self, key, record, title, trigger, context, guidance, sample=False):
        case = self.groups.get(key)
        if case is None:
            if len(self.groups) >= self.max_groups:
                self.omitted_groups += 1
                return False
            sample = (sample and record.get("packet") is not None and len(self.samples) < 64
                      and int(record.get("length") or 0) <= 65536)
            case = {"kind": key[0], "rule": key[1], "title": title, "trigger": trigger,
                    "threshold": context, "guidance": guidance, "source": key[2],
                    "destination": str(record.get("dst") or "Unknown"), "count": 0,
                    "packet_ids": [], "first_seen": _time(record), "last_seen": _time(record),
                    "first_epoch": _epoch(record), "last_epoch": _epoch(record),
                    "windows": [],
                    "evidence_ids": [], "capture_wide": True,
                    "sample_id": record["id"] if sample else None}
            self.groups[key] = case
            if sample:
                self.samples.add(record["id"])
        else:
            sample = False
        case["count"] += 1
        case["last_seen"] = _time(record)
        case["last_epoch"] = _epoch(record)
        epoch = case["last_epoch"]
        if epoch is not None:
            windows = case["windows"]
            nearby = next((index for index, (start, end) in enumerate(windows)
                           if start - 10 <= epoch <= end + 10), None)
            if nearby is None:
                windows.append((epoch, epoch))
                if len(windows) > 64:
                    del windows[0]
            else:
                start, end = windows[nearby]
                windows[nearby] = (min(start, epoch), max(end, epoch))
        case["packet_ids"].append(record["id"])
        if len(case["packet_ids"]) > 20:
            del case["packet_ids"][0]
        return sample

    def snapshot(self):
        return {"packet_count": self.packet_count, "omitted_groups": self.omitted_groups,
                "cases": [{**case, "packet_ids": list(case["packet_ids"])} for case in self.groups.values()]}


def review_investigation(data, records=(), limit=100, capture_review=None):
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

    for row in (() if capture_review else records):
        for observation in row.get("heuristic_findings", ()):
            text = str(observation)
            rule, title, context, guidance = _rule(text)
            add(("behavior", rule, str(row.get("src") or "?")), "Behavioral heuristic", title,
                text.split(" Evidence packet IDs:")[0], context, guidance, row["id"])
    for finding in data.get("findings", ()):
        detail = finding.get("details") or {}
        if not isinstance(detail, dict) or (capture_review and finding.get("source_type") != "ai"):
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
    if capture_review:
        for item in capture_review["cases"]:
            linked = [pid for pid in item["packet_ids"] if str(pid) in by_id]
            if item.get("sample_id") is not None and item["sample_id"] not in linked:
                linked.insert(0, item["sample_id"])
            cards.append({**item, "packet_ids": linked, "packet_id": linked[-1] if linked else None})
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
    rules_by_source = {}
    for case in cards:
        if case["kind"] == "Behavioral heuristic":
            rule = case.get("rule") or _rule(case["trigger"])[0]
            rules_by_source.setdefault(case["source"], {})[rule] = case
    for case in cards:
        rule = case.get("rule") or (_rule(case["trigger"])[0] if case["kind"] == "Behavioral heuristic" else "")
        other_rule = "syn_attempts" if rule == "port_diversity" else "port_diversity"
        other = rules_by_source.get(case["source"], {}).get(other_rule)
        if other is not None and case.get("windows") and other.get("windows"):
            overlapping = any(start <= other_end + 10 and other_start <= end + 10
                              for start, end in case["windows"]
                              for other_start, other_end in other["windows"])
        else:
            overlapping = (other is not None and (case.get("first_epoch") is None
                or other.get("first_epoch") is None or
                (case["first_epoch"] <= other["last_epoch"] + 10 and
                 other["first_epoch"] <= case["last_epoch"] + 10)))
        if rule in {"port_diversity", "syn_attempts"} and overlapping:
            case["priority"] = "Review first"
            case["priority_reason"] = "Both distinct destination ports and repeated SYN attempts were observed from this source. Check connection responses."
        elif case["kind"] == "Decoder heuristic" and (
                "credential" in str(case.get("rule") or "").lower()
                or "FTP USER" in case["trigger"] or "FTP PASS" in case["trigger"]):
            case["priority"] = "Investigate"
            case["priority_reason"] = "A cleartext credential-related command or header was observed; authorization and credential contents are not inferred."
        elif case["kind"] == "Decoder heuristic" and (
                case.get("rule") == "embedded_file" or "file signature" in case["trigger"]):
            case["priority"] = "Investigate"
            case["priority_reason"] = "An embedded file signature was observed; the file's safety and transfer outcome are unknown."
        elif case["kind"] == "Decoder heuristic" and "industrial_control_write" in str(case.get("rule") or ""):
            case["priority"] = "Investigate"
            case["priority_reason"] = "A Modbus write request was observed. Verify the matching response and whether the operation was authorized."
        elif rule in {"syn_attempts", "port_diversity"} or case["kind"] == "ML prediction":
            case["priority"] = "Investigate"
            case["priority_reason"] = "One unconfirmed signal needs conversation context or independent corroboration."
        else:
            case["priority"] = "Context"
            case["priority_reason"] = "This observation alone does not justify a high-priority alert."
    # The same SYN packets can satisfy both rules. Present one review case,
    # with both observations named, rather than two apparent incidents.
    merged = []
    suppressed = set()
    for source, rules in rules_by_source.items():
        ports = rules.get("port_diversity")
        syns = rules.get("syn_attempts")
        if not ports or not syns or ports["priority"] != "Review first" or syns["priority"] != "Review first":
            continue
        combined = dict(ports)
        combined["title"] = "Many SYN target ports and repeated attempts"
        combined["trigger"] = ports["trigger"] + " " + syns["trigger"]
        combined["threshold"] = ports["threshold"] + "; " + syns["threshold"]
        combined["priority_reason"] = "Two rules evaluated the same source and overlapping interval; these are correlated observations, not independent confirmation."
        combined["guidance"] = "Inspect SYN-ACK, RST and completed conversations, then verify whether the probing was authorized."
        combined["count"] = max(ports["count"], syns["count"])
        combined["packet_ids"] = list(dict.fromkeys(ports["packet_ids"] + syns["packet_ids"]))[-20:]
        combined["packet_id"] = ports["packet_id"] or syns["packet_id"]
        combined["evidence_ids"] = list(dict.fromkeys(ports["evidence_ids"] + syns["evidence_ids"]))[:10]
        merged.append(combined)
        suppressed.update((id(ports), id(syns)))
    cards = [case for case in cards if id(case) not in suppressed] + merged
    cards.sort(key=lambda case: ({"Review first": 0, "Investigate": 1, "Context": 2}[case["priority"]],
                                 -case["count"], case["title"]))
    flows = sorted(data.get("flows", ()), key=lambda flow: (-flow.get("packet_count", 0), -flow.get("total_bytes", 0)))
    flows_by_packet = {}
    for flow in flows:
        for pid in flow.get("packet_ids", ()):
            flows_by_packet[str(pid)] = flow
    for case in cards:
        ids = {str(pid) for pid in case["packet_ids"]}
        related = {id(flows_by_packet[pid]) for pid in ids if pid in flows_by_packet}
        case["related_flows"] = [flow for flow in flows if id(flow) in related][:3]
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
    scope = (f"{capture_review['packet_count']:,} imported packets" if capture_review else
             f"{data.get('packet_count', 0):,} retained packets")
    priorities = Counter(case["priority"] for case in cards)
    return {"cards": cards[:limit], "flows": flows[:12],
            "summary": (f"Automatically analyzed {scope} · "
                        f"{len(flows):,} retained conversations · {counts['Behavioral heuristic'] + counts['Decoder heuristic']} "
                        f"heuristic review cases · {counts['ML prediction']} model prediction groups · "
                        f"{counts['Data quality']} data quality notices. "
                        f"{priorities['Review first']} review first · {priorities['Investigate']} investigate · "
                        f"{priorities['Context']} context. "
                        + (f"{capture_review['omitted_groups']} additional observations omitted at the group cap. "
                           if capture_review and capture_review['omitted_groups'] else "") +
                        (f"Only the last {len(records):,} packets have full conversation details. " if capture_review else "") +
                        "Review leads are not confirmed attacks; no alert does not mean safe traffic.")}
