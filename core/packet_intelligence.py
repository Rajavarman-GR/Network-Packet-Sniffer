"""Evidence-grounded packet interpretation independent of the GUI and ML model."""

import math

from core.explanations import PROTOCOL_EXPLANATIONS


def _layer_fields(decoded, name):
    layers = decoded.get("layers") if isinstance(decoded.get("layers"), list) else []
    for layer in layers:
        if not isinstance(layer, dict) or layer.get("name") != name:
            continue
        fields = layer.get("fields")
        if isinstance(fields, dict):
            return fields
        if isinstance(fields, (list, tuple)):
            return {item[0]: item[1] for item in fields if isinstance(item, (list, tuple)) and len(item) == 2}
    return {}


def interpret_packet(row, decoded=None, mode="Beginner"):
    """Return sections whose claims are limited to captured row and decoder facts."""
    row = row if isinstance(row, dict) else {}
    decoded = decoded if isinstance(decoded, dict) else {}
    app = decoded.get("application") if isinstance(decoded.get("application"), dict) else {}
    protocol = str(app.get("protocol") or row.get("protocol") or "Unknown")
    if protocol in {"OTHER", "Unknown"}:
        layers = decoded.get("layers") if isinstance(decoded.get("layers"), list) else []
        for layer in reversed(layers):
            if isinstance(layer, dict):
                candidate = {"Ether": "Ethernet", "IP": "IPv4"}.get(layer.get("name"), layer.get("name"))
                if candidate in PROTOCOL_EXPLANATIONS and candidate != "Raw":
                    protocol = candidate
                    break
    description = PROTOCOL_EXPLANATIONS.get(protocol, ("Unknown protocol", "The protocol is not identified."))[1]
    src, dst = str(row.get("src") or "unknown"), str(row.get("dst") or "unknown")
    sport, dport = row.get("sport"), row.get("dport")
    source = f"{src}:{sport}" if sport not in (None, "") else src
    destination = f"{dst}:{dport}" if dport not in (None, "") else dst
    facts = [f"Observed protocol: {protocol}", f"Observed endpoints: {source} to {destination}"]
    if row.get("id") is not None:
        facts.insert(0, f"Evidence: retained packet #{row['id']}")
    if row.get("length") is not None:
        facts.append(f"Captured length: {row['length']} bytes")
    if app.get("protocol") == "DNS":
        kind = app.get("kind", "message")
        summary = f"A DNS {kind} was observed."
        if app.get("queried_domain"):
            facts.append(f"Queried name: {app['queried_domain']}")
        if kind == "query":
            guidance = "Inspect the matching DNS response and compare other queries from this source."
            behavior = "The sender asked a DNS resolver for information. The reply is not established by this packet alone."
        elif kind == "response":
            guidance = "Compare this response with its query and inspect the returned answers."
            behavior = "The sender returned a DNS response. A matching query must be checked in related packets."
        else:
            guidance = "Inspect related DNS packets and their transaction identifiers."
            behavior = "A DNS message was transmitted; its role is unclear from the decoded fields."
    elif app.get("protocol") == "HTTP":
        summary = f"An HTTP {app.get('kind', 'message')} was observed."
        for key in ("method", "host", "status_code"):
            if app.get(key) is not None:
                facts.append(f"{key.replace('_', ' ').title()}: {app[key]}")
        guidance = "Review the associated response and the complete conversation."
        behavior = "The sender transmitted an HTTP message. The full request or response may span more than this packet."
    elif app.get("protocol") == "TLS":
        summary = "A TLS record was observed."
        if app.get("server_name"):
            facts.append(f"Visible server name: {app['server_name']}")
        guidance = "Inspect the visible handshake and related packets; encrypted application data is not decoded."
        behavior = "The sender transmitted a TLS record. Only visible handshake metadata can identify its role; protected content remains encrypted."
    elif app.get("protocol") == "FTP":
        kind = str(app.get("kind") or "message")
        summary = f"An FTP {kind} was observed."
        for key in ("command", "code"):
            if app.get(key) is not None:
                facts.append(f"{key.title()}: {app[key]}")
        guidance = "Inspect the related FTP command or response and the complete conversation."
        behavior = "The sender transmitted a visible FTP control message. The data transfer, if any, is not established by this packet alone."
    elif protocol == "ARP":
        arp = _layer_fields(decoded, "ARP")
        operation = str(arp.get("op", "")).lower()
        if operation in {"1", "who-has"}:
            summary = "An ARP address request was observed."
            behavior = "The sender is asking which local device has the specified IPv4 address. A reply must be checked separately."
        elif operation in {"2", "is-at"}:
            summary = "An ARP address reply was observed."
            behavior = "The sender is advertising an IPv4-to-hardware-address mapping. A prior request is not established by this packet alone."
        else:
            summary = "An ARP packet was observed."
            behavior = "The sender exchanged local address information; the exact operation is unavailable."
        if arp.get("pdst"):
            facts.append(f"Target IPv4 address: {arp['pdst']}")
        guidance = "Compare related ARP requests and replies before interpreting a mapping change."
    elif protocol == "TCP":
        flags = str(_layer_fields(decoded, "TCP").get("flags") or "")
        if "R" in flags:
            summary = "A TCP reset was observed."
            behavior = "The sender signaled a connection reset. The reason is not established by this packet alone."
        elif "S" in flags and "A" in flags:
            summary = "A TCP SYN-ACK was observed."
            behavior = "The sender acknowledged a connection request and offered to continue the handshake."
        elif "S" in flags:
            summary = "A TCP SYN was observed."
            behavior = "The sender attempted to begin a TCP connection. A response must be checked separately."
        else:
            summary = "A TCP segment was observed."
            behavior = "The sender transmitted part of a TCP conversation. The full connection state requires related packets."
        guidance = "Inspect the surrounding TCP packets and reconstructed stream for responses, gaps, and retransmissions."
    elif protocol in {"ICMP", "ICMPv6"} and app:
        message = str(app.get("type_name") or "message")
        summary = f"An {protocol} {message} was observed."
        behavior = "The sender transmitted a control or diagnostic message. A reply, if expected, must be checked separately."
        guidance = "Inspect nearby control messages and the communicating endpoints."
    else:
        summary = f"A {protocol} packet was observed."
        guidance = "Inspect related packets and the conversation before drawing conclusions."
        behavior = "The sender transmitted one packet to the observed destination. The receiver's action is not known from this packet alone."
    if mode in {"Analyst", "Technical"}:
        for key in ("transaction_id", "nxdomain", "handshake_type", "content_type", "code", "type_name"):
            if app.get(key) is not None:
                facts.append(f"{key.replace('_', ' ').title()}: {app[key]}")
    findings = decoded.get("security_findings")
    findings = list(findings) if isinstance(findings, list) else []
    if isinstance(row.get("heuristic_findings"), list):
        findings.extend(row["heuristic_findings"])
    prediction = row.get("ai_result") if isinstance(row.get("ai_result"), dict) else {}
    if prediction.get("available"):
        ml = f"Model prediction: {prediction.get('label', 'unknown')} (model output, not a confirmed incident)."
        confidence = prediction.get("confidence")
        if isinstance(confidence, (int, float)) and math.isfinite(confidence) and 0 <= confidence <= 1:
            ml += f" Predicted-class confidence: {confidence:.1%}; this is not a calibrated attack probability."
    else:
        status = prediction.get("status")
        if status == "PREDICTION_FAILED":
            ml = "ML prediction failed for this packet; no classification is available."
        elif prediction.get("reason") == "AI queue saturated":
            ml = "ML prediction was skipped because the analysis queue was full."
        else:
            ml = "ML model: Not configured or prediction unavailable."
    security = [f"Heuristic observations: {len(findings)}; these are not proof of an attack."]
    security.extend(str(item) for item in findings)
    security.append(ml)
    security.append("One packet may not show the complete request, response, or intent.")
    if mode == "Technical":
        flags = _layer_fields(decoded, "TCP").get("flags")
        if flags is not None:
            facts.append(f"TCP flags: {flags}")
    return {"summary": summary, "context": description, "facts": facts, "behavior": behavior, "security": security,
            "guidance": guidance, "mode": mode}
