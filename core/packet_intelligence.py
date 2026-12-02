"""Evidence-grounded packet interpretation independent of the GUI and ML model."""

from core.explanations import PROTOCOL_EXPLANATIONS


def interpret_packet(row, decoded=None, mode="Beginner"):
    """Return sections whose claims are limited to captured row and decoder facts."""
    row = row if isinstance(row, dict) else {}
    decoded = decoded if isinstance(decoded, dict) else {}
    app = decoded.get("application") if isinstance(decoded.get("application"), dict) else {}
    protocol = str(app.get("protocol") or row.get("protocol") or "Unknown")
    description = PROTOCOL_EXPLANATIONS.get(protocol, ("Unknown protocol", "The protocol is not identified."))[1]
    src, dst = str(row.get("src") or "unknown"), str(row.get("dst") or "unknown")
    sport, dport = row.get("sport"), row.get("dport")
    source = f"{src}:{sport}" if sport not in (None, "") else src
    destination = f"{dst}:{dport}" if dport not in (None, "") else dst
    facts = [f"Observed protocol: {protocol}", f"Observed endpoints: {source} to {destination}"]
    if row.get("length") is not None:
        facts.append(f"Captured length: {row['length']} bytes")
    if app.get("protocol") == "DNS":
        kind = app.get("kind", "message")
        summary = f"A DNS {kind} was observed. {description}"
        if app.get("queried_domain"):
            facts.append(f"Queried name: {app['queried_domain']}")
        guidance = "Inspect the related DNS response and compare other queries from this source."
    elif app.get("protocol") == "HTTP":
        summary = f"An HTTP {app.get('kind', 'message')} was observed. {description}"
        for key in ("method", "host", "status_code"):
            if app.get(key) is not None:
                facts.append(f"{key.replace('_', ' ').title()}: {app[key]}")
        guidance = "Review the associated response and the complete conversation."
    elif app.get("protocol") == "TLS":
        summary = f"A TLS record was observed. {description}"
        if app.get("server_name"):
            facts.append(f"Visible server name: {app['server_name']}")
        guidance = "Inspect the visible handshake and related packets; encrypted application data is not decoded."
    else:
        summary = f"A {protocol} packet was observed. {description}"
        guidance = "Inspect related packets and the conversation before drawing conclusions."
    findings = decoded.get("security_findings")
    findings = list(findings) if isinstance(findings, list) else []
    if isinstance(row.get("heuristic_findings"), list):
        findings.extend(row["heuristic_findings"])
    prediction = row.get("ai_result") or {}
    if prediction.get("available"):
        ml = f"Model prediction: {prediction.get('label', 'unknown')} (model output, not a confirmed incident)."
        if prediction.get("confidence") is not None:
            ml += f" Predicted-class confidence: {prediction['confidence']:.1%}; this is not a calibrated attack probability."
    else:
        ml = "ML model: Not configured or prediction unavailable."
    security = [f"Heuristic observations: {len(findings)}; these are not proof of an attack."]
    security.extend(str(item) for item in findings)
    security.append(ml)
    security.append("One packet may not show the complete request, response, or intent.")
    if mode == "Technical":
        for layer in decoded.get("layers", []):
            if isinstance(layer, dict) and layer.get("name") == "TCP":
                flags = (layer.get("fields") or {}).get("flags")
                if flags is not None:
                    facts.append(f"TCP flags: {flags}")
    return {"summary": summary, "facts": facts, "security": security,
            "guidance": guidance, "mode": mode}
