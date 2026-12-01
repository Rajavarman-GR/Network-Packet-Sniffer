# Retained-window forensic correlation

Investigation preserves packet facts, packet Decoder heuristics, model
predictions and stream observations as distinct categories. The existing
conversation, DNS/HTTP/TLS, findings and timeline interfaces remain available.
TCP stream observations augment packet interpretation; they do not replace it.

`InvestigationEngine.analyze(records, cancel_event, source_id)` requires real
source packet IDs. GUI capture resets generate a new source ID. Record mappings
are snapshotted before worker launch. Evidence hashes combine source, category,
packet references and observation identity; repeated analysis of the same
ordered window is deterministic. Connection/stream IDs are stable for that
ordered window, not durable session IDs across differently retained windows.

`packet_streams`, `stream_connections`, conversation `connection_ids` and
`finding_ids` support reverse lookups. Every observation retains provenance,
related packet IDs and relevant completeness properties. Missing AI results,
retention omissions, cancellation, malformed TCP inputs and discarded stream
lifetimes are reported. Stream reference truncation remains visible. Timeline
events link to evidence; existing packet navigation checks current retention.

The Investigation workspace adds TCP Streams and includes stream-derived HTTP/
TLS observations. Double-click navigates to the first supporting retained packet;
stream rows show up to 20 packet references and status/gaps. Cancel analysis
signals the current worker. No uncalibrated severity rating is added.

Export summary writes an exclusive new JSON file using schema
`network-investigation/v1`. The 4 MiB default limit rejects oversized output
explicitly. An allowlist preserves IDs, provenance, time bounds, counts,
stream completeness and endpoints. Payloads, HTTP URLs/headers, model feature
values and free-text finding messages are excluded because these can contain
credentials. Endpoints and capture identifiers still require careful handling.
The report is a privacy-minimized summary, not a full packet archive or chain
of custody. PCAP export remains the separate explicit packet export action.

Reassembly and output remain bounded. Correlation is scoped to retained records
and retained stream lifetimes; missing historical data cannot be reconstructed.
Unit coverage checks stable identities, reverse relationships, fragmented
protocol observations, missing data, cancellation and sensitive-field exclusion.
