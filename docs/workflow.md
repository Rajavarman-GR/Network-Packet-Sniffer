# Network Packet Sniffer — Workflow and Data Flow

This document explains how packets move through the **current implemented design**. It keeps the live runtime classifier and the offline UNSW research pipeline separate.

## 1. System overview

![Network architecture](diagrams/network_architecture.svg)

```mermaid
flowchart TD
    LIVE[Authorized live capture / Scapy] --> Q[Bounded packet queue]
    PCAP[Saved PCAP / batched reader] --> Q
    Q --> GUI[GUI-thread processing]
    GUI --> PM[PacketManager / stable packet ID]
    GUI --> PARSE[Parser: fixed metadata]
    GUI --> DEC[Decoder facade + plugin registry]
    PARSE --> ANALYSIS[Unified analysis record]
    DEC --> ANALYSIS
    ANALYSIS --> RETAIN[Bounded retained packet window]
    ANALYSIS --> INV[Investigation engine]
    RETAIN --> INV
    INV --> WORKSPACES[Overview / Packets / Flows / Investigation / Statistics]
    PARSE -. when compatible model exists .-> AIQ[AI input queue]
    AIQ --> AIWORKER[AI worker + FlowTracker]
    AIWORKER --> FEAT[23-feature vector]
    FEAT --> MODEL[Optional trusted local classifier]
    MODEL --> AIRESULT[AI result queue]
    AIRESULT --> GUI
    AIRESULT --> ANALYSIS
```

## 2. Live capture path

1. The operator selects an interface and starts capture.
2. Scapy's asynchronous capture worker reads packets.
3. The capture callback performs minimal queue work and avoids updating Tk widgets directly.
4. The GUI thread drains the queue, parses packet metadata, assigns/retains stable packet records, updates the UI, and dispatches optional AI input.
5. Capture stop and application shutdown must signal cancellation and allow worker/queue activity to finish without callbacks touching destroyed widgets.

The callback/GUI separation is important: Tkinter widgets must be modified on the GUI thread, not from Scapy's worker thread.

## 3. PCAP path

1. The operator opens a capture (`Ctrl+O`).
2. A streamed reader yields bounded batches rather than loading an unbounded file into memory.
3. Cancellation is checked during iteration/batch handling.
4. Packets enter the same record/analysis presentation path used by the live workflow.
5. File resources are released on success, cancellation, and error.
6. The user can load another PCAP after cancellation.

## 4. Unified packet analysis

```text
Scapy packet
  ├─ Parser → fixed metadata (addresses, ports, protocol, length, flags, preview)
  ├─ Decoder → layers, application-protocol output, bounded payload preview, heuristic findings
  └─ Optional runtime AI → label, confidence, risk display, model version
                    ↓
             Unified analysis record
                    ↓
      retained packet table + navigation + Investigation
```

Parser metadata is used for stable table fields and runtime features. Decoder output describes observed protocol facts. AI output is an optional model classification. These evidence types remain separate; none alone proves maliciousness.

## 5. Decoder path

The Decoder facade traverses the current Scapy layer chain, renders bounded fields, obtains a bounded payload preview, selects a matching plugin in priority order, and runs a separate heuristic scan.

Current plugin coverage:
- DNS
- HTTP
- TLS record / ClientHello SNI
- FTP
- ICMP
- ICMPv6

Presentation modes:
- **Beginner** — conservative plain-English explanation of decoded facts.
- **Analyst** — application-protocol information and bounded payload view.
- **Technical / Raw** — Scapy layer details and raw ASCII/hex preview.

The Decoder does not perform network I/O, active scanning, packet injection, TCP stream reassembly, session reconstruction, or TLS decryption.

## 6. Runtime AI and offline research

![Runtime and research separation](diagrams/runtime_vs_research.svg)

Runtime AI is optional. When a compatible trusted local model is available, a separate worker maintains bounded FlowTracker context, extracts the canonical ordered 23-feature vector, invokes the model, and returns results through a queue for GUI-thread updates.

Important semantics:
- `predict` output is a classifier label, not a verdict.
- `predict_proba` maximum is shown as confidence when supported; it is not guaranteed to be a calibrated attack probability.
- The displayed risk score is a label-specific transformation, not a calibrated risk model.
- If the model is absent or incompatible, AI remains unavailable.
- The shipped repository does not include a compatible runtime packet model by default.

## 7. Offline UNSW-NB15 research pipeline

The separate offline pipeline accepts local UNSW-NB15 split CSVs, validates the schema, uses a declared 42-predictor flow schema, and supports training, evaluation, and audit reporting.

It is deliberately not imported into the live packet detector. The runtime schema is 23 packet/context values, while the research schema is 42 flow predictors; the two are not interchangeable.

## 8. User-facing workspaces

| Workspace / view | Purpose |
|---|---|
| Overview | High-level current capture/analysis summary |
| Packets | Searchable retained packet records and packet navigation |
| Flows | Conversation summaries from investigation output, not a live rendering of AI FlowTracker's internal state |
| Investigation | Findings, protocol evidence, conversation analysis, and timeline |
| Statistics | Aggregate packet / protocol statistics |
| Decode Packet dialog | Beginner / Analyst / Technical-Raw packet inspection |
| Settings / Help | Capture/display preferences, themes, and getting-started information |

## 9. Resource bounds and limitations

The current design intentionally uses bounded state and bounded previews. The documented packet retention is 10,000 by default and 20,000 maximum. Decoder field/payload previews and heuristic scanning are also capped.

There is no full TCP stream reassembly, session reconstruction, TLS decryption, persistent case-management system, automated blocking, or production alerting engine.
