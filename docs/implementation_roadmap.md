# Implementation Roadmap — Network Packet Sniffer

This is a historical proposed roadmap. Bounded TCP reconstruction, stream-aware
HTTP/TLS interpretation, forensic correlation, runtime AI preparation and
evaluation infrastructure, and several analyst refinements have since been
implemented. See [project status](project_status.md) for current gaps; this
document's original sequencing and release-gate instructions are historical.

## Priority 0 — Close the current release gate

**Goal:** publish the validated working-tree corrections and obtain a clean Python 3.11 CI result.

1. Inspect `core/sniffer.py`; ensure the readiness wait after `AsyncSniffer.start()` appears exactly once.
2. Run `tests.test_sniffer`, `tests.test_model_loader`, and `tests.test_pcap_stream`.
3. Re-run the full test suite, compilation, and `git diff --check`.
4. Review and stage intended changes explicitly, including `tests/test_sniffer.py` if it is still untracked.
5. Commit and push using the repository's normal workflow.
6. Verify the new GitHub Actions run on Ubuntu/Python 3.11.
7. Update the release/status record with the actual new CI result.

**Exit criteria:** the complete tests pass, compilation/diff checks pass, the intended changes are on `main`, and the new Python 3.11 workflow succeeds.

## Phase 6 — Advanced Network Forensics

### 6.1 TCP stream reassembly (recommended first feature)

Design a bounded stream-reassembly layer that:
- groups segments by a clear directional flow/session key;
- orders bytes using TCP sequence numbers;
- handles retransmissions and overlapping segments deterministically;
- expires inactive streams;
- caps bytes per stream, total retained bytes, and concurrent streams;
- supports cancellation and shutdown;
- clearly marks gaps/truncation instead of silently pretending data is complete;
- exposes reassembled application bytes to Decoder plugins without mutating raw packet records.

Start with unit tests over deterministic synthetic PCAPs, then connect the feature behind a separate reassembly API. Keep packet-level Decoder output available as the fallback.

### 6.2 Stream-aware HTTP/TLS interpretation

After reassembly is stable:
- parse HTTP headers split across segments;
- support TLS record/handshake data split across segments;
- detect ClientHello/SNI where visible;
- retain the limitation that encrypted TLS application data is not decrypted;
- test truncation, out-of-order packets, retransmissions, and incomplete captures.

### 6.3 Investigation correlation

Add optional stream/session evidence to Investigation:
- relate packets to reconstructed flows;
- surface missing segments and reassembly confidence/completeness;
- preserve stable packet IDs and evidence references;
- distinguish packet facts, stream-derived observations, heuristics, and AI output.

### 6.4 Separate research scoring for imported PCAPs

Provide an explicitly labeled research/demo command that converts PCAP-derived flows to the UNSW research schema only if a valid, documented mapping exists. Do not directly load the UNSW model into the live 23-feature packet detector. Validate schema, dataset provenance, and output semantics.

### 6.5 Train and evaluate a runtime packet model

The runtime feature schema already exists, but a trained model and trustworthy evaluation evidence are not bundled. A future training path should:
- define a packet/context dataset with explicit provenance and labels;
- avoid train/test leakage across related flows or sessions;
- preserve the exact 23-feature order;
- use independent holdout evaluation and class-wise metrics;
- store metadata, schema version, feature order, dataset hashes, and training config;
- document false-positive/false-negative limitations;
- never claim model performance until the evaluation is reproducible.

### 6.6 Analyst experience refinements

After stream-aware evidence is reliable:
- add a visible runtime AI availability indicator;
- allow packet rows to indicate linked investigation findings;
- add direction glyphs to sorted columns;
- make reassembly gaps, truncation, and source evidence visible;
- add exportable investigation summaries without including sensitive payloads by default.

## Suggested sequencing

![Roadmap](diagrams/project_roadmap.svg)

1. Release-gate closure.
2. Bounded TCP reassembly.
3. Stream-aware HTTP/TLS Decoder support.
4. Session-level Investigation evidence.
5. Separate PCAP flow-scoring research mode.
6. Runtime packet-model dataset/training/evaluation.
7. Analyst UI correlation refinements.

## Non-goals unless the scope is deliberately changed

Do not accidentally expand this project into a production SOC platform. The current scope excludes active scanning, packet injection, automated blocking, TLS decryption, persistent case management, and a complete alert/IOC pipeline.
