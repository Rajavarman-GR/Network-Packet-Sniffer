# Network Packet Sniffer — Project Status Report

> Current baseline (2 December 2026): public commit d7fa9c6 and Actions run
> 40542043082 independently verified successful. All 158 baseline tests passed
> locally on Python 3.14.4. See [baseline validation](baseline_validation.md).
> Earlier dated measurements and reports below are historical.


**Status snapshot date:** 27 October 2026  
**Repository:** [Rajavarman-GR/Network-Packet-Sniffer](https://github.com/Rajavarman-GR/Network-Packet-Sniffer)  
**Public branch:** `main`  
**Scope:** implementation summary, observed GitHub state, latest reported local validation, and release/roadmap decision.

> **Important distinction:** GitHub `main` still points to the last public commit described below. The 158-test run and the fixes described as local in the latest working-tree report have not been confirmed on the public branch. This document keeps those states separate.

## 1. Executive summary

The project has evolved from a basic packet sniffer into a **passive packet analysis and investigation workbench**. It combines live capture and saved-PCAP review with bounded packet retention, modular packet-level protocol decoding, optional local AI predictions, a Tkinter analyst interface, and retained-window traffic investigation.

The architecture is substantially implemented. The immediate priority is not to begin a large new feature: it is to close the release gate, publish the validated corrective changes, and obtain a passing Python 3.11 GitHub Actions run. Advanced network-forensics features should follow after that.

## 2. What the project is

It is a Python desktop tool for authorized inspection of live network traffic or existing PCAP files. It is designed for learning, defensive analysis, packet investigation, and experimentation.

It is **not** currently a production IDS/IPS or full SOC platform. It does not automatically block traffic, inject packets, run active scans, provide a full alerting/case-management platform, reconstruct complete TCP sessions, or decrypt TLS.

## 3. What has been implemented

### Capture and packet handling
- Scapy-based live capture and PCAP reading.
- Bounded/asynchronous queue processing and GUI-thread packet handling.
- Packet metadata parsing and bounded payload previews.
- Bounded packet retention and stable packet identifiers.
- PCAP batch loading, progress, cancellation, and file-handle cleanup coverage.
- Packet search/filter and PCAP export workflows.

### Decoder
- Stable `core/decoder.py` facade with a modular `core/decoders/` registry.
- Protocol plugins for DNS, HTTP, TLS record/ClientHello, FTP, ICMP, and ICMPv6.
- Beginner, Analyst, and Technical / Raw views.
- Bounded layer-field output and ASCII/hex payload previews.
- Heuristic findings that remain separate from AI labels and are not treated as proof of maliciousness.

### Unified analysis and investigation
- Unified per-packet analysis joining parsed metadata, Decoder output, and optional AI output.
- Retained-window conversation grouping and top-talkers summaries.
- DNS/HTTP/TLS evidence, heuristic findings, and timeline views.
- Navigation between packet records and relevant investigation evidence.

### GUI and productization
- Tkinter/ttk desktop UI.
- Five workspaces: Overview, Packets, Flows, Investigation, Statistics.
- Light/dark semantic theme support.
- Settings and Getting Started / Help flows.
- Empty-state and bounded-display behavior.
- Real GUI/capture lifecycle checks were reported in the previous Phase 5.4.1 validation; GUI behavior should not be assumed to be covered entirely by the unit suite.

### AI and offline research
- Optional runtime packet/context classifier with an exact 23-feature schema.
- FlowTracker maintains bounded rolling endpoint/flow context for the runtime features.
- Strict local-model metadata/schema/feature-count/class checks.
- Independent offline UNSW-NB15 pipeline with 42 predictors for training, evaluation, and research audits.
- The UNSW flow model is intentionally not wired into live packet inference.

## 4. Architecture overview

![Architecture](diagrams/network_architecture.svg)

The packet and PCAP paths share downstream analysis. The runtime AI worker is optional, and the Decoder does not depend on AI. Investigation summarizes the retained window rather than reconstructing a complete network session.

### Core data paths

1. **Live capture:** Scapy capture callback → bounded queue → GUI-thread packet processing.
2. **PCAP:** file reader yields bounded batches → cancellation-aware processing → same packet-analysis presentation path.
3. **Packet record:** parser metadata + Decoder output + optional AI result → unified analysis record.
4. **Investigation:** retained packet records → conversation/evidence/talker/timeline summaries → GUI workspaces.
5. **Runtime AI:** packet + parser metadata + bounded FlowTracker context → 23 values → compatible local model → label/confidence/risk display.
6. **Offline research:** UNSW-NB15 flow CSVs → schema validation → 42 predictors → train/evaluate/audit tools; separate from runtime inference.

## 5. Resources and technology

| Area | Current implementation |
|---|---|
| Language | Python |
| Interface | Tkinter / `ttk` |
| Packet capture / dissection / PCAP | Scapy |
| Interface enumeration | `psutil` |
| Numeric and model stack | NumPy, scikit-learn, joblib |
| Tests | Python `unittest`, synthetic Scapy packets, temporary PCAP fixtures |
| CI target | Ubuntu + Python 3.11 on GitHub Actions |
| Live capture driver | Npcap on Windows; libpcap-compatible support on Linux/macOS |
| Runtime model | Optional trusted local artifact; none bundled by default |
| Research data | UNSW-NB15 official split CSVs supplied locally; dataset is not committed |

The `requirements.txt` file declares `scapy`, `psutil`, `numpy`, `joblib`, and `scikit-learn`. Tkinter and live-capture drivers/permissions depend on the operating system.

## 6. Current repository status — GitHub public `main`

Latest public commit found at the time of this snapshot:

- **Commit:** [`6cfc5b85990ec1b427aad4284574588795a3ac83`](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/commit/6cfc5b85990ec1b427aad4284574588795a3ac83)
- **Message:** `fix: harden AI and research integrity`
- **Public branch test count in that run:** 151
- **Latest observed GitHub Actions run:** [Run 36446104382](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/36446104382)
- **Result:** **FAILURE** — dependency installation and compilation passed; unittest discovery failed one test.

The failure was `test_network_model_path_is_rejected_without_loading`. The public `ai/model_loader.py` at that commit still gated the UNC/network-path check on `os.name == "nt"`, so the test's expected rejection did not occur on Ubuntu. The workflow also still used `python -m unittest discover -v` at that public commit.

This is a real published CI failure, not simply an unverified Python 3.11 environment. The corrective local work must be pushed and a new CI run must pass before the release gate is closed.

## 7. Latest reported local working-tree validation

The latest supplied local validation report records:

| Check | Reported result | Environment / caveat |
|---|---|---|
| Full suite | **158 passed, 0 failed, 0 skipped** in 3.852 seconds | Repository virtual environment, Python 3.14.4 |
| Model-loader module | 12 passed | Python 3.14.4 virtual environment |
| PCAP streaming module | 5 passed | Python 3.14.4 virtual environment |
| `compileall -q .` | PASS | Repository virtual environment |
| `git diff --check` | PASS | Local working tree |
| UNC / normalized network paths | Rejected before deserialization | Targeted local validation reported |
| Python 3.11 | **Pending** | Not installed locally; must be validated by GitHub Actions |

The working-tree report listed changes in the CI workflow, model loader, benchmark, sniffer, testing/master documentation, and multiple test files including an untracked `tests/test_sniffer.py`. No commit or push had been performed in that report.

**Pre-commit check still required:** the supplied terminal transcript appeared to show the `PacketSniffer.start()` readiness-wait loop twice in the displayed diff. Inspect the actual `core/sniffer.py` source and retain exactly one readiness-wait block. This may have been a duplicated terminal excerpt, but the final filesystem should be checked rather than assuming that.

## 8. Release gate

**Current documented decision: NOT READY until the local corrections are verified, pushed, and the new Python 3.11 CI run passes.**

| Gate | Status | Required evidence |
|---|---|---|
| Local full suite | Reported PASS | Re-run after the final source inspection |
| Compilation / diff check | Reported PASS | Re-run after final source inspection |
| Model loader cross-platform network-path rejection | Fixed locally per report; pending public CI | New test run in Ubuntu/Python 3.11 |
| PCAP fixture determinism | Fixed locally per report | Targeted PCAP test and full suite pass |
| Sniffer readiness loop | Final source inspection required | Exactly one bounded readiness wait; sniffer regression passes |
| Live capture / worker shutdown / GUI cancellation | PASS in earlier Phase 5.4.1 report | Preserve that validation evidence; repeat only if relevant source changes invalidate it |
| Python 3.11 GitHub Actions | **PENDING / public latest run failed** | Corrected commit's workflow passes |

## 9. Known boundaries and limitations

- No TCP stream reassembly or complete session reconstruction.
- No TLS decryption.
- HTTP/TLS decoding is packet-level and can miss information split across segments.
- Investigation operates on retained records; default retention is 10,000 packets, maximum 20,000 as documented.
- Runtime AI model is optional and not bundled by default.
- A classifier label, `predict_proba` confidence, arithmetic risk display, or Decoder heuristic is not a calibrated guarantee of attack probability or proof of maliciousness.
- The UNSW evaluation cannot be reproduced without the original local dataset files; the dataset is not included in the repository.
- Joblib model artifacts must be treated as trusted local files because serialized deserialization is a trust boundary.

## 10. What should happen next

![Roadmap](diagrams/project_roadmap.svg)

1. Inspect `core/sniffer.py` and ensure the readiness loop appears once.
2. Run the targeted sniffer, model-loader, and PCAP tests.
3. Run the full suite, compile check, and `git diff --check`.
4. Review and stage all intended files, including the untracked `tests/test_sniffer.py`.
5. Commit and push the local fixes.
6. Verify the new GitHub Actions Ubuntu/Python 3.11 workflow passes.
7. Once the release gate passes, begin Phase 6 Advanced Network Forensics with a carefully bounded TCP stream-reassembly design.

## 11. Source references

- [Repository README](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/blob/main/README.md)
- [Master project audit](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/blob/main/docs/master_project.md)
- [System architecture](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/blob/main/docs/architecture.md)
- [Runtime AI and FlowTracker](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/blob/main/docs/ai_architecture.md)
- [Decoder](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/blob/main/docs/decoder.md)
- [Testing documentation](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/blob/main/docs/testing.md)
- [Latest observed failing GitHub Actions run](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/36446104382)
