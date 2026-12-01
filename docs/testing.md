# Testing and Validation

> Current baseline (2 December 2026): public commit d7fa9c6 and Actions run
> 40542043082 independently verified successful. All 158 baseline tests passed
> locally on Python 3.14.4. See [baseline validation](baseline_validation.md).
> Earlier dated measurements and reports below are historical.


The repository contains **158 tests** in 15 `unittest` modules. Most tests use synthetic Scapy packets/PCAPs and temporary fixtures; they do not require live traffic or the UNSW dataset/model artifacts. Run them with `python -m unittest discover -s tests -t . -v`; limiting discovery to the test package avoids importing unrelated application packages as candidate test packages, while `-t .` loads the `tests` package's offline environment setup. The test package configures Scapy for synthetic offline traffic and places temporary fixtures in an automatically cleaned repository-local scratch directory.

| Module | Tests | Coverage |
|---|---:|---|
| `tests/test_dataset_adapter.py` | 6 | Runtime feature CSV columns, numeric conversion, label normalization, missing/extra/duplicate/invalid data. |
| `tests/test_model_loader.py` | 12 | Runtime schema, missing/malformed metadata and model, classes, feature count, predictor capability, size limit, UNC rejection, synthetic packet-to-model inference. |
| `tests/test_decoder.py` | 35 | Plugin registration/detection, DNS/HTTP/TLS/FTP/ICMP decoding, malformed and truncated payloads, output limits and heuristic findings. |
| `tests/test_investigation.py` | 5 | Bidirectional grouping, protocol evidence, findings separation, IDs/timeline/retention/cancellation accounting. |
| `tests/test_parser_and_config.py` | 21 | Packet metadata, IPv4/IPv6/ARP, filter/search text, malformed packet fields, previews, FlowTracker cap/expiry/self-traffic/stress bounds, model compatibility, config normalization, direct retention cap. |
| `tests/test_pcap_stream.py` | 5 | Batch size, cancellation, malformed input, and file-handle release after success/cancel/error. |
| `tests/test_product_presentation.py` | 12 | Beginner explanations, Decoder/dashboard/evidence models, empty states, theme token/config compatibility. |
| `tests/test_research.py` | 3 | Dataset metadata/hash summaries, feature importance, report formatting/data. |
| `tests/test_unsw_audit.py` | 8 | Training-only audit restrictions, stratified split, feature variants and internal validation. |
| `tests/test_unsw_flow_schema.py` | 15 | Exact UNSW header/row validation, targets, data typing and path-backed iteration. |
| `tests/test_unsw_model_pipeline.py` | 15 | Pipeline structure, numeric/categorical transforms, schema guard, target metadata and separation. |
| `tests/test_training_safety.py` | 4 | Runtime artifact overwrite refusal, explicit replacement/output controls, research-tree separation. |
| `tests/test_unsw_training.py` | 14 | Training artifacts, output safeguards, source hashes/metadata, no-refit evaluation and path defaults. |
| `tests/test_worker_queue.py` | 2 | Bounded-queue backpressure and producer exit on shutdown. |
| `tests/test_sniffer.py` | 1 | Capture start waits for the Scapy worker to become ready, preventing a lost immediate-stop request. |

The automated suite includes malformed packet and PCAP cases, truncated payloads, thread/queue shutdown behavior, Decoder edge cases, AI absence/schema behavior, and UNSW input/artifact validation. It does not assert a real detector's accuracy; no compatible runtime model is bundled. Real capture and GUI lifecycle checks are manual/harness validations, not part of the automated suite.

## Local commands

```powershell
.venv\Scripts\python.exe -m compileall -q .
.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
git diff --check
```

The system `python` can be used if the project packages are installed there. Do not install or upgrade packages only to satisfy one local run without checking the project's declared `requirements.txt` and environment first.

## CI

`.github/workflows/tests.yml` checks out the repository, installs Python 3.11 and `requirements.txt` on Ubuntu, runs `python -m compileall .`, then `python -m unittest discover -s tests -t . -v` on push and pull request. Python 3.11 is not installed in the local validation environment, so this CI runtime has not been independently reproduced here.

## Environment limits

On some managed Windows hosts, importing Scapy can enumerate Npcap devices, and default Scapy cache or system temp directories may be inaccessible. Synthetic tests do not need live interfaces. When required, redirect temporary/cache files to a writable scratch location or use a testing-only offline Scapy interface/route shim; keep that workaround outside production code. Do not skip or weaken tests. Report environment initialization failures separately from assertion failures.

In the Phase 5.4.1 Windows validation, Npcap DLLs were present, Scapy enumerated the installed NPF interfaces outside the restricted sandbox, and a localhost-only live capture passed through `PacketSniffer` and the real GUI packet-processing path. The real `main.py` event loop was also used for GUI capture stop/close checks and mid-load PCAP cancellation, including closing and renaming the cancelled fixture and loading a second PCAP. The automated GUI checks exercised widget behavior but were not a visual design review. The bundled/default model was unavailable; a temporary valid 23-feature sklearn fixture was used for live AI/FlowTracker and AI/PCAP worker checks, and its files were removed after the run.

An immediate-stop race was reproduced on Windows: `AsyncSniffer.start()` returned before Scapy's capture loop was ready, and a stop at that point could leave its thread blocked in the Npcap wait. `PacketSniffer.start()` now waits for Scapy readiness with a bounded timeout; the regression test passes, as do repeated real loopback start/stop and GUI-close checks.

The local project interpreter is Python 3.14.4; Python 3.11 is not installed. CI's Python 3.11 execution therefore remains external/pending until GitHub Actions runs the workflow after the changes are pushed.
