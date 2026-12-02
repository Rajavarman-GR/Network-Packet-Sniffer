# V3.1 stabilization report — baseline

## Initial state (2 December 2026)

- Branch: `feature/v3-ai-first-modern-ui`; HEAD: `c531562`; working tree clean.
- Python: repository `.venv` uses Python 3.14.4, Scapy 2.7.0, scikit-learn 1.9.1. Required imports succeeded.
- Baseline: `.venv\Scripts\python.exe -m unittest discover -s tests -t . -v` ran **203 tests in 6.090 seconds**, all passed. The managed filesystem sandbox still denies writes inside freshly created fixture directories, so the suite required filesystem escalation. Expected parser-error messages appeared in negative CLI tests.
- `.venv\Scripts\python.exe -m compileall -q .` and `git diff --check` passed.
- Previous V3 synthetic and desktop results are documented in [V3 report](v3_implementation_report.md). Capture and visual-review limitations require fresh V3.1 investigation.

## Diagnosis and changes

Npcap was running and Scapy discovered 11 interfaces outside the managed sandbox. Interface discovery hung inside the sandbox; that was an execution-environment restriction, not an application defect. A real Windows loopback GUI session selected `Loopback Pseudo-Interface 1`, started capture, displayed nine packets from one local TCP transaction, and stopped without a Tk callback error. Physical adapters and other operating systems were not tested.

Capture startup now runs off the Tk thread, with a bounded result queue, cancellation, duplicate-worker protection, and safe shutdown. Errors identify likely driver, permission, filter, interface, or timeout causes and expose technical details on demand. Model inference failures and queue saturation have distinct states rather than being presented as valid predictions.

The dashboard and AI workspace now reflect captured bytes, retained records, model status, failures, skipped work, and real findings. Packet Explorer retains a readable inspector at the minimum window size. Packet Intelligence adds protocol-specific DNS, HTTP, TLS, FTP, ARP, TCP-flag, and ICMP context while keeping observed facts, heuristics, and model output separate. Behavioral evidence includes packet references. A zero-valued Scapy `wirelen` no longer turns a nonempty synthetic packet into a zero-byte record.

## Validation (2 December 2026)

- Complete suite: **213 passed** in 8.093 seconds in the final run, using `.venv\Scripts\python.exe -m unittest discover -s tests -t . -q` outside the managed fixture sandbox. An earlier run took 2.700 seconds. Existing tests and assertions were preserved. Expected CLI parser errors came from negative tests.
- Desktop harness: **9 integrated checks passed**, zero Tk callback errors. It exercised offline PCAP load/cancel/retry, investigation, export, theme, temporary trusted classifier, capture startup cancellation/failure/retry, and shutdown.
- Windows Npcap loopback harness passed twice. The GUI loopback transaction displayed nine packets and shut down cleanly.
- App-window-only visual audit used `benchmarks.capture_visual_audit`; final screenshots cover dark Dashboard and light Packet Explorer at 1000x600. The capture method targets the Tk window handle, not the desktop.
- `compileall` and `git diff --check` passed at final validation.

## Synthetic performance

`benchmarks.benchmark_gui_table` measured one run on Windows/Python 3.14.4. At 1,000 / 10,000 / 50,000 input records (20,000 retained and 2,000 visible at the largest size), table refresh took 0.112 / 0.163 / 0.153 seconds; sorting 0.063 / 0.119 / 0.149 seconds; filtering 0.044 / 0.181 / 0.267 seconds. Python allocation peaks were 54 KB / 247 KB / 495 KB; native Tk memory is excluded. The pipeline and analysis benchmarks also completed at all three sizes. At 50,000, parser/decoder/unified analysis took 21.14 / 7.31 / 7.61 seconds, and heuristic/explanation passes took 0.898 / 0.133 seconds. The parser now measures actual synthetic packet lengths, changing the workload from the earlier zero-length shortcut. These single-run values do not establish a speedup, capture throughput, or packet-loss rate.

## Release-readiness decision

**V3.1 is a local release candidate for offline PCAP analysis and the tested Windows loopback path. It is not yet cleared for a public release.** Before release, validate capture start/stop and permission errors on a physical interface and supported non-Windows hosts, run repeated isolated benchmarks on target hardware, and evaluate any runtime model on an independent labeled dataset. No runtime model or accuracy claim is bundled. This branch was not pushed, merged, deployed, or released.
