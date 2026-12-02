# Testing and validation

## V3.1 current local result (2 December 2026)

Windows Python 3.14.4 in `.venv` passed **213 unit tests** and nine desktop integration checks with zero Tk callback errors. Npcap loopback capture and a real GUI loopback transaction also passed. The managed sandbox blocks temporary fixture writes and Scapy interface discovery; execute those validations in an ordinary writable environment. See [V3.1 stabilization](v3_1_stabilization_report.md) for the exact scope and release decision.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -q
.\.venv\Scripts\python.exe -m benchmarks.validate_desktop
.\.venv\Scripts\python.exe -m benchmarks.validate_loopback_capture
.\.venv\Scripts\python.exe -m benchmarks.benchmark_gui_table
```

V3 local environment (2 December 2026): Windows Python 3.14.4 with the repository `.venv`, Scapy 2.7 and scikit-learn 1.9.1. The global `python` lacked scikit-learn. In the managed filesystem sandbox, attempts to write inside freshly created temporary directories raised `PermissionError`, so fixture tests required filesystem escalation. With the existing assertions unchanged, the complete suite passed 196 tests before the V3 GUI/heuristic workstream and 203 tests afterward. The desktop harness passed eight integrated checks with zero Tk callback errors. See [V3 audit](v3_debug_audit.md) for reproduction and separation of environment failures.

The normal commands below remain the reproducible path in an ordinary writable environment. On Windows use `.venv\Scripts\python.exe` explicitly. The desktop harness uses synthetic offline PCAPs and a temporary classifier. Its passing result does not validate real detector accuracy or live capture drivers.

Run the CI discovery command from the repository root:

```bash
python -m unittest discover -s tests -t . -v
python -m compileall -q .
git diff --check
```

The suite uses synthetic Scapy packets, temporary PCAPs and synthetic model fixtures; it does not measure detection accuracy. Coverage includes parser/decoder behavior, PCAP lifecycle, GUI components and queues, TCP reconstruction and limits, forensic evidence/export, model loading, runtime preparation/evaluation and the separate UNSW research path.

On 2 December 2026 the feature implementation recorded 193 passing tests on Windows/Python 3.14.4, and the focused desktop and local loopback capture harnesses passed. These harnesses are separate from the unit suite and require a display or capture driver and permissions respectively:

```bash
python -m benchmarks.validate_desktop
python -m benchmarks.validate_loopback_capture
python -m benchmarks.benchmark_pipeline
```

The desktop harness uses a temporary synthetic classifier, not a validated detector. The loopback harness generates only local TCP traffic. The benchmark is synthetic; see [performance](performance.md) for scope. GitHub Actions runs Python 3.11 on Ubuntu. Runs [46815027612](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/46815027612) and [46814999420](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/46814999420) passed for commit `28cc880`; check the current commit separately.
