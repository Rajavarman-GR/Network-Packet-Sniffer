# Testing and validation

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
