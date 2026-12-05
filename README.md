# Network Packet Sniffer

A passive Python desktop workbench for authorized network traffic inspection. Capture packets on a local interface or open a PCAP, inspect protocol details, and investigate relationships within the retained packet window. The project supports learning, defensive analysis, and experimentation; it is **not a production IDS/IPS** and does not block traffic.

## Capabilities

- Live capture with Scapy and offline PCAP loading in cancellable batches; search, filter, inspect, and export retained packets.
- Seven Tkinter workspaces with sidebar navigation: **Dashboard**, **Packet Explorer**, **AI Intelligence**, **Network Flows**, **Investigation**, **Statistics**, and **Critical Info**, plus settings and packet-decoder dialogs.
- PCAP import automatically investigates retained packets. Critical Info summarizes evidence-based review leads and capture limitations, with an interactive map of the busiest conversations and links to source packets. Refresh analysis to incorporate ML results that arrived after import.
- Selected packets open an evidence-grounded explanation with Beginner, Analyst and Technical levels. The complete field decoder remains available.
- Dashboard chart tabs use retained packet timestamps, byte lengths, protocols, and endpoints; source-to-destination pairs are shown without assuming local traffic direction.
- Bounded behavioral heuristics highlight high source packet rates, destination-port variation, and repeated TCP SYN attempts. These observations are distinct from optional ML predictions.
- Modular packet decoding for DNS, HTTP, TLS, FTP, ICMP and ICMPv6, with Beginner, Analyst and Technical/Raw views.
- Bounded directional TCP reassembly with connection lifetimes, first-observed-byte overlap handling, gaps, truncation and packet references. Stream-aware inspection can recognize split HTTP headers and visible TLS handshake information.
- Retained-window forensic correlation linking packet facts, stream observations, decoder heuristics and optional AI predictions. A privacy-minimized investigation JSON summary is available separately from PCAP export.
- Optional local runtime AI using an ordered 23-feature packet/context schema; a separate offline UNSW-NB15 research pipeline uses 42 flow predictors and is not compatible with the runtime detector.

## Architecture and technologies

```mermaid
flowchart LR
    A[Live capture or PCAP] --> B[Bounded queues and packet retention]
    B --> C[Packet Decoder and GUI]
    B --> D[Investigation and TCP reassembly]
    B --> E[Optional runtime AI]
    D --> F[Evidence and summary export]
```

Scapy capture or a PCAP reader feeds bounded queues and packet retention. The Tk event loop presents records, while workers handle loading, investigation and optional inference. Packet decoding uses a plugin registry. Investigation correlates retained records with bounded TCP streams and evidence; separate training tools prepare and evaluate models offline. See [architecture](docs/architecture.md), [TCP reassembly](docs/tcp_reassembly.md) and [forensic correlation](docs/forensic_correlation.md).

The desktop uses Python, Tkinter/ttk, Scapy and psutil. NumPy, scikit-learn and joblib support the optional machine-learning tools. GitHub Actions runs tests on Ubuntu with Python 3.11.

## Install and run

Python 3.11 or later, Tkinter, and the dependencies in [requirements.txt](requirements.txt) are needed. Live capture also requires Npcap on Windows or libpcap-compatible support on Linux/macOS, interface access, and any required OS permissions. Offline analysis does not require a live capture session.

```bash
python -m venv .venv
# Activate .venv using your shell's activation command.
python -m pip install -r requirements.txt
python main.py
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`; on Linux/macOS, use `source .venv/bin/activate`.

Select an interface and **Start** for authorized live capture, or choose **Open PCAP** (`Ctrl+O`). Select a row in **Packet Explorer** to read its explanation; **Technical Fields** opens the full decoder. Use **Network Flows** and **Investigation** to inspect related evidence; `Ctrl+S` exports the visible packet view. See the [user guide](docs/user_guide.md).

## Runtime AI

No trained runtime model or genuinely labeled runtime evaluation dataset is bundled. With no compatible trusted model, AI is unavailable and packet analysis remains usable. The preparation pipeline requires explicit labels and provenance, uses group-disjoint evaluation, and reports per-class metrics; synthetic test fixtures do not establish detection accuracy. Model probabilities and heuristics are observations, not proof of malicious activity or calibrated guarantees. Joblib artifacts can execute code when loaded: use trusted local artifacts only. See [runtime AI preparation](docs/runtime_ai_pipeline.md) and [AI architecture](docs/ai_architecture.md).

## Testing and validation

```bash
python -m unittest discover -s tests -t . -v
python -m compileall -q .
git diff --check
```

Tests use synthetic packets and fixtures. On Windows use `.venv\Scripts\python.exe` after installing requirements. The optional [desktop](benchmarks/validate_desktop.py), [loopback](benchmarks/validate_loopback_capture.py), [GUI benchmark](benchmarks/benchmark_gui_table.py), and [visual audit](benchmarks/capture_visual_audit.py) harnesses require their respective display or capture environment. The V3.1 local run passed 213 tests and nine desktop checks; see [the stabilization report](docs/v3_1_stabilization_report.md) for results, scope, and release decision.

## Limitations and roadmap

Investigation only covers retained packets; queue pressure, packet loss, incomplete captures and stream limits can omit evidence. Reassembly does not implement IP fragment reassembly, endpoint/ACK emulation or TLS decryption; HTTP/TLS interpretation is limited and encrypted content remains encrypted. The interface is not a persistent case-management system. Verified [Dashboard](screenshots/v3-1-final-dashboard.png) and [minimum-size Packet Explorer](screenshots/v3-1-final-packets-light-minimum.png) screenshots show the application on Windows with synthetic packets.

Future work includes independent labeled runtime evaluation, broader platform and driver validation, isolated repeatable performance measurements, and UNSW PCAP scoring only after a defensible feature mapping exists. See [project status](docs/project_status.md) and the [roadmap](docs/implementation_roadmap.md).

## Responsible use

Capture and inspect only traffic you own or are explicitly authorized to analyze. PCAPs, packet details, metadata and exports may contain credentials or personal information; protect them appropriately. Read the [security review](docs/security.md) before handling sensitive data or model artifacts.
