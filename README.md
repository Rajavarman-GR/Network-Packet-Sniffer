# Network Packet Sniffer

**Passive Packet Analysis and Investigation Workbench** — a Python desktop application for authorized live packet capture and PCAP review. It combines bounded packet retention, packet-level protocol decoding, optional local AI predictions, and retained-window traffic investigation.

> **Scope:** Educational and defensive analysis tool. It is not a production IDS/IPS or complete SOC platform. AI labels and Decoder heuristics are observations, not confirmed maliciousness. Only inspect traffic you own or are authorized to analyze.

## What the project does

- Captures live packets through Scapy or reads saved PCAP files in bounded batches.
- Displays searchable packet records in a Tkinter/ttk desktop interface.
- Provides five workspaces: **Overview, Packets, Flows, Investigation, and Statistics**.
- Decodes DNS, HTTP, TLS record/ClientHello, FTP, ICMP, and ICMPv6 through a Decoder registry.
- Provides **Beginner**, **Analyst**, and **Technical / Raw** Decoder views.
- Optionally adds a local per-packet classifier based on a distinct **23-feature runtime schema**.
- Builds retained-window conversations, top-talkers summaries, DNS/HTTP/TLS evidence, heuristic findings, AI output, and a timeline.
- Includes a separate offline **UNSW-NB15 flow research pipeline using 42 predictors**. This pipeline is not used by live inference.

## Architecture at a glance

![Network Packet Sniffer architecture](docs/diagrams/network_architecture.svg)

The separate model paths and proposed development sequence are illustrated here:

![Runtime packet AI and offline UNSW-NB15 research remain separate](docs/diagrams/runtime_vs_research.svg)

![Proposed project roadmap](docs/diagrams/project_roadmap.svg)

See the [diagram index](docs/diagrams/README.md) for descriptions and PNG previews.

More detail: [Workflow and data flow](docs/workflow.md) · [System architecture](docs/architecture.md) · [Runtime AI audit](docs/ai_architecture.md).

## Main packet workflow

1. **Collect:** Start an authorized live capture or open a PCAP.
2. **Queue and retain:** Packets are transferred to the GUI processing path and stored under configured retention limits.
3. **Parse and decode:** The parser creates stable packet metadata; the Decoder traverses Scapy layers and invokes matching protocol plugins.
4. **Enrich (optional):** If a compatible trusted local runtime model is installed, a separate AI worker uses a 23-value packet/context vector.
5. **Investigate:** Retained packets are grouped into conversations and summarized as protocol evidence, findings, talkers, and timeline entries.
6. **Review:** Use the five workspaces and packet Decoder modes to inspect the evidence.

The current Decoder is packet-oriented. It does **not** provide TCP stream reassembly, session reconstruction, or TLS decryption. Investigation is limited to the retained packet window.

## AI and research are deliberately separate

| | Runtime packet AI | Offline UNSW-NB15 research |
|---|---|---|
| **Input** | One packet plus bounded rolling context | One dataset flow row |
| **Schema** | 23 packet/context features | 42 flow predictors |
| **Purpose** | Optional live/PCAP per-packet label | Training, held-out evaluation, and dataset audit |
| **Execution** | Optional local model through `ai/` | Independent CLI tools in `training/` |
| **Interchangeable** | **No** | **No** |

No compatible runtime packet model is bundled by default. The expected behavior without one is **AI: Unavailable**. The separate UNSW flow model must never be loaded into the live 23-feature detector.

See [Runtime AI and FlowTracker](docs/ai_architecture.md) and [Offline model training](training/README.md).

## Technology and resources

- **Python:** The project targets Python 3.11 or later.
- **GUI:** Tkinter and `ttk`.
- **Packet processing:** Scapy.
- **Interface enumeration:** `psutil`.
- **Numerical / ML stack:** NumPy, scikit-learn, and joblib.
- **Live capture support:** Npcap on Windows or libpcap-compatible support on Linux/macOS, plus appropriate operating-system privileges.
- **Tests:** `unittest` with synthetic Scapy packets and temporary PCAP fixtures.
- **CI:** GitHub Actions on Ubuntu with Python 3.11.

Dependencies are listed in [`requirements.txt`](requirements.txt). Tkinter and the OS packet-capture driver are system/environment requirements rather than entries in that file.

## Install and run

From the repository root, install the Python dependencies and launch the application:

```bash
python -m pip install -r requirements.txt
python main.py
```

Open **Open PCAP** / `Ctrl+O` to investigate a saved capture, or choose an interface and click **Start** for live capture. Select a packet and open **Decode Packet** to begin in Beginner mode. `F5` starts capture; `Ctrl+S` exports the visible packet view.

Live capture may require Npcap/libpcap installation and capture privileges.

## Validation status

The public `main` branch and the latest local working-tree validation are separate states. The point-in-time status report records the public commit, observed public CI result, and separately reported local fixes/results. A local test pass does not establish that those changes have reached GitHub.

- [Current project status and release gate](docs/project_status.md)
- [Implementation roadmap](docs/implementation_roadmap.md)
- [Testing and validation details](docs/testing.md)
- [Performance baseline](docs/performance.md)
- [Application security review](docs/security.md)

Run the repository's configured test-discovery command rather than assuming local and CI discovery are identical. The latest locally reported working-tree run used:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
.venv\Scripts\python.exe -m compileall -q .
git diff --check
```

The latest supplied local report recorded **158 passing tests** under Python 3.14.4. Python 3.11 still needs to be confirmed by a passing GitHub Actions run after the corrective changes are committed and pushed.

## Documentation map

- [Project status](docs/project_status.md) — implementation summary, validation evidence, blockers, and release gate.
- [Workflow](docs/workflow.md) — capture, PCAP, Decoder, AI, and investigation flow.
- [Roadmap](docs/implementation_roadmap.md) — release closure and proposed Phase 6+ development.
- [Master project audit](docs/master_project.md) — module map, implementation boundaries, and viva notes.
- [System architecture](docs/architecture.md) — module boundaries and resource limits.
- [Decoder](docs/decoder.md) — plugins, modes, heuristics, and limitations.
- [User guide](docs/user_guide.md) — live-capture and PCAP workflows.
- [Investigation](docs/investigation.md) — retained-data scope and evidence model.
- [Performance](docs/performance.md) and [testing](docs/testing.md).
- [Security review](docs/security.md).
- [UNSW flow training](training/README.md).
