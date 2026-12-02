# System architecture

Network Packet Sniffer is a passive Tkinter desktop application. Scapy handles live capture and PCAP input; psutil supports interface enumeration. A bounded capture queue and streamed PCAP batches feed packet metadata and bounded retention on the Tk event loop. Capture callbacks and workers communicate through queues; Tk owns widget updates.

The GUI is organized into responsibility mixins under `gui/`: menu, toolbar, table, details, statistics, investigation and status presentation, with `app_controller.py` coordinating capture, PCAP, AI and investigation workers. `main_window.py` initializes and composes them. This extraction preserves existing callbacks but still shares application-host state; see [GUI refactoring](gui_refactoring.md).

On demand, the packet Decoder facade invokes protocol plugins and presents generic fields and bounded previews. The retained-window investigation worker analyzes snapshots of record mappings, groups conversations, and sends TCP packets to the bounded stream manager. Stream observations and packet facts, heuristics and AI outputs are correlated with source packet IDs; evidence can be navigated in the GUI and exported as a privacy-minimized JSON summary. The packet Decoder remains packet-oriented; stream-aware HTTP/TLS interpretation is a separate path. See [reassembly](tcp_reassembly.md) and [correlation](forensic_correlation.md).

The optional runtime AI worker extracts 23 ordered packet/context features using bounded flow state and a compatible trusted model. The offline UNSW pipeline uses a different 42-predictor flow schema and cannot be substituted for the runtime model. Training and evaluation tools are described in [runtime AI](runtime_ai_pipeline.md) and [UNSW training](../training/README.md).

Retention, queues, stream bytes, references and output have explicit bounds. Limits can cause drops or partial evidence; they do not bound total process memory. Shutdown signals workers and uses bounded joins; a blocking external operation cannot always be interrupted immediately. The application does not decrypt TLS, inject traffic, block traffic, or provide persistent case management.
