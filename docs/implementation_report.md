# Implementation validation — 2 December 2026

This report covers local feature branch work after baseline `d7fa9c6`. The
five incremental commits cover baseline validation (`9d48a5c`), desktop
responsibility extraction (`20f5fbb`), bounded TCP reconstruction (`afacfa7`),
forensic correlation (`6d10eb8`), and runtime AI preparation and evaluation
(`583e24d`). See their corresponding design documents for scope and limitations.

## Acceptance and outstanding work

The phase implementations and integration points are present. Runtime AI has
no genuinely labeled runtime dataset or measured real-world accuracy; grouped
evaluation infrastructure and synthetic tests do not satisfy that evidence
requirement. A representative independent labeled dataset and evaluation remain
future work. The earlier baseline CI run validates the baseline only; current
changes have not been run in Python 3.11 CI. The proposed separate UNSW PCAP
research scoring mode in the roadmap is not implemented, and requires a valid
feature mapping before use. Desktop and loopback harnesses below are focused
integration checks, not exhaustive usability or driver compatibility tests.

The stream manager maintains a count of retained payload bytes and checks expiry
on each insertion. Tests compare the count to the retained streams through
overlap, truncation, reset, expiry, eviction and cancellation. Capture startup
now retains an initializing worker after timeout and requests cleanup if it
becomes ready late. The desktop harness exercises Tk, PCAP cancellation,
stream evidence, export and a temporary synthetic classifier; the loopback
harness exercises local capture and repeated start/stop. Both passed locally.

## Validation and security

On Windows 11, Python 3.14.4 and Scapy 2.7.0, 193 unit tests passed; the
focused reassembly, evidence, sniffer and GUI/worker selection passed 42 tests.
Compile checks and `git diff --check` passed. The original interrupted benchmark
left an empty redirected output file and no preserved stderr or traceback, so
the exact cause of that earlier exit cannot be established from the available
evidence. A fresh invocation was run with stderr visible. See
[performance](performance.md) for results and measurement boundaries.

The source-based security review covers untrusted packets, bounded retention,
privacy-minimized exports, queue and worker shutdown, and the trusted joblib
boundary. It is not a penetration test. Packet metadata and exports can remain
sensitive; hashes are integrity checks, not signatures. No model or dataset is
introduced by these checks.
