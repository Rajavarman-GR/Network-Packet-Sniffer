# Project status

V3.1 stabilization is implemented on the feature branch. The local full suite passed 213 tests, the desktop harness passed nine checks, and Windows loopback capture passed. Capture startup, diagnostics, packet explanations, AI failure states, and minimum-size GUI layout were refined. This is a **local release candidate**; physical-interface and cross-platform capture validation and independent runtime-model evaluation remain open before public release. See [V3.1 report](v3_1_stabilization_report.md).

V3 work on `feature/v3-ai-first-modern-ui` adds packet-first interpretation, sidebar navigation, an AI Intelligence workspace, bounded table display, real-data dashboard charts, flow explanation, and rolling behavioral heuristics. The full suite passed 203 tests in the restored `.venv` environment after those changes; the [V3 report](v3_implementation_report.md) records current validation and limitations. Historical results below refer to earlier commits.

The feature branch implements baseline validation, GUI responsibility extraction, bounded TCP reconstruction, forensic correlation, and runtime AI preparation and evaluation described in the [implementation report](implementation_report.md). The tool is a passive analysis workbench, not a production IDS/IPS.

On 2 December 2026, GitHub Actions runs [46815027612](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/46815027612) and [46814999420](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/46814999420) passed for feature commit `28cc880`. These are point-in-time results and do not certify later commits. See the pull request checks for the current commit.

The local feature validation at that commit recorded 193 passing tests on Python 3.14.4, plus desktop and loopback harness passes; see [testing](testing.md). No runtime model or labeled runtime evaluation dataset is bundled, so real-world detection accuracy remains unmeasured. Stream reconstruction is bounded and incomplete captures, gaps, encrypted content and retention limits constrain conclusions. Joblib models require trusted sources.

The proposed UNSW PCAP scoring mode remains unimplemented pending a defensible mapping. Further work includes independent labeled evaluation, platform/driver coverage, and isolated repeated benchmarks. The historical [baseline](baseline_validation.md) describes an earlier commit and should not be treated as current branch status.
