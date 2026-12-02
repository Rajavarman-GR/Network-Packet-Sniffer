# V3.1 release checklist

Local candidate status on 2 December 2026: **not cleared for public release**. See [stabilization report](v3_1_stabilization_report.md).

- [x] Complete unit suite: 213 passing tests; assertions preserved.
- [x] Desktop harness: nine checks, zero Tk callback errors.
- [x] Windows Npcap loopback harness and GUI capture transaction.
- [x] Synthetic 1,000 / 10,000 / 50,000 packet pipeline, heuristic, and Tk table benchmarks.
- [x] App-window-only visual review of dark Dashboard and light minimum-size Packet Explorer.
- [x] Capture cancellation, error states, and AI status separation documented.
- [ ] Validate physical interface start/stop and permission errors on a supported host.
- [ ] Validate live capture and GUI on supported non-Windows hosts.
- [ ] Repeat isolated performance runs on release target hardware.
- [ ] Evaluate any proposed runtime model on an independent labeled dataset before making accuracy claims.
- [ ] Review final branch diff and required CI checks before merging or releasing.

No push, merge, deployment, or release is authorized by this checklist.
