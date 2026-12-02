# V3.2 optimization report

This is a targeted, partial optimization pass on `feature/v3-2-lightweight-optimization`. The starting point was commit `dc9c6e4`; the working tree was clean. See [baseline](v3_2_performance_baseline.md) for workload and measurement limits.

## Changes

- Treeview refresh now deletes the old displayed rows in one Tk call. Live insertion reuses its existing child list instead of querying it again. Packet IDs, retention, sorting, filtering, and export behavior are unchanged.
- The optional `joblib` package is imported only when a local model passes existence and metadata checks. The existing `ai.model_loader.joblib.load` test seam is preserved. No runtime model artifact was present, so the unavailable state remains explicit.

## Before and after

Single runs in the same environment; timings are seconds. Interpret small changes cautiously.

| GUI workload | Refresh before | Refresh after | Sort before | Sort after | Filter before | Filter after |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.106 | 0.115 | 0.061 | 0.072 | 0.043 | 0.040 |
| 10,000 | 0.234 | 0.171 | 0.182 | 0.146 | 0.351 | 0.213 |
| 50,000 supplied, 20,000 retained | 0.241 | 0.186 | 0.265 | 0.188 | 0.436 | 0.471 |

The 10,000-row refresh decreased about 27% in this run. The 20,000-row filter regressed about 8%; more repeated measurements are needed before treating either as a stable product-level result. After-run Python allocation peaks in the GUI benchmark were higher at each scale, so this pass does not establish a memory improvement. Startup and RSS improvement from the deferred import are anticipated, not measured. No change was made to capture processing, explanation correctness, investigation, reassembly, or dependencies.

## Validation and limitations

The initial workstream passed 213 tests. `compileall -q .` completed with warnings for inaccessible pre-existing test temporary directories; changed modules compiled. `git diff --check` passed. Native Windows packet capture, minimal-install launch, full ML inference, cold and warm startup, PCAP import, idle CPU, shutdown, and packaged artifact size were not validated in that workstream.

## Continuation: confirmed costs and changes

The resource profile in the baseline identifies Scapy serialization when calculating lengths for generated packets, and raw Scapy object references retained by completed investigation reports. The controller previously calculated packet length twice for counters and once inside metadata parsing. It now uses parsed metadata length for both counters. An alternating six-repeat, 1,000-packet component comparison gave median 0.213 s for one metadata parse versus 0.642 s for the previous three length evaluations and metadata parse. This isolates duplicate work on preallocated synthetic packets; it is not a full capture throughput result.

Investigation now reads source records without an extra per-record dictionary copy. Final analysis metadata drops its raw `packet` reference after `analyze_packet` creates its owned snapshot. A weak-reference regression test proves a completed report does not keep a Scapy packet alive after source retention is released. Stable packet IDs, decoded facts, and correlation data remain available. The 10,000-packet offline PCAP test shows retention clear returns RSS close to the initial level; investigation report RSS needs dedicated comparative measurement.

The 50,000-packet offline import showed 442.0 MB sampled peak RSS with 10,000 retained packets. Periodic full garbage collection every 1,000 packets in the same headless workload reduced sampled peak RSS to 207.6 MB and Python allocation peak from 159.8 MB to 51.4 MB. The app now collects approximately every 1,024 packets during PCAP batch processing. The measured import times were 76.67 s and 50.76 s with tracing enabled, but single runs and different collection scheduling make that timing comparison preliminary. Full collections on the Tk thread may introduce brief pauses; actual UI import latency remains to be measured.

The same-process 20,000-row GUI A/B test did not reproduce a filtering regression: medians were 0.1031 s for the old deletion method and 0.1036 s for batch deletion, with broad sample variation. No viewport virtualization was added because the measured 2,000-row table remains responsive and the complexity is not justified by these data. Filtering and sorting still operate on all retained records.

The application initializes in the offline harness with no model artifact and without importing `joblib` or `sklearn`. No inference benchmark or prediction was fabricated. Dependencies remain unchanged. The local Npcap loopback device denied capture permission, so live capture CPU, memory, and throughput remain unresolved. Normal startup with interface discovery enabled stalled in Scapy's Windows libpcap reload for more than 20 seconds; a representative cold/warm launch figure could not be established. Cold versus warm operating-system file-cache state was not controlled.

Validation after this continuation: 218 unit tests passed, including new length-accounting, GC interval, and investigation ownership tests. `compileall -q ai core gui benchmarks tests` and `git diff --check` passed. No push, merge, or release was performed.

## Quantitative summary and remaining limits

| Area | Measured result | Interpretation |
| --- | --- | --- |
| Startup | Offline Tk initialization median 0.219 s after imports; normal startup stalled beyond 20 s in Scapy interface reload | True cold/warm production startup unavailable on this host |
| Idle | Offline Tk RSS about 116 MB; CPU 3–5% of one core including polling loop | Does not include normal Scapy interface discovery or live capture |
| Packet length path | Six-run median 0.642 s with prior three length evaluations; 0.213 s with one metadata parse per 1,000 synthetic packets | Isolates the removed duplicate work; not end-to-end capture throughput |
| PCAP memory, 50,000 packets | Sampled peak RSS 442.0 MB without scheduled collection; 207.6 MB with collection every 1,000 packets | Headless traced single runs; app uses a 1,024-packet interval |
| PCAP throughput, 50,000 packets | 76.67 s versus 50.76 s with tracing enabled | Preliminary; tracing and run variability preclude a reliable speedup claim |
| GUI filtering, 20,000 retained | Alternating 10-run medians 0.1031 s prior deletion, 0.1036 s current | Earlier one-off regression not reproduced |
| GUI selection | 0.0023 s median in three fresh-process offline Tk runs | Synthetic metadata; no decoded packet selected |
| Investigation, 10,000 records | 2.613 s before versus 1.285 s in a later single run | All headless stages shifted similarly; cannot attribute this difference to the code change |
| TCP reassembly, 50,000 segments | 4.935 s, 0.8 MB buffered payload | Preallocated synthetic packets, bounded stream reconstruction |
| Optional ML | No model artifact; startup leaves `joblib` and `sklearn` unloaded | Inference latency unavailable; 23-feature schema unchanged |
| Live capture | Npcap denied loopback device permission | CPU, RSS, and throughput unavailable |

The initial full-suite count was 213. The continuation adds five tests and passes 218. Source changes are in `db37877` after the initial `b2d79e9` workstream. Report and benchmark documentation are committed separately on the same branch. At the time of final validation, the only pending files were these two report documents; they are committed before handoff.
