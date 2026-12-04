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

## Startup repair and Windows capture diagnostics

The prior normal startup exceeded the benchmark's 20-second limit before Tk construction. The timed stack identified Scapy's import-time Windows libpcap interface reload (`load_winpcapy`) as the blocker. Several GUI dependencies import `scapy.all`; postponing a single optional AI import would not solve this. A small `core.scapy_bootstrap` now loads Scapy packet APIs while deferring its socket/interface setup. The GUI imports this bootstrap before other Scapy users. Starting capture performs Scapy's original setup exactly once on the existing daemon capture-start worker, then resolves the selected interface and opens the sniffer. The window and PCAP functions remain available before network initialization. Cancelling or timing out capture startup prevents a late device open; an eight-second timeout reports the delay while leaving PCAP open available. A native call itself cannot be forcibly interrupted, so the worker may outlive the timeout, but shutdown does not wait for it indefinitely. This avoids a new multiprocessing architecture.

Normal fresh-process startup reached a ready window in 1.36–2.39 seconds across the first three after-change runs, median 2.11 seconds. Five later runs ranged 1.18–1.27 seconds, median 1.20 seconds. Before was greater than 20 seconds in the timed test, so the result shows a substantial practical improvement on this host, but no exact speedup ratio or formal OS cold/warm comparison. Scapy packet APIs and in-memory PCAP reading worked while capture initialization remained deferred. Neither `joblib` nor `sklearn` loaded at dashboard startup.

Scapy 2.7.0 and an Npcap `wpcap.dll` file version of 1.10.6 were observed. The Npcap service was running and registry `AdminOnly` was 1. An earlier loopback attempt returned a device permission error; a later authorized local loopback check passed through deferred setup with three immediate start/stop cycles. Access for a standard-user session remains unverified. No Windows security setting was changed.

The 50,000-packet GC comparison favored collecting every 2,048 packets after retention fills: sampled peak RSS 218.5 MB, 20 collections, 2.91 seconds total measured pause, and 0.162 seconds longest pause. The 1,024 interval reached 206.2 MB but used 39 collections and 5.03 seconds total pause. At 10,000 packets with a 10,000 retention cap, scheduled collections did not lower peak RSS, so the app now avoids them before eviction starts. All PCAP throughput figures are single traced runs and do not establish a speedup.

One end-to-end real-Tk 20,000-packet import with 10,000 retained records took 33.11 seconds including investigation, peaked at a sampled 271.7 MB RSS, and made five scheduled collections. The longest measured GC pause was 0.380 seconds and the longest Tk update call was 0.879 seconds. Selection took 0.0033 seconds and shutdown 0.271 seconds. The UI remains functional, but large import responsiveness is an unresolved limitation. These figures have no comparable before run and must not be read as an improvement claim.

The real-Tk integration harness passed PCAP import and cancellation, Packet Intelligence, navigation, investigation, temporary compatible-model inference, capture startup and cancellation, and shutdown. A new blocked-driver fixture held interface setup in a worker while the Tk thread cancelled capture, kept Open PCAP enabled, and closed the app in under one second. The fixture then released and joined the worker. This validates the UI lifecycle without claiming that Python can interrupt a native libpcap call.

Final validation for this workstream: 225 unit tests passed; `.venv\Scripts\python.exe -m compileall -q .` and `git diff --check` passed. The local loopback capture check passed once through the deferred initialization path. Actual Tk navigation, PCAP import, explanations, investigation, model-enabled AI queues, capture cancellation, and shutdown passed in `benchmarks.validate_desktop`. The startup and GC source changes are committed in `0f32382` on `feature/v3-2-lightweight-optimization` after `db37877` and `ebd0b24`; these report updates are a separate local documentation commit. The branch is left clean after that commit. Nothing was pushed, merged, or released.

Remaining limits: true cold versus warm OS-cache startup states were not controlled; standard non-admin Npcap capture was not validated despite the later successful local loopback check; installed Npcap product version could not be confirmed beyond its DLL file version. Native driver initialization cannot be forcibly interrupted by a Python thread. A large PCAP import can still occupy the Tk thread for up to 0.879 seconds in the measured 20,000-packet run, with a measured full-GC pause up to 0.380 seconds. The test workloads are synthetic and single-run for end-to-end import, so additional host measurements are needed before making a general performance claim.
# Final GUI responsiveness workstream

Profiling the actual Tk event loop showed that the 0.879-second `root.update()` observation could not be assigned to packet-table insertion alone. The pre-change instrumented 20,000-packet run recorded a 0.328 s investigation result callback, including 0.327 s of flow/evidence rendering; the PCAP load batch callback reached 0.245 s, and full GC reached 0.170 s. The table refresh callback peaked at 0.067 s. A separate pre-change run varied markedly, so exact attribution of the original 0.879 s observation is unavailable. Dashboard and statistics updates, progress-state UI work, and scheduling overhead also contributed.

The import now processes at most 32 packets or approximately 15 ms of packet work per Tk callback. Imported table rows and investigation flow/evidence rows render in scheduled slices, with generation and shutdown checks. The PCAP start reset is split across callbacks, and routine progress text updates are limited to twice per second. Rebinding capture controls is skipped when operation state is unchanged. User filtering and sorting still use the complete retained record set; the 2,000-row display cap remains, because measured table work does not justify a more complex viewport implementation. A filter invoked while an imported table render is pending finishes the table and import lifecycle correctly. These changes preserve stable IDs, evidence navigation, selection, cancellation, and the existing optional AI path.

The final profiled 20,000-packet run took 22.58 s through investigation, with 263.43 MB sampled peak RSS, a 0.312 s longest Tk update, 39.6 ms P95, and 58.7 ms P99. The load-start, load-done, and investigation-result callbacks each peaked below 50 ms (47.0, 25.6, and 17.4 ms). Full GC still paused for up to 179 ms. At 50,000 packets, the corresponding values were 44.79 s, 260.14 MB, 0.350 s longest Tk update, 19.2 ms P95, 52.0 ms P99, and 147 ms longest GC pause. The 1,000 and 10,000-packet runs took 1.93 and 18.51 s; their longest Tk updates were 0.308 and 0.686 s. These are single runs on a variable host. The earlier 20,000-packet 0.879 s/33.11 s/271.7 MB sample and a separate 0.375 s pre-change profiled sample cannot establish a statistical improvement. The 50 ms worst-case target remains unmet. A generation-1 GC trial on the 50,000-packet resource workload exceeded 200 CPU seconds and approached 433 MB RSS before interruption, so the existing full-GC memory policy remains.

Regression coverage now includes bounded import slices, asynchronous investigation and table rendering, filter cancellation of a pending render, and progress-state control updates. All 230 unit tests passed; `compileall -q .` passed; the real-Tk desktop harness passed all ten scenarios with no callback errors, including PCAP cancellation, Packet Intelligence, AI inference, investigation, capture start/stop, blocked driver handling, and shutdown. The benchmark asserted imported row order, selection, filtered IDs over retained packets, and sorting. `git diff --check` passed before commit. No live-capture throughput was measured in this GUI workstream; earlier local loopback checks and permission limitations remain as documented above. No push, merge, or release was performed.
