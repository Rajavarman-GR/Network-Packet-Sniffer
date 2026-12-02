# Performance baseline

## V3.1 GUI measurement (2 December 2026)

The new `python -m benchmarks.benchmark_gui_table` harness exercises real Tk table operations with synthetic metadata. One Windows/Python 3.14.4 run measured 1,000 / 10,000 / 50,000 input rows, with 20,000 retained and at most 2,000 visible at the largest size. Refresh took 0.112 / 0.163 / 0.153 seconds, sort 0.063 / 0.119 / 0.149 seconds, and filter 0.044 / 0.181 / 0.267 seconds. The measured Python allocation peaks were 54 / 247 / 495 KB; native Tk allocations are excluded. These are diagnostic single runs and do not measure live capture loss or model inference. The [V3.1 report](v3_1_stabilization_report.md) gives the broader validation scope.

## Current feature branch measurement (2 December 2026)

The corrected expiration and incremental accounting implementation completed
all default scales on Windows 11, Python 3.14.4 and Scapy 2.7.0. Values below
are elapsed seconds (single run). A second benchmark overlapped part of this
run, so the timings are diagnostic and cannot support a speedup comparison.

| Input packets | Parser | Decoder | Analysis | Flow | Investigation | PCAP read | Retention | TCP reassembly |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 0.033 | 0.115 | 0.129 | 0.323 | 0.470 | 0.617 | 0.017 | 0.181 |
| 10,000 | 0.802 | 3.058 | 3.320 | 7.748 | 13.969 | 7.703 | 0.177 | 1.957 |
| 50,000 | 4.189 | 16.825 | 18.465 | 39.579 | 12.323* | 32.087 | 0.670 | 9.279 |

*Investigation processed 10,000 retained records. TCP uses 250 synthetic
directional streams with ordered 16-byte segments. Buffered payload was 16,000,
160,000 and 800,000 bytes; separate `tracemalloc` replays peaked at 459,587,
1,526,419 and 5,261,036 Python allocation bytes respectively. Preallocated
packets, native memory, snapshots and GUI are excluded. The other workload is
synthetic UDP, without loaded model inference. Setup and PCAP writing are not
timed. These numbers do not represent real capture throughput, loss, total
process memory or production performance. Repeat isolated runs on target hosts.

The earlier interrupted invocation left no stderr or traceback and its exact
failure cannot be determined. A subsequent full invocation with stderr visible
and the final corrected run both exited successfully.

> Historical baseline (2 December 2026): public commit d7fa9c6 and Actions run
> 40542043082 independently verified successful. All 158 baseline tests passed
> locally on Python 3.14.4. See [baseline validation](baseline_validation.md).
> Earlier dated measurements and reports below are historical.


Run the offline synthetic benchmark from the repository root:

```powershell
python -m benchmarks.benchmark_pipeline
```

It defaults to 1,000, 10,000, and 50,000 packets. Packet construction and PCAP
writing are setup work and are excluded from the stage timers. Each workload
uses synthetic IPv4/UDP/DNS-shaped packets with a small Raw payload. The
benchmark reports parser metadata, packet decoding, unified analysis, runtime
flow tracking, bounded investigation, streamed PCAP reading (128 packet
batches), and PacketManager retention. `tracemalloc` records Python allocations
during retention only; packet objects are prebuilt, so this is not total process
memory. Results depend on host, Python, Scapy, and filesystem versions.

The Phase 5.1 run reran the default workload on Windows 11, Python 3.14.4, and
Scapy 2.7.0. These figures are a reproducible starting point, not a before/after
comparison: no comparable pre-change benchmark was available. Values are
elapsed seconds and packets per second (rounded). Unified analysis was supplied
an explicit unavailable AI result; this run did not load or benchmark a model.

| Packets | Parser | Decoder | Unified analysis | Flow tracker | Investigation | PCAP read | Retention |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 0.0380 s / 26,330 pps | 0.1435 s / 6,971 pps | 0.1282 s / 7,799 pps | 0.3395 s / 2,946 pps | 0.5120 s / 1,953 pps | 0.2864 s / 3,491 pps | 0.0059 s / 168,745 pps |
| 10,000 | 0.3342 s / 29,924 pps | 1.3248 s / 7,548 pps | 1.2884 s / 7,761 pps | 3.4896 s / 2,866 pps | 5.5613 s / 1,798 pps | 3.1484 s / 3,176 pps | 0.0570 s / 175,470 pps |
| 50,000 | 1.6650 s / 30,030 pps | 6.2165 s / 8,043 pps | 6.5613 s / 7,620 pps | 27.6603 s / 1,808 pps | 13.2865 s / 753 pps* | 31.9654 s / 1,564 pps | 0.7356 s / 67,971 pps |

At 50,000 input packets, the benchmark retained 10,000 PacketManager records
with a measured Python allocation peak of 6,222,752 bytes. The corresponding
peak was 532,824 bytes at 1,000 packets and 5,328,776 bytes at 10,000 packets.
These measurements do not include the preallocated Scapy packet objects,
decoder/investigation results, native allocations, or total application RSS.
Investigation itself is bounded by its configured record limit; its runtime
scales with the retained input and the evidence produced. The 50,000-packet
investigation row analyzed the last 10,000 records, so its rate is based on
10,000 analyzed packets (the input still contained 50,000 records).

The benchmark is diagnostic and synthetic. Individual timings vary between
runs. It does not model GUI rendering, real capture drivers, packet loss,
payload diversity, or AI inference with a loaded model. Use repeated runs on
the target host before making performance claims or comparing code changes.
