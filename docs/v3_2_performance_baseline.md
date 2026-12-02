# V3.2 performance baseline

Measured on Windows with Python 3.14.4, joblib 1.6.0, scikit-learn 1.9.1, and the repository `.venv`. Commands:

```powershell
.venv\Scripts\python.exe -m benchmarks.benchmark_v3_analysis --scales 1000 10000 50000
.venv\Scripts\python.exe -m benchmarks.benchmark_gui_table
```

These are single-run synthetic measurements, not cold-start, live-capture, PCAP, or packaged-app measurements. The analysis benchmark constructs metadata without Scapy packets; the GUI benchmark uses Tk with synthetic metadata and a 20,000-record retention cap. Timing variability means small differences should not be interpreted as improvements.

| Packets supplied | Heuristics (s) | Explanations (s) | Python peak during heuristics (MiB) | Table refresh (s) | Sort (s) | Filter (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.057 | 0.008 | 1.00 | 0.106 | 0.061 | 0.043 |
| 10,000 | 0.806 | 0.055 | 7.39 | 0.234 | 0.182 | 0.351 |
| 50,000 | 1.737 | 0.196 | 31.62 | 0.241 | 0.265 | 0.436 |

The 50,000-packet GUI case retains 20,000 rows and displays 2,000. Python allocation peaks exclude process RSS and native Tk memory. The benchmark identifies repeated Treeview operations as a measurable GUI cost; explanation generation is comparatively cheap in this metadata-only workload. The optional runtime model artifact is absent, so inference latency was not measured. Live capture, PCAP import, TCP reconstruction, investigation, startup, idle CPU, packet selection, shutdown, and packaging remain unmeasured in a comparable environment.

## Additional resource profile

Reproducible commands: `python -m benchmarks.benchmark_resources --rows 20000 --repeats 3`, `python -m benchmarks.benchmark_gui_ab`, `python -m benchmarks.benchmark_pcap_resources --packets 10000`, and `python -m benchmarks.benchmark_pipeline --scales 1000 10000`. Environment: Windows 11 build 26300, Python 3.14.4, 12 logical CPUs, Scapy 2.7.0, psutil 7.2.2. Synthetic packets use documentation IP ranges. RSS is total process resident memory; `tracemalloc` measures Python allocations separately.

Three fresh-process Tk runs at 10,000 metadata rows gave median startup after imports of 0.219 s (range 0.218–0.317), idle RSS about 116 MB, and idle CPU about 3–5% of one core over three seconds. The CPU reading includes the 20 ms Tk polling loop. At 20,000 rows, three fresh-process runs gave median refresh 0.065 s, filter 0.081 s, sort 0.094 s, selection 0.0023 s, and RSS 129.6 MB. These use a different timing boundary from the original single-run GUI benchmark and cannot be directly compared with it. The offline harness suppresses Scapy interface discovery and its user cache, so these are not production capture startup timings.

An alternating same-process A/B test of the prior per-row deletion and current batch deletion, with 20,000 retained and 2,000 matching rows, gave 10-run medians of 0.1031 s and 0.1036 s respectively. Samples ranged roughly 0.093–0.174 s. The apparent earlier filtering regression is not established by these measurements.

The headless pipeline at 10,000 preallocated packets measured parser metadata 5.575 s, decoder 2.053 s, investigation 2.613 s, PCAP batch reading 3.252 s, and TCP reassembly 0.832 s. `cProfile` on 1,000 synthetic packets found `packet_length` and Scapy packet building responsible for 0.735 s of 0.826 s parser time; generated packets have no original wire bytes. Real PCAP packets may follow a different length path.

At 50,000 preallocated packets after the investigation ownership change, parser metadata took 26.385 s, decoder 8.967 s, PCAP batch reading 18.313 s, and TCP reassembly 4.935 s. Investigation processed its configured last 10,000 records in 2.204 s. These are single-run stage measurements; the 50,000-packet packet list was already allocated and is excluded from stage timing and retention allocation peaks.

A later 10,000-packet run after the ownership change measured parser 2.618 s, decoder 0.900 s, investigation 1.285 s, PCAP batch reading 2.116 s, and TCP reassembly 0.487 s. All stages moved substantially from the initial run, indicating environmental/run variability. The investigation timing difference alone cannot establish an optimization effect.

The offline PCAP resource test generated 10,000 Ethernet/IP/UDP packets before timing. Reading, parsing, and retaining with `tracemalloc` enabled took 21.95 s; initial RSS was 90.4 MB, sampled peak RSS 186.3 MB, retained RSS 138.0 MB, and RSS after clear and garbage collection 92.9 MB. Python allocation peak was 46.5 MB. RSS was sampled once per 128-packet batch; peaks between samples could be higher. Tracing overhead makes this throughput unsuitable for direct comparison with untraced runs.

At 50,000 packets with the same 128-packet batch size and 10,000-packet retention limit, the traced import took 76.67 s; initial RSS was 90.2 MB, sampled peak 442.0 MB, end-of-import RSS 258.7 MB, and post-clear RSS 92.9 MB. Python allocation peak was 159.8 MB. Packet retention remained bounded, but process RSS during import rose substantially beyond the 10,000-packet endpoint.

Repeating the same 50,000-packet traced workload with full `gc.collect()` every 1,000 parsed packets gave 50.76 s, peak RSS 207.6 MB, end-of-import RSS 143.9 MB, post-clear RSS 99.2 MB, and Python allocation peak 51.4 MB. These are one run per condition, so the size of the timing change is preliminary. The sampled memory reduction is large; the application now collects approximately every 1,024 imported packets. The benchmark collects in the parser loop rather than the Tk event loop, so application-level import timing and UI pauses are not represented.

No trusted 23-feature runtime model artifact was present. Dashboard startup left `joblib` and `sklearn` unloaded. A separate fresh-process import of both optional libraries took 2.27 s and reached 112.3 MB RSS; this is an import-cost illustration, not model initialization or inference latency. Local loopback capture failed because Npcap denied permission for its loopback device; live capture CPU and RSS were not measured. Fresh-process startup samples do not distinguish true cold and warm OS file-cache states.

Normal startup with Scapy interface discovery enabled stalled for more than 20 seconds before the Tk window was created. A timed traceback located the stall in Scapy's Windows libpcap interface reload during import. The offline harness avoids that environment-dependent path. It is therefore not evidence of normal cold or warm launch time on this machine.
