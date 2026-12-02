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
