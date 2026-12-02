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

The full suite passed: 213 tests. `compileall -q .` completed with warnings for inaccessible pre-existing test temporary directories; changed modules compiled. `git diff --check` passed. Native Windows packet capture, minimal-install launch, full ML inference, cold and warm startup, PCAP import, idle CPU, shutdown, and packaged artifact size were not validated. Further work should profile those paths before changing their architecture.
