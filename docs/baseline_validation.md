# Verified baseline — 2 December 2026

Branch: `feature/advanced-forensics-ai-workbench`. Baseline commit:
`d7fa9c6cf4a8036dffb506d9511a8e76b441f756`. Working tree was clean.
The requested branch already existed; no checkout or user edits were overwritten.

## Validation

Windows, Python 3.14.4, Scapy 2.7.0, psutil 7.2.2, NumPy 2.5.3,
scikit-learn 1.9.1, joblib 1.6.0. All 158 tests passed in 3.015 seconds;
zero failures or skips. An initial restricted run reported 103 errors caused by
Windows temporary-directory permissions; the identical unrestricted run passed.
`compileall -q .` and `git diff --check` passed.

Read-only GitHub API and `git ls-remote origin HEAD` independently confirmed the
same public commit and successful [Actions run 40542043082](https://github.com/Rajavarman-GR/Network-Packet-Sniffer/actions/runs/40542043082).
This confirms the baseline Python 3.11 CI only, not subsequent local changes.

## Inventory and boundaries

Live AsyncSniffer capture, readiness waiting, streamed cancellable PCAP import,
filtered PCAP export, stable retained IDs, search/sorting, five workspaces,
theme/settings/shortcuts, six protocol decoder families, bounded AI queues and
optional 23-feature inference exist. Separate 42-predictor UNSW research exists.
No runtime model or labeled runtime capture dataset is supplied.

Capture callbacks enqueue; Tk drains queues. Investigation analyzes up to the
retained window. Worker shutdown joins are bounded. Preserve these contracts,
the readiness protection, packet Decoder API, feature schema 1.0 and UNSW path.

## Audit findings

| Priority | Finding | Planned treatment |
|---|---|---|
| High | Packet-only protocol parsing misses fragmented application messages | Bounded directional reassembly and optional stream decoding |
| High | Runtime training loads floats without finite/label validation; evaluation loads artifacts without metadata validation | Validated runtime pipeline and trusted ModelLoader |
| High | Runtime evaluation has no session-disjoint split or source provenance | Capture annotations, source hashes, group split and evaluation metadata |
| Medium | Main window combines widgets, workers, lifecycle and presentation in ~1,800 lines | Responsibility modules preserving callback names |
| Medium | Investigation snapshot shares mutable record dictionaries | Snapshot dictionaries before starting workers |
| Medium | Evidence has no connection lifetime IDs or structured privacy-safe export | Correlation references and explicit export allowlist |
| Medium | Readiness timeout can abandon an initializing capture worker | Record limitation; preserve existing readiness behavior pending lifecycle hardening |
| Low | Status documentation describes historical failures after public fixes landed | Date current verification separately from historical reports |
| Low | Empty GUI support modules imply abstractions that are unused | Populate applicable modules during extraction |

No critical defects reproduced. GUI interaction and real capture drivers have
not been exercised in this baseline run. No accuracy or production performance
claims follow from synthetic tests. Baseline accepted for incremental changes;
desktop and driver checks remain separate manual gates.
