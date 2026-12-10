# Advanced I/O detection benchmark

Generated: 2026-12-11T01:26:02+08:00
Trials: 5 per scenario.

| Scenario | Detected | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| `canary_trip` | 5/5 | 35.31 | 37.04 | 38.95 | 39.18 | 39.24 | 0.0% |
| `mmap_inplace` | 5/5 | 201.33 | 205.74 | 215.38 | 216.49 | 216.77 | 0.0% |
| `rename_burst` | 5/5 | 92.44 | 97.08 | 110.47 | 110.97 | 111.10 | 0.0% |
| `size_skip_4kb` | 5/5 | 36.60 | 37.05 | 38.44 | 38.59 | 38.63 | 0.0% |
| `office_atomic_saves` | 5/5 | 54.31 | 55.26 | 59.25 | 59.70 | 59.81 | 0.0% |

## Notes

- Detection latency is measured from the first tampering action to the persisted `active` alert row.
- `mmap_inplace` uses the production watchdog interval; the scan is scheduled well inside the interval so the measurement reflects the detection window.
- `rename_burst` and `office_atomic_saves` use the real handler rename path, including the benign atomic-save filter.
- `size_skip_4kb` models ransomware that ignores files at or below 4 KiB; all decoys exceed that threshold.
- Every trial uses a temporary directory and database; no installed CyberGuard state or executable is touched.
