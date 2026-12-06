# Advanced I/O detection benchmark

Generated: 2026-12-06T23:29:01+08:00
Trials: 10 per scenario.

| Scenario | Detected | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| `canary_trip` | 10/10 | 24.66 | 28.27 | 50.16 | 61.05 | 63.77 | 0.0% |
| `mmap_inplace` | 10/10 | 186.68 | 207.88 | 226.66 | 229.22 | 229.86 | 0.0% |
| `rename_burst` | 10/10 | 87.81 | 90.12 | 102.68 | 106.98 | 108.06 | 0.0% |
| `size_skip_4kb` | 10/10 | 29.67 | 35.01 | 40.68 | 40.73 | 40.74 | 0.0% |
| `office_atomic_saves` | 10/10 | 63.01 | 69.78 | 88.42 | 89.18 | 89.37 | 0.0% |

## Notes

- Detection latency is measured from the first tampering action to the persisted `active` alert row.
- `mmap_inplace` uses the production watchdog interval; the scan is scheduled well inside the interval so the measurement reflects the detection window.
- `rename_burst` and `office_atomic_saves` use the real handler rename path, including the benign atomic-save filter.
- `size_skip_4kb` models ransomware that ignores files at or below 4 KiB; all decoys exceed that threshold.
- Every trial uses a temporary directory and database; no installed CyberGuard state or executable is touched.
