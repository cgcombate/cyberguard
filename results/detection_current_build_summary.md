# Detection N=10 — current build re-baseline (11 Dec 2026)

Generated from two fresh full-suite CSVs. Supersedes the November detection
baseline for any claim about the current code.

## Provenance

| Item | Value |
|---|---|
| Git | `ac03b17` |
| `sha256(file_monitor.py)[:12]` | `626658f957f7` |
| `sha256(measure_detection.py)[:12]` | `86fa3ce54906` |
| Tuned CSV | `results/detection_smoke_20261211_040525.csv` (200 rows, 0 HARNESS_ERROR) |
| Launcher CSV | `results/detection_smoke_20261211_052911.csv` (200 rows, 0 HARNESS_ERROR) |
| Runs | N=10 per scenario per config |
| Machine | AMD Ryzen 5 4600G, 15.37 GB RAM, Windows 10.0.26200, Python 3.11.9 |
| Payloads | `D:\cg_payload\jpg`, `D:\cg_payload\mixed` (20 files each) |

MISS = no alert within 15 s after the attack ends. `latency_s` = `t_start` to
`detected_at`; medians and ranges are over HIT rows only.

## Attack scenarios

| Scenario | Tuned hit % | Tuned latency median (range), s | Launcher hit % | Launcher latency median (range), s |
|---|---:|---|---:|---|
| `naive` | 100 % | 1.015 (1.006–1.022) | 100 % | 1.021 (1.012–1.028) |
| `slow_250ms` | 100 % | 1.014 (1.005–1.023) | 100 % | 2.026 (2.011–2.035) |
| `slow_500ms` | 100 % | 2.017 (2.007–2.020) | 100 % | 3.025 (3.010–3.029) |
| `slow_1000ms` | **0 %** | – | 100 % | 5.021 (5.019–5.024) |
| `few_files` | 100 % | 1.015 (1.000–1.026) | **0 %** | – |
| `no_rename` | 100 % | 1.019 (1.012–1.034) | 100 % | 1.030 (1.015–1.041) |
| `mixed_types` | 100 % | 1.024 (1.002–1.031) | 100 % | 1.022 (1.001–1.031) |
| `with_noise` | 100 % | 1.074 (1.015–1.091) | 100 % | 1.058 (1.014–1.084) |
| `bcopy_gap0` | 100 % | 0.697 (0.689–0.782) | 100 % | 0.705 (0.697–0.779) |
| `bcopy_gap2` | 100 % | 1.023 (0.436–1.028) | 100 % | 1.020 (0.427–1.032) |
| `bcopy_gap5` | 100 % | 1.018 (1.004–1.034) | 100 % | 1.013 (1.007–1.030) |
| `bcopy_gap12` | 100 % | 1.021 (1.000–1.029) | 100 % | 1.026 (1.015–1.036) |
| `bcopy_long_gap0` | 100 % | 0.703 (0.677–0.760) | 100 % | 0.704 (0.689–0.768) |
| `bcopy_long_gap5` | 100 % | 1.021 (1.011–1.028) | 100 % | 1.022 (1.010–1.029) |
| **TOTAL** | **92.9 %** (130/140) | | **92.9 %** (130/140) | |

## Control scenarios

| Scenario | Tuned false alarms | Launcher false alarms |
|---|---:|---:|
| `idle` | 0/10 (0.0 %) | 0/10 (0.0 %) |
| `normal_only` | 0/10 (0.0 %) | 0/10 (0.0 %) |
| `compressed_bulk` | **10/10 (100.0 %)** | **10/10 (100.0 %)** |
| `copy_jpg` | **10/10 (100.0 %)** | **10/10 (100.0 %)** |
| `copy_mixed` | 0/10 (0.0 %) | 0/10 (0.0 %) |
| `benign_heavy_only` | 0/10 (0.0 %) | 0/10 (0.0 %) |
| **TOTAL** | **33.3 %** (20/60) | **33.3 %** (20/60) |

## Change vs the November baseline

| Metric | Nov baseline (tuned / launcher) | Current build (tuned / launcher) |
|---|---|---|
| Attack hit rate | 72.9 % / 65.0 % | **92.9 % / 92.9 %** |
| Control false-alarm rate | 33.3 % / 33.3 % | 33.3 % / 33.3 % |
| Missed scenarios | tuned: slow_1000ms, mixed_types, with_noise, bcopy_gap0 (8/10); launcher: few_files (2/10), mixed_types, with_noise, bcopy_gap0, bcopy_gap2 (9/10) | tuned: slow_1000ms (10/10); launcher: few_files (10/10) |

## Findings

- **The two configs fail on different scenarios and are complementary.**
  Tuned misses only `slow_1000ms`; launcher misses only `few_files`.
  Their union is 140/140 (100 %).
- **Rename-burst (added 6 Dec) is the dominant channel** for
  `mixed_types`, `with_noise`, and most `bcopy_*` rows, which is why those
  now hit. It also imposes a ~1 s latency floor on fast attacks.
- **`bcopy_gap0` improved sharply** (tuned 20 % → 100 %, launcher 0 % → 100 %)
  and latency fell from 3.28 s / 13.67 s to ~0.70 s.
- **Launcher latency rose** about 1–2 s per scenario versus November
  (e.g. `naive` 0.388 → 1.021 s; `slow_1000ms` 3.242 → 5.021 s).
- **False positives are unchanged and workload-specific**: only
  `compressed_bulk` and `copy_jpg` false-alarm, both at 100 %, in both
  configs. `idle`, `normal_only`, `benign_heavy_only`, `copy_mixed` remain 0 %.
- **No HARNESS_ERROR rows** in either 200-row file.
