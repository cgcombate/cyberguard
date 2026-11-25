#!/usr/bin/env python3
"""Summarize the grace-mode screening (baseline vs +hi vs +hg).

Data sources (19 CSVs, nothing else is used as measurement data):

  Baseline, flag off, N=10 (the same 10 final CSVs as
  tools/summarize_detection_n10.py)
    results/n10/detection_smoke_20261109_094105.csv
    results/n10/detection_smoke_20261109_100550.csv
    results/n10/detection_smoke_20261109_103710.csv
    results/n10/detection_smoke_20261109_105511.csv
    results/n10/detection_smoke_20261111_105944.csv
    results/n10/detection_smoke_20261111_110431.csv
    results/n10_bcopy/detection_smoke_20261116_173039.csv
    results/n10_bcopy/detection_smoke_20261116_183120.csv
    results/n10_bcopy/detection_smoke_20261116_192734.csv
    results/n10_bcopy/detection_smoke_20261116_194412.csv

  Flag on, +hi, N=10, config_label ends with " +hi"
    results/detection_smoke_20261122_164517.csv  (tuned; HARNESS_ERROR rows excluded)
    results/detection_smoke_20261122_175528.csv  (tuned copy_jpg/copy_mixed re-run)
    results/detection_smoke_20261122_175759.csv  (launcher)

  Flag on, +hg, N=10, config_label ends with " +hg"
    results/detection_smoke_20261124_204719.csv  (B1 tuned attacks)
    results/detection_smoke_20261124_214555.csv  (B2 tuned controls)
    results/detection_smoke_20261124_223507.csv  (B3 launcher attacks)
    results/detection_smoke_20261124_234241.csv  (B4 launcher controls)

  Drift check, flag off, N=5
    results/detection_smoke_20261124_204036.csv  (tuned)
    results/detection_smoke_20261124_204253.csv  (launcher)

Writes results/grace_mode_summary.md and prints the same text.

MISS means no alert within 15 s after the attack ends. Medians are over HIT
rows for attacks and over FALSE_ALARM rows for controls.

The tool re-checks the recorded anchors before writing anything; on any
mismatch it prints the mismatch and exits non-zero without writing the file.

Run from anywhere with:

    .\\.venv\\Scripts\\python.exe tools\\summarize_grace_mode.py
"""

from __future__ import annotations

import csv
import hashlib
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Callable, Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
OUT_MD = RESULTS / "grace_mode_summary.md"

TUNED = "tuned 2s/10"
LAUNCHER = "launcher defaults"
CONFIGS = (TUNED, LAUNCHER)
HI_SUFFIX = " +hi"
HG_SUFFIX = " +hg"

ATTACK_SCENARIOS = (
    "naive",
    "slow_250ms",
    "slow_500ms",
    "slow_1000ms",
    "no_rename",
    "few_files",
    "mixed_types",
    "with_noise",
    "bcopy_gap0",
    "bcopy_gap2",
    "bcopy_gap5",
    "bcopy_gap12",
    "bcopy_long_gap0",
    "bcopy_long_gap5",
)

CONTROL_SCENARIOS = (
    "idle",
    "normal_only",
    "benign_heavy_only",
    "compressed_bulk",
    "copy_jpg",
    "copy_mixed",
)

BASELINE_SOURCES = (
    RESULTS / "n10" / "detection_smoke_20261109_094105.csv",
    RESULTS / "n10" / "detection_smoke_20261109_100550.csv",
    RESULTS / "n10" / "detection_smoke_20261109_103710.csv",
    RESULTS / "n10" / "detection_smoke_20261109_105511.csv",
    RESULTS / "n10" / "detection_smoke_20261111_105944.csv",
    RESULTS / "n10" / "detection_smoke_20261111_110431.csv",
    RESULTS / "n10_bcopy" / "detection_smoke_20261116_173039.csv",
    RESULTS / "n10_bcopy" / "detection_smoke_20261116_183120.csv",
    RESULTS / "n10_bcopy" / "detection_smoke_20261116_192734.csv",
    RESULTS / "n10_bcopy" / "detection_smoke_20261116_194412.csv",
)

TUNED_MAIN = RESULTS / "detection_smoke_20261122_164517.csv"
TUNED_COPY = RESULTS / "detection_smoke_20261122_175528.csv"
LAUNCHER_MAIN = RESULTS / "detection_smoke_20261122_175759.csv"
HI_SOURCES = (TUNED_MAIN, TUNED_COPY, LAUNCHER_MAIN)

HG_TUNED_ATTACKS = RESULTS / "detection_smoke_20261124_204719.csv"
HG_TUNED_CONTROLS = RESULTS / "detection_smoke_20261124_214555.csv"
HG_LAUNCHER_ATTACKS = RESULTS / "detection_smoke_20261124_223507.csv"
HG_LAUNCHER_CONTROLS = RESULTS / "detection_smoke_20261124_234241.csv"
HG_SOURCES = (
    HG_TUNED_ATTACKS,
    HG_TUNED_CONTROLS,
    HG_LAUNCHER_ATTACKS,
    HG_LAUNCHER_CONTROLS,
)

DRIFT_TUNED = RESULTS / "detection_smoke_20261124_204036.csv"
DRIFT_LAUNCHER = RESULTS / "detection_smoke_20261124_204253.csv"
DRIFT_SOURCES = (DRIFT_TUNED, DRIFT_LAUNCHER)

ALLOWED_OUTCOMES = {"HIT", "MISS", "FALSE_ALARM", "CORRECT_NONE", "HARNESS_ERROR"}

RUN_GIT_HASH = "8673918"
EXPECTED_HASHES = {
    "file_monitor.py": "de0d3f287e6b",
    "measure_detection.py": "60523638b781",
}

# +hg HIT anchors that this summary must reproduce exactly.
HG_ANCHORS: dict[tuple[str, str], int] = {
    (TUNED, "naive"): 10,
    (TUNED, "slow_500ms"): 0,
    (TUNED, "slow_1000ms"): 0,
    (TUNED, "few_files"): 0,
    (TUNED, "mixed_types"): 10,
    (TUNED, "with_noise"): 10,
    (TUNED, "bcopy_gap0"): 10,
    (LAUNCHER, "naive"): 10,
    (LAUNCHER, "slow_500ms"): 10,
    (LAUNCHER, "slow_1000ms"): 10,
    (LAUNCHER, "few_files"): 0,
    (LAUNCHER, "mixed_types"): 10,
    (LAUNCHER, "bcopy_gap0"): 10,
}

# Scenarios that the +hi screening never measured (both configs).
HI_MISSING = {
    "slow_500ms",
    "no_rename",
    "few_files",
    "bcopy_long_gap0",
    "bcopy_long_gap5",
}

# Drift CSVs: (scenario, kind, expected count at N=5).
DRIFT_ANCHORS = {
    DRIFT_TUNED: (TUNED, (("naive", "hits", 5),
                          ("compressed_bulk", "fa", 5),
                          ("copy_jpg", "fa", 5))),
    DRIFT_LAUNCHER: (LAUNCHER, (("naive", "hits", 5),
                                ("compressed_bulk", "fa", 5),
                                ("copy_jpg", "fa", 5))),
}

EXPECTED_HARNESS_ERRORS = 20


@dataclass(frozen=True)
class GroupStats:
    n: int
    hits: int
    misses: int
    false_alarms: int
    correct_none: int
    latencies: list[Decimal]
    hit_files: list[Decimal]
    false_alarm_files: list[Decimal]


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def sha256_prefix(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


def dec_values(rows: Iterable[dict[str, str]], column: str) -> list[Decimal]:
    values: list[Decimal] = []
    for row in rows:
        raw = (row.get(column) or "").strip()
        if raw:
            values.append(Decimal(raw))
    return values


def median(values: Sequence[Decimal]) -> Decimal:
    ordered = sorted(values)
    count = len(ordered)
    if count == 0:
        raise ValueError("median of an empty sequence")
    middle = count // 2
    if count % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / Decimal(2)


def fmt_s(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.001'), rounding=ROUND_HALF_UP):.3f}"


def fmt_files(values: Sequence[Decimal]) -> str:
    if not values:
        return "-"
    value = median(values)
    if value == value.to_integral():
        return str(int(value))
    return f"{value:.1f}"


def fmt_attack_cell(group: GroupStats) -> str:
    if not group.hits:
        return f"{group.hits}/{group.n} (-)"
    return (
        f"{group.hits}/{group.n} "
        f"({fmt_s(median(group.latencies))} s, {fmt_files(group.hit_files)} files)"
    )


def fmt_control_cell(group: GroupStats) -> str:
    if not group.false_alarms:
        return f"{group.false_alarms}/{group.n} FA (-)"
    return (
        f"{group.false_alarms}/{group.n} FA "
        f"({fmt_files(group.false_alarm_files)} files)"
    )


def ratio(part: GroupStats, base: GroupStats, attribute: str) -> str:
    part_values = part.latencies if attribute == "lat" else part.hit_files
    base_values = base.latencies if attribute == "lat" else base.hit_files
    if not part_values or not base_values:
        return "n/a"
    value = median(part_values) / median(base_values)
    return f"{float(value):.2f}"


def md_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("|" + "|".join("---" for _ in headers) + "|")
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return lines


def build_stats(rows: Sequence[dict[str, str]]) -> GroupStats:
    for row in rows:
        if row.get("outcome") not in ALLOWED_OUTCOMES:
            raise SystemExit(f"unexpected outcome {row.get('outcome')!r}")
    valid = [row for row in rows if row.get("outcome") != "HARNESS_ERROR"]
    outcomes = Counter(row["outcome"] for row in valid)
    hits = [row for row in valid if row["outcome"] == "HIT"]
    false_alarms = [row for row in valid if row["outcome"] == "FALSE_ALARM"]
    latencies = dec_values(hits, "latency_s")
    hit_files = dec_values(hits, "files_affected_at_detection")
    false_alarm_files = dec_values(false_alarms, "files_affected_at_detection")
    if len(latencies) != len(hits):
        raise SystemExit("a HIT row has a blank latency_s")
    if len(hit_files) != len(hits):
        raise SystemExit("a HIT row has a blank files_affected_at_detection")
    if len(false_alarm_files) != len(false_alarms):
        raise SystemExit("a FALSE_ALARM row has a blank files_affected_at_detection")
    return GroupStats(
        n=len(valid),
        hits=outcomes["HIT"],
        misses=outcomes["MISS"],
        false_alarms=outcomes["FALSE_ALARM"],
        correct_none=outcomes["CORRECT_NONE"],
        latencies=latencies,
        hit_files=hit_files,
        false_alarm_files=false_alarm_files,
    )


def index_groups(
    paths: Sequence[Path], config_for: Callable[[str], str]
) -> tuple[dict[tuple[str, str], list[dict[str, str]]], dict[tuple[str, str], Path]]:
    groups: dict[tuple[str, str], list[dict[str, str]]] = {}
    source: dict[tuple[str, str], Path] = {}
    for path in paths:
        if not path.exists():
            raise SystemExit(f"missing CSV: {path}")
        for row in read_rows(path):
            if row["outcome"] == "HARNESS_ERROR":
                continue
            config = config_for(row["config_label"])
            key = (config, row["scenario"])
            if key in source and source[key] != path:
                raise SystemExit(
                    f"duplicate scenario/config {key!r} in "
                    f"{source[key].name} and {path.name}"
                )
            groups.setdefault(key, []).append(row)
            source[key] = path
    return groups, source


def index_one(
    path: Path, config_for: Callable[[str], str]
) -> dict[tuple[str, str], list[dict[str, str]]]:
    groups: dict[tuple[str, str], list[dict[str, str]]] = {}
    for row in read_rows(path):
        if row["outcome"] == "HARNESS_ERROR":
            continue
        key = (config_for(row["config_label"]), row["scenario"])
        groups.setdefault(key, []).append(row)
    return groups


def baseline_config(label: str) -> str:
    if label not in CONFIGS:
        raise SystemExit(f"flag-off row has unexpected config_label {label!r}")
    return label


def hi_config(label: str) -> str:
    if not label.endswith(HI_SUFFIX):
        raise SystemExit(f"+hi row has unexpected config_label {label!r}")
    return label[: -len(HI_SUFFIX)]


def hg_config(label: str) -> str:
    if not label.endswith(HG_SUFFIX):
        raise SystemExit(f"+hg row has unexpected config_label {label!r}")
    return label[: -len(HG_SUFFIX)]


def drift_verdict(baseline: GroupStats, observed: GroupStats, n: int,
                  is_control: bool) -> str:
    base_count = baseline.false_alarms if is_control else baseline.hits
    obs_count = observed.false_alarms if is_control else observed.hits
    unit = "FA" if is_control else "hits"
    expected = base_count * n / 10
    delta = abs(obs_count - expected)
    threshold = 3 * n / 10
    if delta < threshold:
        return f"within tolerance (delta {delta:.1f} < {threshold:.1f} {unit})"
    return f"DRIFT (delta {delta:.1f} >= {threshold:.1f} {unit})"


def main() -> int:
    for name, expected in EXPECTED_HASHES.items():
        got = sha256_prefix(ROOT / name)
        if got != expected:
            raise SystemExit(
                f"sha256 prefix mismatch for {name}: expected {expected}, got {got}"
            )

    baseline_groups, baseline_source = index_groups(
        BASELINE_SOURCES, baseline_config
    )
    hi_groups, hi_source = index_groups(HI_SOURCES, hi_config)
    hg_groups, hg_source = index_groups(HG_SOURCES, hg_config)

    # The first tuned +hi pass could not run the two copy controls; their valid
    # rows come from the dedicated re-run. Report the excluded harness errors.
    harness_errors = sum(
        1 for row in read_rows(TUNED_MAIN) if row.get("outcome") == "HARNESS_ERROR"
    )
    if harness_errors != EXPECTED_HARNESS_ERRORS:
        raise SystemExit(
            f"expected {EXPECTED_HARNESS_ERRORS} HARNESS_ERROR rows in "
            f"{TUNED_MAIN.name}, found {harness_errors}"
        )
    for scenario in ("copy_jpg", "copy_mixed"):
        if hi_source[(TUNED, scenario)] != TUNED_COPY:
            raise SystemExit(
                f"tuned +hi {scenario} must come from {TUNED_COPY.name}"
            )

    scenarios = ATTACK_SCENARIOS + CONTROL_SCENARIOS
    baseline_stats = {key: build_stats(rows) for key, rows in baseline_groups.items()}
    hi_stats = {key: build_stats(rows) for key, rows in hi_groups.items()}
    hg_stats = {key: build_stats(rows) for key, rows in hg_groups.items()}

    mismatches: list[str] = []
    for config in CONFIGS:
        for scenario in scenarios:
            base_key = (config, scenario)
            if base_key not in baseline_stats:
                mismatches.append(f"missing baseline group {base_key!r}")
            elif baseline_stats[base_key].n != 10:
                mismatches.append(
                    f"baseline group {base_key!r} has "
                    f"{baseline_stats[base_key].n} valid runs, expected 10"
                )
            if base_key not in hg_stats:
                mismatches.append(f"missing +hg group {base_key!r}")
            elif hg_stats[base_key].n != 10:
                mismatches.append(
                    f"+hg group {base_key!r} has "
                    f"{hg_stats[base_key].n} valid runs, expected 10"
                )
            if scenario in HI_MISSING:
                if base_key in hi_stats:
                    mismatches.append(
                        f"+hi group {base_key!r} unexpectedly present"
                    )
            elif base_key not in hi_stats:
                mismatches.append(f"missing +hi group {base_key!r}")
            elif hi_stats[base_key].n != 10:
                mismatches.append(
                    f"+hi group {base_key!r} has "
                    f"{hi_stats[base_key].n} valid runs, expected 10"
                )

    for key, expected_hits in HG_ANCHORS.items():
        if key not in hg_stats:
            mismatches.append(f"missing +hg anchor group {key!r}")
        elif hg_stats[key].hits != expected_hits:
            mismatches.append(
                f"+hg anchor {key[0]} / {key[1]}: expected "
                f"{expected_hits} hits, got {hg_stats[key].hits}"
            )

    for scenario in CONTROL_SCENARIOS:
        for config in CONFIGS:
            key = (config, scenario)
            if key in hg_stats and hg_stats[key].false_alarms != 0:
                mismatches.append(
                    f"+hg control {config} / {scenario}: expected 0 false "
                    f"alarms, got {hg_stats[key].false_alarms}"
                )

    drift_by_source = {path: index_one(path, baseline_config)
                       for path in DRIFT_SOURCES}
    for path, (expected_config, anchors) in DRIFT_ANCHORS.items():
        groups = drift_by_source[path]
        if set(groups) != {(expected_config, scenario) for scenario, _, _ in anchors}:
            mismatches.append(f"unexpected drift groups in {path.name}")
            continue
        for scenario, kind, expected in anchors:
            group = build_stats(groups[(expected_config, scenario)])
            got = group.false_alarms if kind == "fa" else group.hits
            if (got, group.n) != (expected, 5):
                mismatches.append(
                    f"drift {path.name} / {scenario}: expected {expected}/5 "
                    f"{kind}, got {got}/{group.n}"
                )

    if mismatches:
        print("ANCHOR CHECK FAILED - summary not written")
        for line in mismatches:
            print(f"  {line}")
        return 1

    # Pass criteria.
    control_failures = [
        f"{config} / {scenario} {hg_stats[(config, scenario)].false_alarms}/10"
        for config in CONFIGS
        for scenario in CONTROL_SCENARIOS
        if hg_stats[(config, scenario)].false_alarms != 0
        or hg_stats[(config, scenario)].n != 10
    ]
    losses = [
        f"{config} / {scenario} {baseline_stats[(config, scenario)].hits}/10 -> "
        f"{hg_stats[(config, scenario)].hits}/10"
        for config in CONFIGS
        for scenario in ATTACK_SCENARIOS
        if baseline_stats[(config, scenario)].hits
        - hg_stats[(config, scenario)].hits >= 2
    ]
    required = (
        "no_rename", "mixed_types", "with_noise",
        "bcopy_gap0", "bcopy_gap2", "bcopy_gap5", "bcopy_gap12",
        "bcopy_long_gap0", "bcopy_long_gap5",
    )
    required_failures = [
        f"{config} / {scenario} {hg_stats[(config, scenario)].hits}/10"
        for config in CONFIGS
        for scenario in required
        if hg_stats[(config, scenario)].hits != 10
        or hg_stats[(config, scenario)].n != 10
    ]
    verdict_a = "PASS" if not control_failures else "FAIL"
    verdict_b = "PASS" if not losses else "FAIL"
    verdict_c = "PASS" if not required_failures else "FAIL"

    lines: list[str] = []
    lines.append("# Grace-mode screening summary (baseline vs +hi vs +hg)")
    lines.append("")
    lines.append(
        "Generated by `tools/summarize_grace_mode.py` from the 19 screening "
        "CSVs only. `+hi` cells come from the earlier evidence-mode screening; "
        "`+hg` cells are the `high_entropy_grace` mode (grace 2.0 s)."
    )
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    lines.append(
        "- Machine: AMD Ryzen 5 4600G (12 logical cores), 15.37 GB RAM, "
        "Python 3.11.9, Windows 10.0.26200."
    )
    lines.append(
        f"- Build: git `{RUN_GIT_HASH}`; "
        f"`sha256(file_monitor.py)[:12]` = "
        f"`{sha256_prefix(ROOT / 'file_monitor.py')}`, "
        f"`sha256(measure_detection.py)[:12]` = "
        f"`{sha256_prefix(ROOT / 'measure_detection.py')}`."
    )
    lines.append(
        "- The screening runs took about 3 h 55 min on 2026-11-24 (N=10, "
        "B1-B4), preceded by the N=5 drift runs of Phase A."
    )
    lines.append(
        "- Games, browsers and Discord were running during the runs "
        "(Mir4S, Mir4G, Brave, Chrome, Discord, VS Code); no application was "
        "closed for the runs."
    )
    lines.append(
        "- Copy-control payload folders: `D:\\cg_payload\\jpg` and "
        "`D:\\cg_payload\\mixed`, both outside the repository."
    )
    lines.append(
        "- `CG_EVIDENCE_MODE` was never set; the grace flag was passed only as "
        "`--evidence-mode high_entropy_grace`. `--keep-temp` was never used."
    )
    lines.append("")
    lines.append("## Verdicts")
    lines.append("")
    lines.append(
        f"- **Criterion (a), all six controls 0/10 false alarms under +hg in "
        f"both configs: {verdict_a}.**"
        + ("" if not control_failures else " Failures: " + "; ".join(control_failures) + ".")
    )
    lines.append(
        f"- **Criterion (b), no attack loses 2 or more hits vs baseline: "
        f"{verdict_b}.**"
        + ("" if not losses else " Failures: " + "; ".join(losses) + ".")
    )
    lines.append(
        f"- **Criterion (c), `no_rename`, `mixed_types`, `with_noise` and all "
        f"six `bcopy_*` scenarios at 10/10 under +hg: {verdict_c}.**"
        + ("" if not required_failures else " Failures: " + "; ".join(required_failures) + ".")
    )
    lines.append("")
    lines.append(
        "**MISS definition:** no alert within 15 s after the attack ends (the "
        "harness `--timeout` default). `latency_s` is `t_start` to "
        "`detected_at`. Attack cells show `hits/N (median latency, median "
        "files_affected_at_detection over HITs)`; control cells show `false "
        "alarms/N (median files_affected_at_detection over false alarms)`. `-` "
        "means no HIT (attack) or no false alarm (control); `n/a` means the "
        "+hi screening never measured that cell."
    )
    lines.append("")
    lines.append(
        f"The first tuned +hi pass `{TUNED_MAIN.name}` contains "
        f"{harness_errors} `HARNESS_ERROR` rows (`copy_jpg`/`copy_mixed`, "
        f"payload directory not supplied). Those rows are excluded; the two "
        f"controls are taken from `{TUNED_COPY.name}`. All other groups have "
        "N=10 valid runs."
    )
    lines.append("")
    lines.append(
        "The +hi screening did not include `slow_500ms`, `no_rename`, "
        "`few_files`, `bcopy_long_gap0` or `bcopy_long_gap5`, so those +hi "
        "cells are `n/a`."
    )
    lines.append("")

    lines.append("## Attack scenarios")
    lines.append("")
    attack_rows: list[list[str]] = []
    for scenario in ATTACK_SCENARIOS:
        for config in CONFIGS:
            key = (config, scenario)
            base_cell = fmt_attack_cell(baseline_stats[key])
            hi_cell = "n/a" if scenario in HI_MISSING else fmt_attack_cell(hi_stats[key])
            hg_cell = fmt_attack_cell(hg_stats[key])
            attack_rows.append(
                [
                    f"`{scenario}`",
                    config,
                    base_cell,
                    hi_cell,
                    hg_cell,
                    ratio(hg_stats[key], baseline_stats[key], "lat"),
                    ratio(hg_stats[key], baseline_stats[key], "files"),
                ]
            )
    lines.extend(
        md_table(
            [
                "Scenario", "Config", "Baseline", "+hi", "+hg",
                "+hg/base latency", "+hg/base files",
            ],
            attack_rows,
        )
    )
    lines.append("")

    lines.append("## Control scenarios")
    lines.append("")
    control_rows: list[list[str]] = []
    for scenario in CONTROL_SCENARIOS:
        for config in CONFIGS:
            key = (config, scenario)
            control_rows.append(
                [
                    f"`{scenario}`",
                    config,
                    fmt_control_cell(baseline_stats[key]),
                    fmt_control_cell(hi_stats[key]),
                    fmt_control_cell(hg_stats[key]),
                ]
            )
    lines.extend(
        md_table(
            ["Scenario", "Config", "Baseline", "+hi", "+hg"],
            control_rows,
        )
    )
    lines.append("")

    lines.append("## Provenance")
    lines.append("")
    provenance_rows: list[list[str]] = []
    for scenario in scenarios:
        for config in CONFIGS:
            key = (config, scenario)
            hi_cell = (
                "n/a (not measured)"
                if scenario in HI_MISSING
                else f"`{rel(hi_source[key])}`"
            )
            provenance_rows.append(
                [
                    f"`{scenario}`",
                    config,
                    f"`{rel(baseline_source[key])}`",
                    hi_cell,
                    f"`{rel(hg_source[key])}`",
                ]
            )
    lines.extend(
        md_table(
            ["Scenario", "Config", "Baseline CSV", "+hi CSV", "+hg CSV"],
            provenance_rows,
        )
    )
    lines.append("")

    lines.append("## Source CSVs")
    lines.append("")
    source_rows: list[list[str]] = []
    for path in BASELINE_SOURCES + HI_SOURCES + HG_SOURCES + DRIFT_SOURCES:
        rows = read_rows(path)
        configs = sorted({row["config_label"] for row in rows})
        scenarios_here = sorted({row["scenario"] for row in rows})
        errors = sum(1 for row in rows if row.get("outcome") == "HARNESS_ERROR")
        source_rows.append(
            [
                f"`{rel(path)}`",
                ", ".join(configs),
                ", ".join(scenarios_here),
                str(len(rows)),
                str(errors),
            ]
        )
    lines.extend(
        md_table(
            ["CSV", "Config label", "Scenarios", "Rows", "HARNESS_ERROR"],
            source_rows,
        )
    )
    lines.append("")

    lines.append("## Drift check (Phase A, flag off, N=5 vs N=10 baseline)")
    lines.append("")
    lines.append(
        "Rule: for a 0/10 or 10/10 baseline, a difference of 3 hits-equivalent "
        "(3 hits per 10 runs, scaled to the run count) is drift."
    )
    lines.append("")
    drift_rows: list[list[str]] = []
    for path in DRIFT_SOURCES:
        for key in sorted(drift_by_source[path]):
            config, scenario = key
            is_control = scenario in CONTROL_SCENARIOS
            observed = build_stats(drift_by_source[path][key])
            baseline = baseline_stats[(config, scenario)]
            base_count = (
                baseline.false_alarms if is_control else baseline.hits
            )
            obs_count = observed.false_alarms if is_control else observed.hits
            unit = "FA" if is_control else "hits"
            drift_rows.append(
                [
                    f"`{scenario}`",
                    config,
                    f"{base_count}/10 {unit}",
                    f"{obs_count}/{observed.n} {unit}",
                    f"`{rel(path)}`",
                    drift_verdict(baseline, observed, observed.n, is_control),
                ]
            )
    lines.extend(
        md_table(
            ["Scenario", "Config", "Baseline", "Drift re-run", "CSV", "Verdict"],
            drift_rows,
        )
    )
    lines.append("")
    lines.append(
        "Every Phase A cell matched its baseline at N=10 scale, so no drift was "
        "detected and Phase B proceeded."
    )
    lines.append("")

    text = "\n".join(lines)
    print(text)
    OUT_MD.write_text(text + "\n", encoding="utf-8")
    print(f"\nWrote {rel(OUT_MD)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
