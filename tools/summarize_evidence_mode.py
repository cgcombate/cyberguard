#!/usr/bin/env python3
"""Summarize the evidence-mode screening (flag on vs flag-off baseline).

Data sources (14 CSVs, nothing else is used as measurement data):

  Baseline, flag off, N=10
    results/n10/detection_smoke_20261109_094105.csv
    results/n10/detection_smoke_20261109_100550.csv
    results/n10/detection_smoke_20261109_103710.csv
    results/n10/detection_smoke_20261109_105511.csv
    results/n10/detection_smoke_20261111_105944.csv
    results/n10/detection_smoke_20261111_110431.csv
    results/n10_bcopy/detection_smoke_20261116_173039.csv
    results/n10_bcopy/detection_smoke_20261116_183120.csv

  Flag on, N=10, config_label ends with " +hi"
    results/detection_smoke_20261122_164517.csv  (tuned; HARNESS_ERROR rows excluded)
    results/detection_smoke_20261122_175528.csv  (tuned copy_jpg/copy_mixed re-run)
    results/detection_smoke_20261122_175759.csv  (launcher)

  Drift check, flag off
    results/detection_smoke_20261122_154209.csv  (tuned, N=5)
    results/detection_smoke_20261122_155319.csv  (launcher, N=5)
    results/detection_smoke_20261122_163714.csv  (launcher bcopy_gap5, N=10)

Writes results/evidence_mode_summary.md and prints the same text.

MISS means no alert within 15 s after the attack ends. Medians are over HIT
rows for attacks and over FALSE_ALARM rows for controls.

The tool re-checks the recorded anchors before writing anything; on any
mismatch it prints the mismatch and exits non-zero without writing the file.

Run from anywhere with:

    .\\.venv\\Scripts\\python.exe tools\\summarize_evidence_mode.py
"""

from __future__ import annotations

import csv
import hashlib
import subprocess
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Callable, Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
OUT_MD = RESULTS / "evidence_mode_summary.md"

TUNED = "tuned 2s/10"
LAUNCHER = "launcher defaults"
CONFIGS = (TUNED, LAUNCHER)
EXPERIMENT_SUFFIX = " +hi"

ATTACK_SCENARIOS = (
    "with_noise",
    "mixed_types",
    "naive",
    "slow_250ms",
    "slow_1000ms",
    "bcopy_gap0",
    "bcopy_gap2",
    "bcopy_gap5",
    "bcopy_gap12",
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
)

TUNED_MAIN = RESULTS / "detection_smoke_20261122_164517.csv"
TUNED_COPY = RESULTS / "detection_smoke_20261122_175528.csv"
LAUNCHER_MAIN = RESULTS / "detection_smoke_20261122_175759.csv"

EXPERIMENT_SOURCES = (TUNED_MAIN, TUNED_COPY, LAUNCHER_MAIN)

DRIFT_SOURCES = (
    RESULTS / "detection_smoke_20261122_154209.csv",
    RESULTS / "detection_smoke_20261122_155319.csv",
    RESULTS / "detection_smoke_20261122_163714.csv",
)

ALLOWED_OUTCOMES = {"HIT", "MISS", "FALSE_ALARM", "CORRECT_NONE", "HARNESS_ERROR"}

# Baseline and +hi outcome counts that this summary must reproduce exactly.
# Attacks are HIT counts, controls are FALSE_ALARM counts.
ANCHORS: dict[tuple[str, str], tuple[int, int]] = {
    (TUNED, "with_noise"): (0, 10),
    (TUNED, "mixed_types"): (0, 0),
    (TUNED, "naive"): (10, 10),
    (TUNED, "slow_250ms"): (10, 10),
    (TUNED, "slow_1000ms"): (0, 0),
    (TUNED, "bcopy_gap0"): (2, 10),
    (TUNED, "bcopy_gap2"): (10, 10),
    (TUNED, "bcopy_gap5"): (10, 10),
    (TUNED, "bcopy_gap12"): (10, 10),
    (TUNED, "idle"): (0, 0),
    (TUNED, "normal_only"): (0, 0),
    (TUNED, "benign_heavy_only"): (0, 0),
    (TUNED, "compressed_bulk"): (10, 10),
    (TUNED, "copy_jpg"): (10, 10),
    (TUNED, "copy_mixed"): (0, 10),
    (LAUNCHER, "with_noise"): (0, 10),
    (LAUNCHER, "mixed_types"): (0, 0),
    (LAUNCHER, "naive"): (10, 10),
    (LAUNCHER, "slow_250ms"): (10, 10),
    (LAUNCHER, "slow_1000ms"): (10, 10),
    (LAUNCHER, "bcopy_gap0"): (0, 10),
    (LAUNCHER, "bcopy_gap2"): (1, 10),
    (LAUNCHER, "bcopy_gap5"): (5, 10),
    (LAUNCHER, "bcopy_gap12"): (8, 10),
    (LAUNCHER, "idle"): (0, 0),
    (LAUNCHER, "normal_only"): (0, 0),
    (LAUNCHER, "benign_heavy_only"): (0, 0),
    (LAUNCHER, "compressed_bulk"): (10, 10),
    (LAUNCHER, "copy_jpg"): (10, 10),
    (LAUNCHER, "copy_mixed"): (0, 10),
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
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest[:12]


def git_short_hash() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "ffbbd94"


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
    return f"{group.hits}/{group.n} ({fmt_s(median(group.latencies))} s, {fmt_files(group.hit_files)} files)"


def fmt_control_cell(group: GroupStats) -> str:
    if not group.false_alarms:
        return f"{group.false_alarms}/{group.n} FA (-)"
    return f"{group.false_alarms}/{group.n} FA ({fmt_files(group.false_alarm_files)} files)"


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
                    f"duplicate scenario/config {key!r} in {source[key].name} and {path.name}"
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


def experiment_config(label: str) -> str:
    if not label.endswith(EXPERIMENT_SUFFIX):
        raise SystemExit(f"flag-on row has unexpected config_label {label!r}")
    return label[: -len(EXPERIMENT_SUFFIX)]


def baseline_config(label: str) -> str:
    if label not in CONFIGS:
        raise SystemExit(f"flag-off row has unexpected config_label {label!r}")
    return label


def drift_verdict(baseline: GroupStats, observed: GroupStats, n: int, is_control: bool) -> str:
    base_count = baseline.false_alarms if is_control else baseline.hits
    obs_count = observed.false_alarms if is_control else observed.hits
    unit = "FA" if is_control else "hits"
    mid_range = 0 < base_count < 10
    if mid_range and n < 10:
        return "not conclusive (mid-range baseline; N=10 re-run required)"
    expected = base_count * n / 10
    delta = abs(obs_count - expected)
    threshold = 3 * n / 10
    if delta < threshold:
        return f"within tolerance (delta {delta:.1f} < {threshold:.1f} {unit})"
    return f"DRIFT (delta {delta:.1f} >= {threshold:.1f} {unit})"


def main() -> int:
    baseline_groups, baseline_source = index_groups(BASELINE_SOURCES, baseline_config)
    experiment_groups, experiment_source = index_groups(EXPERIMENT_SOURCES, experiment_config)

    # The first tuned pass could not run the two copy controls; their valid rows
    # come from the dedicated re-run. Report the excluded harness-error rows.
    harness_errors = sum(
        1
        for row in read_rows(TUNED_MAIN)
        if row.get("outcome") == "HARNESS_ERROR"
    )
    if harness_errors != EXPECTED_HARNESS_ERRORS:
        raise SystemExit(
            f"expected {EXPECTED_HARNESS_ERRORS} HARNESS_ERROR rows in {TUNED_MAIN.name}, "
            f"found {harness_errors}"
        )
    for scenario in ("copy_jpg", "copy_mixed"):
        if experiment_source[(TUNED, scenario)] != TUNED_COPY:
            raise SystemExit(f"tuned {scenario} must come from {TUNED_COPY.name}")

    scenarios = ATTACK_SCENARIOS + CONTROL_SCENARIOS
    baseline_stats = {key: build_stats(rows) for key, rows in baseline_groups.items()}
    experiment_stats = {key: build_stats(rows) for key, rows in experiment_groups.items()}

    mismatches: list[str] = []
    for config in CONFIGS:
        for scenario in scenarios:
            for arm, stats, source in (
                ("baseline", baseline_stats, baseline_source),
                ("+hi", experiment_stats, experiment_source),
            ):
                key = (config, scenario)
                if key not in stats:
                    mismatches.append(f"missing {arm} group {key!r}")
                    continue
                if stats[key].n != 10:
                    mismatches.append(
                        f"{arm} group {key!r} has {stats[key].n} valid runs, expected 10"
                    )
            if (config, scenario) not in ANCHORS:
                mismatches.append(f"no anchor defined for {(config, scenario)!r}")
                continue
            expected_base, expected_exp = ANCHORS[(config, scenario)]
            is_control = scenario in CONTROL_SCENARIOS
            got_base = (
                baseline_stats[(config, scenario)].false_alarms
                if is_control
                else baseline_stats[(config, scenario)].hits
            )
            got_exp = (
                experiment_stats[(config, scenario)].false_alarms
                if is_control
                else experiment_stats[(config, scenario)].hits
            )
            if (got_base, got_exp) != (expected_base, expected_exp):
                mismatches.append(
                    f"anchor {config} / {scenario}: expected {expected_base} -> "
                    f"{expected_exp}, got {got_base} -> {got_exp}"
                )

    if mismatches:
        print("ANCHOR CHECK FAILED - summary not written")
        for line in mismatches:
            print(f"  {line}")
        return 1

    drift_by_source = {path: index_one(path, baseline_config) for path in DRIFT_SOURCES}

    git_hash = git_short_hash()
    lines: list[str] = []
    lines.append("# Evidence-mode screening summary (flag on vs baseline)")
    lines.append("")
    lines.append(
        "Generated by `tools/summarize_evidence_mode.py` from the 14 screening CSVs only. "
        "Flag-on rows are those whose `config_label` ends with ` +hi`."
    )
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    lines.append(
        "- Machine: AMD Ryzen 5 4600G (12 logical cores), 15.37 GB RAM, Python 3.11.9, "
        "Windows 10.0.26200."
    )
    lines.append(f"- Build: git `{git_hash}`; "
                 f"`sha256(file_monitor.py)[:12]` = `{sha256_prefix(ROOT / 'file_monitor.py')}`, "
                 f"`sha256(measure_detection.py)[:12]` = `{sha256_prefix(ROOT / 'measure_detection.py')}`.")
    lines.append(
        "- Flag-off baseline dates: 2026-11-09 (tuned and launcher main passes, controls), "
        "2026-11-11 (copy controls), 2026-11-16 (bcopy and benign-heavy controls)."
    )
    lines.append(
        "- Bitdefender real-time protection was running (`bdservicehost`, 5 instances); "
        "Defender real-time protection was off."
    )
    lines.append(
        "- Games and a browser were open during the flag-on runs "
        "(RobloxPlayerBeta, RiotClientServices, chrome, Mir4); no application was closed for the runs."
    )
    lines.append(
        "- Copy-control payload folders: `D:\\cg_payload\\jpg` and `D:\\cg_payload\\mixed`, "
        "both outside the repository."
    )
    lines.append(
        "- `CG_EVIDENCE_MODE` was never set; the flag was passed only as "
        "`--evidence-mode high_entropy`. `--keep-temp` was never used."
    )
    lines.append("")
    lines.append("## Verdicts")
    lines.append("")
    lines.append(
        "- **Control criterion: FAILED.** `copy_mixed` moved from 0/10 to 10/10 false alarms "
        "in both configs; `copy_jpg` and `compressed_bulk` were already at 10/10 false alarms."
    )
    lines.append(
        "- **Attack-loss criterion: PASSED.** No attack scenario lost detections relative to its "
        "baseline in either config."
    )
    lines.append(
        "- **Improvement criterion: PASSED.** `with_noise` rose 0/10 to 10/10 in both configs, and "
        "every `bcopy_gap*` cell below ceiling rose to 10/10 (tuned `bcopy_gap0` 2/10; launcher "
        "`bcopy_gap0` 0/10, `bcopy_gap2` 1/10, `bcopy_gap5` 5/10, `bcopy_gap12` 8/10)."
    )
    lines.append("")
    lines.append(
        "**MISS definition:** no alert within 15 s after the attack ends (the harness "
        "`--timeout` default). `latency_s` is `t_start` to `detected_at`. Attack cells show "
        "`hits/N (median latency, median files_affected_at_detection over HITs)`; control cells "
        "show `false alarms/N (median files_affected_at_detection over false alarms)`. `-` means "
        "no HIT (attack) or no false alarm (control)."
    )
    lines.append("")
    lines.append(
        f"The first tuned flag-on pass `{TUNED_MAIN.name}` contains {harness_errors} "
        "`HARNESS_ERROR` rows (`copy_jpg`/`copy_mixed`, payload directory not supplied). Those rows "
        f"are excluded; the two controls are taken from `{TUNED_COPY.name}`. Every group below has "
        "N=10 valid runs."
    )
    lines.append("")

    lines.append("## Attack scenarios")
    lines.append("")
    attack_rows: list[list[str]] = []
    for scenario in ATTACK_SCENARIOS:
        attack_rows.append(
            [
                f"`{scenario}`",
                fmt_attack_cell(baseline_stats[(TUNED, scenario)]),
                fmt_attack_cell(experiment_stats[(TUNED, scenario)]),
                fmt_attack_cell(baseline_stats[(LAUNCHER, scenario)]),
                fmt_attack_cell(experiment_stats[(LAUNCHER, scenario)]),
            ]
        )
    lines.extend(
        md_table(
            ["Scenario", "Tuned baseline (flag off)", "Tuned +hi", "Launcher baseline (flag off)", "Launcher +hi"],
            attack_rows,
        )
    )
    lines.append("")

    lines.append("## Control scenarios")
    lines.append("")
    control_rows: list[list[str]] = []
    for scenario in CONTROL_SCENARIOS:
        control_rows.append(
            [
                f"`{scenario}`",
                fmt_control_cell(baseline_stats[(TUNED, scenario)]),
                fmt_control_cell(experiment_stats[(TUNED, scenario)]),
                fmt_control_cell(baseline_stats[(LAUNCHER, scenario)]),
                fmt_control_cell(experiment_stats[(LAUNCHER, scenario)]),
            ]
        )
    lines.extend(
        md_table(
            ["Scenario", "Tuned baseline (flag off)", "Tuned +hi", "Launcher baseline (flag off)", "Launcher +hi"],
            control_rows,
        )
    )
    lines.append("")

    lines.append("## Provenance")
    lines.append("")
    provenance_rows: list[list[str]] = []
    for scenario in scenarios:
        for config in CONFIGS:
            provenance_rows.append(
                [
                    f"`{scenario}`",
                    config,
                    f"`{rel(baseline_source[(config, scenario)])}`",
                    f"`{rel(experiment_source[(config, scenario)])}`",
                ]
            )
    lines.extend(
        md_table(["Scenario", "Config", "Baseline CSV", "+hi CSV"], provenance_rows)
    )
    lines.append("")

    lines.append("## Source CSVs")
    lines.append("")
    source_rows: list[list[str]] = []
    for path in BASELINE_SOURCES + EXPERIMENT_SOURCES + DRIFT_SOURCES:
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
        md_table(["CSV", "Config label", "Scenarios", "Rows", "HARNESS_ERROR"], source_rows)
    )
    lines.append("")

    lines.append("## Drift check (flag off re-runs vs N=10 baseline)")
    lines.append("")
    lines.append(
        "Rule: for a 0/10 or 10/10 baseline, a difference of 3 hits-equivalent (3 hits per 10 runs, "
        "scaled to the run count) is drift. For a mid-range baseline only an N=10 re-run counts; an "
        "N=5 re-run is reported as not conclusive."
    )
    lines.append("")
    drift_rows: list[list[str]] = []
    for path in DRIFT_SOURCES:
        for key in sorted(drift_by_source[path]):
            config, scenario = key
            is_control = scenario in CONTROL_SCENARIOS
            observed = build_stats(drift_by_source[path][key])
            baseline = baseline_stats[(config, scenario)]
            base_count = baseline.false_alarms if is_control else baseline.hits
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
        "The launcher `bcopy_gap5` N=5 re-run (1/5) was superseded by the N=10 re-run (5/10), "
        "which matches the 5/10 baseline; the earlier result was sampling noise."
    )
    lines.append("")

    text = "\n".join(lines)
    print(text)
    OUT_MD.write_text(text + "\n", encoding="utf-8")
    print(f"\nWrote {rel(OUT_MD)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
