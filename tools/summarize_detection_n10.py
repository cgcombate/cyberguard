#!/usr/bin/env python3
"""Summarize the final N=10 detection CSVs.

Reads only the 10 final N=10 CSVs (one CSV per scenario/config batch), prints
a markdown summary to the console, and writes the same text to
results/detection_n10_summary.md.

Numbers come from the CSV columns only. The adjacent .md files are read for
the recorded git short hash so each table can name the build that produced it.
Run from anywhere with:

    .\\.venv\\Scripts\\python.exe tools\\summarize_detection_n10.py
"""

from __future__ import annotations

import csv
from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
OUT_MD = RESULTS / "detection_n10_summary.md"

TUNED = "tuned 2s/10"
LAUNCHER = "launcher defaults"
CONFIGS = (TUNED, LAUNCHER)

ATTACK_SCENARIOS = (
    "naive",
    "slow_250ms",
    "slow_500ms",
    "slow_1000ms",
    "few_files",
    "no_rename",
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
    "compressed_bulk",
    "benign_heavy_only",
    "copy_jpg",
    "copy_mixed",
)

SOURCE_PATHS = (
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

ALLOWED_OUTCOMES = {"HIT", "MISS", "FALSE_ALARM", "CORRECT_NONE", "HARNESS_ERROR"}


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


def git_hash(csv_path: Path) -> str:
    md_path = csv_path.with_suffix(".md")
    if not md_path.exists():
        raise SystemExit(f"missing adjacent metadata file: {md_path}")
    for line in md_path.read_text(encoding="utf-8-sig").splitlines():
        if line.startswith("git short hash:"):
            return line.split(":", 1)[1].strip()
    raise SystemExit(f"no git short hash in {md_path}")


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


def fmt_pct(count: int, n: int) -> str:
    if n == 0:
        return f"{count}/{n} (n/a)"
    return f"{count}/{n} ({100 * count / n:.1f}%)"


def fmt_time(values: Sequence[Decimal]) -> str:
    if not values:
        return "-"
    return f"{fmt_s(median(values))} ({fmt_s(min(values))}-{fmt_s(max(values))})"


def fmt_files(values: Sequence[Decimal]) -> str:
    if not values:
        return "-"
    value = median(values)
    if value == value.to_integral():
        return str(int(value))
    return f"{value:.1f}"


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


def source_line(rows_by_source: dict[Path, list[dict[str, str]]], expected_alert: str) -> str:
    parts: list[str] = []
    for path in SOURCE_PATHS:
        rows = rows_by_source[path]
        if not any(row["expected_alert"] == expected_alert for row in rows):
            continue
        configs = sorted({row["config_label"] for row in rows})
        parts.append(f"`{rel(path)}` ({', '.join(configs)}; git `{git_hash(path)}`)")
    return "Sources: " + "; ".join(parts) + "."


def weak_spot_lines(stats: dict[tuple[str, str], GroupStats]) -> list[str]:
    lines: list[str] = []
    for scenario in ATTACK_SCENARIOS:
        parts = [f"{config}: {fmt_pct(stats[(config, scenario)].hits, stats[(config, scenario)].n)} HIT" for config in CONFIGS]
        if any(stats[(config, scenario)].misses for config in CONFIGS):
            lines.append(f"- `{scenario}`: " + "; ".join(parts) + ".")
    for scenario in CONTROL_SCENARIOS:
        parts = [
            f"{config}: {fmt_pct(stats[(config, scenario)].false_alarms, stats[(config, scenario)].n)} false alarms"
            for config in CONFIGS
        ]
        if any(stats[(config, scenario)].false_alarms for config in CONFIGS):
            lines.append(f"- `{scenario}`: " + "; ".join(parts) + ".")
    return lines


def main() -> int:
    rows_by_source: dict[Path, list[dict[str, str]]] = {}
    groups: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    group_source: dict[tuple[str, str], Path] = {}

    for path in SOURCE_PATHS:
        if not path.exists():
            raise SystemExit(f"missing final CSV: {path}")
        rows = read_rows(path)
        rows_by_source[path] = rows
        for row in rows:
            key = (row["config_label"], row["scenario"])
            if key in group_source and group_source[key] != path:
                raise SystemExit(
                    f"duplicate scenario/config {key!r} in {group_source[key].name} and {path.name}"
                )
            group_source[key] = path
            groups[key].append(row)

    for config in CONFIGS:
        for scenario in ATTACK_SCENARIOS:
            key = (config, scenario)
            if key not in groups:
                raise SystemExit(f"missing attack group: {key!r}")
            if {row["expected_alert"] for row in groups[key]} != {"yes"}:
                raise SystemExit(f"attack group {key!r} does not have expected_alert=yes")
        for scenario in CONTROL_SCENARIOS:
            key = (config, scenario)
            if key not in groups:
                raise SystemExit(f"missing control group: {key!r}")
            if {row["expected_alert"] for row in groups[key]} != {"no"}:
                raise SystemExit(f"control group {key!r} does not have expected_alert=no")

    stats = {key: build_stats(rows) for key, rows in groups.items()}
    for key, group in stats.items():
        if group.n != 10:
            raise SystemExit(f"{key!r} has {group.n} valid runs, expected 10")

    harness_errors = sum(
        1
        for rows in rows_by_source.values()
        for row in rows
        if row.get("outcome") == "HARNESS_ERROR"
    )
    total_rows = sum(len(rows) for rows in rows_by_source.values())

    lines: list[str] = []
    lines.append("# Detection N=10 summary")
    lines.append("")
    lines.append(
        "Generated by `tools/summarize_detection_n10.py` from the 10 final N=10 CSVs only. "
        "Earlier N=2 smoke runs are excluded."
    )
    lines.append("")
    lines.append(
        "**MISS definition:** no alert within 15 s after the attack ends (the harness `--timeout` default). "
        "`latency_s` is `t_start` to `detected_at`; latency medians and ranges are over HIT rows only. "
        "Control rows have blank latency by design. `files_affected_at_detection` medians are over HIT rows "
        "for attacks and over FALSE_ALARM rows for controls."
    )
    lines.append("")
    lines.append(
        f"All groups have N=10 valid runs. The 10 CSVs contain {total_rows} rows total and "
        f"{harness_errors} HARNESS_ERROR rows."
    )
    lines.append("")

    lines.append("## Sources")
    lines.append("")
    source_rows: list[list[str]] = []
    for path in SOURCE_PATHS:
        rows = rows_by_source[path]
        configs = sorted({row["config_label"] for row in rows})
        scenarios = sorted({row["scenario"] for row in rows})
        source_rows.append(
            [
                f"`{rel(path)}`",
                ", ".join(configs),
                ", ".join(scenarios),
                str(len(rows)),
                f"`{git_hash(path)}`",
            ]
        )
    lines.extend(
        md_table(
            ["CSV", "Config", "Scenarios", "Rows", "Git hash"],
            source_rows,
        )
    )
    lines.append("")

    lines.append("## Attack scenarios")
    lines.append("")
    lines.append(source_line(rows_by_source, "yes"))
    lines.append("")
    attack_rows: list[list[str]] = []
    for scenario in ATTACK_SCENARIOS:
        cells = [f"`{scenario}`"]
        for config in CONFIGS:
            group = stats[(config, scenario)]
            cells.extend(
                [
                    fmt_pct(group.hits, group.n),
                    fmt_pct(group.misses, group.n),
                    fmt_time(group.latencies),
                    fmt_files(group.hit_files),
                ]
            )
        attack_rows.append(cells)
    lines.extend(
        md_table(
            [
                "Scenario",
                "Tuned hits",
                "Tuned misses",
                "Tuned latency median (range), s",
                "Tuned files affected (median)",
                "Launcher hits",
                "Launcher misses",
                "Launcher latency median (range), s",
                "Launcher files affected (median)",
            ],
            attack_rows,
        )
    )
    lines.append("")

    lines.append("## Control scenarios")
    lines.append("")
    lines.append(source_line(rows_by_source, "no"))
    lines.append("")
    control_rows: list[list[str]] = []
    for scenario in CONTROL_SCENARIOS:
        cells = [f"`{scenario}`"]
        for config in CONFIGS:
            group = stats[(config, scenario)]
            cells.extend(
                [
                    fmt_pct(group.false_alarms, group.n),
                    fmt_pct(group.correct_none, group.n),
                    fmt_files(group.false_alarm_files),
                ]
            )
        control_rows.append(cells)
    lines.extend(
        md_table(
            [
                "Scenario",
                "Tuned false alarms",
                "Tuned correct none",
                "Tuned files affected on false alarm (median)",
                "Launcher false alarms",
                "Launcher correct none",
                "Launcher files affected on false alarm (median)",
            ],
            control_rows,
        )
    )
    lines.append("")
    lines.append(
        "`copy_jpg` and `copy_mixed` are the 11 Nov N=10 controls. They are included because they are "
        "final N=10 data; README section 7.4 does not currently describe these two scenario names."
    )
    lines.append("")

    lines.append("## Observed weak spots")
    lines.append("")
    lines.append(
        "These are observed outcomes only. No cause is inferred beyond the CSV columns "
        "(`outcome`, `latency_s`, `files_affected_at_detection`, `avg_entropy`, `distinct_extensions`)."
    )
    lines.append("")
    lines.extend(weak_spot_lines(stats))
    lines.append("")
    lines.append(
        "No `HARNESS_ERROR` rows were present, so every row is a detector result."
    )
    lines.append("")

    text = "\n".join(lines)
    print(text)
    OUT_MD.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
