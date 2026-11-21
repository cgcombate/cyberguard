#!/usr/bin/env python3
"""Summarize measure_detection.py CSV output.

Usage:
    python summarize_detection.py FILE1.csv FILE2.csv ...
    python summarize_detection.py --glob "results/detection_smoke_*.csv"

Rows are grouped by (config_label, scenario). Rates exclude HARNESS_ERROR
rows; the HARNESS_ERROR count is shown separately.
"""

from __future__ import annotations

import argparse
import csv
import glob
import statistics
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"

OUTCOMES = ("HIT", "MISS", "FALSE_ALARM", "CORRECT_NONE", "HARNESS_ERROR")
REQUIRED_FIELDS = (
    "config_label",
    "scenario",
    "outcome",
    "latency_s",
    "latency_excl_retry_s",
    "files_affected_at_detection",
    "event_count",
)

GIT_PREFIX = "git short hash:"
MEASURE_PREFIX = "sha256(measure_detection.py)[:12]:"
MONITOR_PREFIX = "sha256(file_monitor.py)[:12]:"

TABLE_HEADERS = [
    "config_label",
    "scenario",
    "rows_read",
    "HIT",
    "MISS",
    "FALSE_ALARM",
    "CORRECT_NONE",
    "HARNESS_ERROR",
    "HIT_rate",
    "MISS_rate",
    "FALSE_ALARM_rate",
    "CORRECT_NONE_rate",
    "HIT_latency_s_median",
    "HIT_latency_s_min",
    "HIT_latency_s_max",
    "HIT_latency_excl_retry_s_median",
    "HIT_latency_excl_retry_s_min",
    "HIT_latency_excl_retry_s_max",
    "HIT_files_affected_at_detection_median",
    "HIT_files_affected_at_detection_min",
    "HIT_files_affected_at_detection_max",
    "HIT_event_count_median",
    "HIT_event_count_min",
    "HIT_event_count_max",
    "FALSE_ALARM_files_affected_at_detection_median",
    "FALSE_ALARM_files_affected_at_detection_min",
    "FALSE_ALARM_files_affected_at_detection_max",
]


def cell(row: dict, name: str) -> str:
    value = row.get(name, "")
    if value is None:
        return ""
    return str(value).strip()


def parse_number(value: str):
    text = (value or "").strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def format_stat(value) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return f"{value:.6f}".rstrip("0").rstrip(".")


def stat_triplet(values: list) -> list:
    numbers = []
    for value in values:
        number = parse_number(value)
        if number is not None:
            numbers.append(number)
    if not numbers:
        return ["", "", ""]
    return [
        format_stat(statistics.median(numbers)),
        format_stat(min(numbers)),
        format_stat(max(numbers)),
    ]


def read_csv_rows(path: Path) -> list:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"{path}: no CSV header")
        missing = [
            name for name in REQUIRED_FIELDS
            if name not in reader.fieldnames
        ]
        if missing:
            raise ValueError(
                f"{path}: missing required column(s): {', '.join(missing)}"
            )
        rows = []
        for row in reader:
            if not any(cell(row, name) for name in reader.fieldnames):
                continue
            rows.append(row)
        return rows


def collect_paths(args, parser) -> tuple:
    paths = []
    warnings = []
    seen = set()

    def add(path: Path) -> None:
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen:
            return
        seen.add(key)
        paths.append(path)

    for raw in args.files:
        path = Path(raw)
        if not path.is_file():
            parser.error(f"file not found: {raw}")
        add(path)

    for pattern in args.glob_patterns:
        matches = sorted(glob.glob(pattern))
        if not matches:
            warnings.append(
                f"WARNING: --glob pattern matched no files: {pattern}"
            )
        for raw in matches:
            path = Path(raw)
            if path.is_file():
                add(path)

    if not paths:
        parser.error("provide at least one CSV file or --glob pattern")
    return paths, warnings


def read_md_headers(md_path: Path) -> dict:
    data = {"git": [], "measure": [], "monitor": []}
    if not md_path.is_file():
        return data
    text = md_path.read_text(encoding="utf-8-sig", errors="replace")
    for line in text.splitlines():
        stripped = line.strip()
        for prefix, key in (
            (GIT_PREFIX, "git"),
            (MEASURE_PREFIX, "measure"),
            (MONITOR_PREFIX, "monitor"),
        ):
            if stripped.startswith(prefix):
                value = stripped[len(prefix):].strip()
                if value:
                    data[key].append(value)
                break
    return data


def unique(values: list) -> list:
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def format_unique(values: list) -> str:
    values = unique(values)
    if not values:
        return "(none)"
    return ", ".join(values)


def md_cell(value) -> str:
    return str(value).replace("|", "\\|")


def rate(count: int, valid_rows: int) -> str:
    if valid_rows == 0:
        return ""
    return f"{count / valid_rows * 100:.1f}%"


def build_table(groups: dict) -> list:
    lines = [
        "| " + " | ".join(TABLE_HEADERS) + " |",
        "| " + " | ".join("---" for _ in TABLE_HEADERS) + " |",
    ]

    for config_label, scenario in sorted(groups):
        rows = groups[(config_label, scenario)]
        outcome_counts = {name: 0 for name in OUTCOMES}
        for row in rows:
            outcome = cell(row, "outcome")
            if outcome in outcome_counts:
                outcome_counts[outcome] += 1

        valid_rows = len(rows) - outcome_counts["HARNESS_ERROR"]
        hit_rows = [
            row for row in rows if cell(row, "outcome") == "HIT"
        ]
        false_alarm_rows = [
            row for row in rows
            if cell(row, "outcome") == "FALSE_ALARM"
        ]

        hit_latency = stat_triplet(
            [cell(row, "latency_s") for row in hit_rows]
        )
        hit_latency_excl = stat_triplet(
            [cell(row, "latency_excl_retry_s") for row in hit_rows]
        )
        hit_files = stat_triplet(
            [cell(row, "files_affected_at_detection") for row in hit_rows]
        )
        hit_events = stat_triplet(
            [cell(row, "event_count") for row in hit_rows]
        )
        false_alarm_files = stat_triplet(
            [
                cell(row, "files_affected_at_detection")
                for row in false_alarm_rows
            ]
        )

        values = [
            md_cell(config_label),
            md_cell(scenario),
            str(len(rows)),
            str(outcome_counts["HIT"]),
            str(outcome_counts["MISS"]),
            str(outcome_counts["FALSE_ALARM"]),
            str(outcome_counts["CORRECT_NONE"]),
            str(outcome_counts["HARNESS_ERROR"]),
            rate(outcome_counts["HIT"], valid_rows),
            rate(outcome_counts["MISS"], valid_rows),
            rate(outcome_counts["FALSE_ALARM"], valid_rows),
            rate(outcome_counts["CORRECT_NONE"], valid_rows),
        ]
        values.extend(hit_latency)
        values.extend(hit_latency_excl)
        values.extend(hit_files)
        values.extend(hit_events)
        values.extend(false_alarm_files)
        lines.append("| " + " | ".join(values) + " |")

    return lines


def build_summary(files_read: list, groups: dict, header_data: dict,
                  glob_warnings: list, md_warnings: list) -> list:
    lines = []
    if glob_warnings:
        lines.extend(glob_warnings)
        lines.append("")

    lines.append("Files read:")
    for path, row_count in files_read:
        lines.append(f"  {path}: {row_count} rows")
    total_rows = sum(row_count for _path, row_count in files_read)
    lines.append(f"Total rows: {total_rows}")
    lines.append("")

    lines.append("Header metadata from adjacent .md files:")
    lines.append(f"  git short hash: {format_unique(header_data['git'])}")
    lines.append(
        "  sha256(measure_detection.py)[:12]: "
        f"{format_unique(header_data['measure'])}"
    )
    lines.append(
        "  sha256(file_monitor.py)[:12]: "
        f"{format_unique(header_data['monitor'])}"
    )

    if md_warnings:
        lines.append("")
        lines.extend(md_warnings)

    measure_hashes = unique(header_data["measure"])
    if len(measure_hashes) > 1:
        lines.append("")
        lines.append(
            "WARN: CSVs came from different measure_detection.py hashes: "
            + ", ".join(measure_hashes)
        )

    lines.append("")
    lines.append(
        "Rates exclude HARNESS_ERROR rows; HARNESS_ERROR is counted separately."
    )
    lines.append("")
    lines.extend(build_table(groups))
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Summarize measure_detection.py CSV files grouped by "
            "config_label and scenario."
        )
    )
    parser.add_argument(
        "files",
        nargs="*",
        metavar="CSV",
        help="CSV file(s) to read",
    )
    parser.add_argument(
        "--glob",
        dest="glob_patterns",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Glob pattern for CSV files (may be repeated)",
    )
    args = parser.parse_args()

    paths, glob_warnings = collect_paths(args, parser)

    files_read = []
    groups = {}
    header_data = {"git": [], "measure": [], "monitor": []}
    md_warnings = []

    for path in paths:
        try:
            rows = read_csv_rows(path)
        except ValueError as exc:
            parser.error(str(exc))

        files_read.append((path, len(rows)))
        for row in rows:
            key = (cell(row, "config_label"), cell(row, "scenario"))
            groups.setdefault(key, []).append(row)

        md_path = path.with_suffix(".md")
        if not md_path.is_file():
            md_warnings.append(
                f"WARNING: no adjacent .md file for {path}; "
                "header metadata unavailable"
            )
            continue
        data = read_md_headers(md_path)
        found = False
        for key in ("git", "measure", "monitor"):
            if data[key]:
                header_data[key].extend(data[key])
                found = True
        if not found:
            md_warnings.append(
                f"WARNING: no git/sha256 header values found in {md_path}"
            )

    lines = build_summary(
        files_read, groups, header_data, glob_warnings, md_warnings
    )
    for line in lines:
        print(line)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    summary_path = RESULTS_DIR / f"summary_{timestamp}.md"
    summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nSummary written to: {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
