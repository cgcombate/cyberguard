#!/usr/bin/env python3
"""Summarize the RQ2 recovery CSVs.

Reads the recovery CSVs written by measure_recovery.py, prints a markdown
summary to the console, and writes the same text to results/recovery_summary.md.

Only the CSVs are used for the numbers. The adjacent .md files are read for
the recorded backup_agent.py hash so each table can say which build produced
it. Run from anywhere with:

    .\\.venv\\Scripts\\python.exe tools\\summarize_recovery.py
"""

from __future__ import annotations

import csv
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"

MAIN_CSV = RESULTS / "recovery_20261120_101210.csv"
EXTRA_CSV = RESULTS / "recovery_extra_20261120_111328.csv"
LOCK_POSTFIX_CSV = RESULTS / "recovery_extra_20261120_114640.csv"
OUT_MD = RESULTS / "recovery_summary.md"

MAIN_SCENARIOS = ("files10", "files100", "files1000", "big100")


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def scenario_rows(rows: Iterable[dict[str, str]], scenario: str) -> list[dict[str, str]]:
    return [row for row in rows if row.get("scenario") == scenario]


def dec_values(rows: Sequence[dict[str, str]], column: str) -> list[Decimal]:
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


def fmt_range(values: Sequence[Decimal]) -> str:
    return f"{fmt_s(min(values))}-{fmt_s(max(values))}"


def fmt_time(values: Sequence[Decimal]) -> str:
    return f"{fmt_s(median(values))} ({fmt_range(values)})"


def constant(rows: Sequence[dict[str, str]], column: str) -> str:
    values = {(row.get(column) or "").strip() for row in rows}
    values.discard("")
    if not values:
        return "—"
    if len(values) == 1:
        return next(iter(values))
    return "mixed"


def integer(rows: Sequence[dict[str, str]], column: str) -> str:
    value = constant(rows, column)
    if value == "—":
        return value
    try:
        return str(int(Decimal(value)))
    except Exception:
        return value


def ratio(rows: Sequence[dict[str, str]], numerator: str, denominator: str) -> str:
    top = integer(rows, numerator)
    bottom = integer(rows, denominator)
    if top == "—" or bottom == "—":
        return "—"
    return f"{top}/{bottom}"


def size_label(raw: str) -> str:
    size = int(Decimal(raw))
    if size % (1024 * 1024) == 0:
        return f"{size // (1024 * 1024)} MB"
    if size % 1024 == 0:
        return f"{size // 1024} KB"
    return f"{size} B"


def md_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("|" + "|".join("---" for _ in headers) + "|")
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return lines


def build_agent_hash(csv_path: Path) -> str:
    md_path = csv_path.with_suffix(".md")
    if not md_path.exists():
        return "unknown"
    for line in md_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("sha256(backup_agent.py)"):
            return line.rsplit(":", 1)[1].strip()
    return "unknown"


def main_table(rows: Sequence[dict[str, str]]) -> list[str]:
    lines: list[str] = []
    timing_rows: list[list[str]] = []
    integrity_rows: list[list[str]] = []

    for scenario in MAIN_SCENARIOS:
        runs = scenario_rows(rows, scenario)
        if not runs:
            raise SystemExit(f"missing scenario {scenario!r} in {MAIN_CSV.name}")
        n_files = integer(runs, "n_files")
        size = size_label(constant(runs, "file_size_bytes"))
        timing_rows.append(
            [
                scenario,
                n_files,
                size,
                str(len(runs)),
                fmt_time(dec_values(runs, "snapshot_duration_s")),
                fmt_time(dec_values(runs, "restore_wall_s")),
            ]
        )
        integrity_rows.append(
            [
                scenario,
                ratio(runs, "files_matching", "n_files"),
                f"{integer(runs, 'files_lost_vs_pre_attack')} "
                f"(expected {integer(runs, 'files_lost_post_snapshot_edits')})",
                ratio(runs, "size_only_matching", "n_files"),
                integer(runs, "locked_leftover"),
                integer(runs, "backup_copy_warnings"),
            ]
        )

    lines.append("### Main scenarios")
    lines.append("")
    lines.append(f"Source: `results/{MAIN_CSV.name}`")
    lines.append("")
    lines.extend(
        md_table(
            [
                "Scenario",
                "Files",
                "File size",
                "Runs",
                "Snapshot median (range), s",
                "Restore median (range), s",
            ],
            timing_rows,
        )
    )
    lines.append("")
    lines.append("Integrity counters (constant across the 10 runs):")
    lines.append("")
    lines.extend(
        md_table(
            [
                "Scenario",
                "Restored hash match",
                "Lost vs pre-attack",
                "Size-only match",
                ".locked left after restore",
                "Copy warnings",
            ],
            integrity_rows,
        )
    )
    return lines


def chain_table(rows: Sequence[dict[str, str]]) -> list[str]:
    runs = scenario_rows(rows, "chain100")
    if not runs:
        raise SystemExit(f"missing chain100 rows in {EXTRA_CSV.name}")
    lines: list[str] = []
    lines.append("### chain100 (incremental chain)")
    lines.append("")
    lines.append(f"Source: `results/{EXTRA_CSV.name}` (chain100 rows)")
    lines.append("")
    lines.extend(
        md_table(
            [
                "Runs",
                "Copies (backup 1/2/3)",
                "Snapshots",
                "Latest restore matched state 2",
                "Point-in-time restore matched state 1",
                "Snapshot 2 only changed files",
                "Backup 1/2/3 median (range), s",
                "Latest restore median (range), s",
                "Point-in-time restore median (range), s",
            ],
            [
                [
                    str(len(runs)),
                    f"{integer(runs, 'backup1_files_copied')}/"
                    f"{integer(runs, 'backup2_files_copied')}/"
                    f"{integer(runs, 'backup3_files_copied')}",
                    integer(runs, "snapshot_count"),
                    ratio(runs, "latest_matching_state2", "n_files"),
                    ratio(runs, "pit_matching_state1", "n_files"),
                    constant(runs, "snapshot2_contains_only_changed"),
                    f"{fmt_time(dec_values(runs, 'backup1_wall_s'))} / "
                    f"{fmt_time(dec_values(runs, 'backup2_wall_s'))} / "
                    f"{fmt_time(dec_values(runs, 'backup3_wall_s'))}",
                    fmt_time(dec_values(runs, "restore_latest_wall_s")),
                    fmt_time(dec_values(runs, "restore_pit_wall_s")),
                ]
            ],
        )
    )
    lines.append("")
    lines.append(
        "The extra CSV has no `snapshot_duration_s` column, so backup wall "
        "times are reported instead."
    )
    return lines


def lock_table(
    baseline_rows: Sequence[dict[str, str]],
    postfix_rows: Sequence[dict[str, str]],
) -> list[str]:
    baseline = scenario_rows(baseline_rows, "lock100")
    postfix = scenario_rows(postfix_rows, "lock100")
    if not baseline or not postfix:
        raise SystemExit("missing lock100 rows")

    lines: list[str] = []
    lines.append("### lock100 (locked files during backup 2)")
    lines.append("")
    lines.append(
        f"Baseline source: `results/{EXTRA_CSV.name}` (lock100 rows, "
        f"backup_agent.py `{build_agent_hash(EXTRA_CSV)}`). "
        f"Post-fix source: `results/{LOCK_POSTFIX_CSV.name}` "
        f"(backup_agent.py `{build_agent_hash(LOCK_POSTFIX_CSV)}`)."
    )
    lines.append("")
    rows: list[list[str]] = []
    for label, runs, csv_path in (
        ("Baseline (pre-fix)", baseline, EXTRA_CSV),
        ("Post-fix", postfix, LOCK_POSTFIX_CSV),
    ):
        rows.append(
            [
                label,
                build_agent_hash(csv_path),
                str(len(runs)),
                f"{integer(runs, 'backup1_files_copied')}/"
                f"{integer(runs, 'backup2_files_copied')}",
                integer(runs, "snapshot_count"),
                integer(runs, "backup2_copy_warnings"),
                f"{integer(runs, 'restored_total')} "
                f"(failed {integer(runs, 'restore_failed')})",
                f"{integer(runs, 'locked_edited_restored_as_snapshot1_version')} / "
                f"{integer(runs, 'locked_edited_restored_as_current')}",
                f"{constant(runs, 'locked_new_in_any_snapshot')} / "
                f"{integer(runs, 'locked_new_restored')}",
                constant(runs, "restore_reported_warning_or_failure"),
                fmt_time(dec_values(runs, "backup2_wall_s")),
            ]
        )

    lines.extend(
        md_table(
            [
                "Build",
                "backup_agent.py",
                "Runs",
                "Copies (backup 1/2)",
                "Snapshots",
                "Backup 2 copy warnings",
                "Restored (failed)",
                "Locked edited restored old / current",
                "Locked new in snapshot / restored",
                "Restore reported warning",
                "Backup 2 median (range), s",
            ],
            rows,
        )
    )
    lines.append("")
    lines.append(
        "The extra CSV has no `snapshot_duration_s` or `restore_wall_s` column "
        "for lock100; backup 2 wall time is reported instead. Restore wall time "
        "was printed to stdout (`[lock100 run N] latest] restore wall=...`), and "
        "the post-fix stdout was not saved, so no lock100 restore time is "
        "reported here."
    )
    return lines


def provenance() -> list[str]:
    lines = [
        "## Provenance",
        "",
        "| File | Contents | backup_agent.py |",
        "|---|---|---|",
        f"| `results/{MAIN_CSV.name}` | Main N=10 runs: files10, files100, files1000, big100 | `{build_agent_hash(MAIN_CSV)}` |",
        f"| `results/{EXTRA_CSV.name}` | Extra N=10 runs: chain100 and lock100 baseline | `{build_agent_hash(EXTRA_CSV)}` |",
        f"| `results/{LOCK_POSTFIX_CSV.name}` | lock100 N=10 after the failed-copy fix | `{build_agent_hash(LOCK_POSTFIX_CSV)}` |",
        "",
        "All times are seconds, measured on one machine (AMD Ryzen 5 4600G, "
        "15.37 GB RAM, Windows 11 build 26200, Python 3.11.9). Other "
        "applications were running during the measurement.",
    ]
    return lines


def main() -> None:
    main_rows = read_rows(MAIN_CSV)
    extra_rows = read_rows(EXTRA_CSV)
    postfix_rows = read_rows(LOCK_POSTFIX_CSV)

    lines: list[str] = [
        "# Recovery summary (RQ2)",
        "",
        "Generated by `tools/summarize_recovery.py` from the CSVs below. "
        "Do not edit by hand.",
        "",
    ]
    lines.extend(provenance())
    lines.append("")
    lines.extend(main_table(main_rows))
    lines.append("")
    lines.extend(chain_table(extra_rows))
    lines.append("")
    lines.extend(lock_table(extra_rows, postfix_rows))
    lines.append("")

    text = "\n".join(lines)
    print(text)
    OUT_MD.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"\nWrote {OUT_MD}")


if __name__ == "__main__":
    main()
