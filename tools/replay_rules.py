#!/usr/bin/env python3
"""Offline replay of candidate event-type rules over file_monitor.py stdout logs.

Standalone: reads log files only.  It does not import or run the monitor.

Log line formats (confirmed from results/monitor_logs):
    [HH:MM:SS] [CREATED] <path>  entropy=<x|n/a>
    [HH:MM:SS] [MODIFIED] <path>  entropy=<x|n/a>
    [HH:MM:SS] [RENAME] <old> -> <new>  entropy=<x|n/a>
    [HH:MM:SS] [DELETE] <path>

Timestamp approximation
-----------------------
The log carries only HH:MM:SS, so every event is given an integer-second
timestamp.  The tracker's own trim rule is then applied unchanged
(drop while now - oldest > window).  Events in the same second therefore
share a timestamp and are never separated by the window; their order is
taken from file order.  No sub-second ordering or latency is inferred.

Path classes
------------
"pre-existing": the path's first event in the log is MODIFIED, or it first
                appears as the source of a RENAME, or in a DELETE.
"new":          the path's first event is CREATED.

Rules
-----
R0 baseline (evidence_mode "all"), R1 evidence_mode "high_entropy",
R3 R1 with CREATED and MODIFIED-on-new excluded, R4 R1 with only
pre-existing paths, R5a/R5b R1 plus k destructive events in the window.
R6g1/R6g2 are R3 with a grace period: a MODIFIED event counts only when the
path's most recent CREATED event is more than G integer seconds earlier (or
no CREATED was seen); every RENAME counts.  G = 1 (R6g1) and G = 2 (R6g2).
Because timestamps are whole seconds, the test is `ts_modified - ts_created
> G`, e.g. G=1 means a gap of 2 s or more.  R7 = R6g1 or R5a; R7b = R6g2 or
R5a.

R8a/R8b keep the R6g2 evidence definition but count DISTINCT PATHS with
evidence in the window instead of events (a RENAME's path is its source).
R8a needs ceil(threshold/3) distinct paths (4 at 2s/10, 5 at 10s/15); R8b
needs ceil(threshold/2) (5 at 2s/10, 8 at 10s/15).  Both then apply the same
high-entropy filter as R1: at least half of the evidence scored high and at
most 3 distinct extensions among the scored-high events.
"""

from __future__ import annotations

import argparse
import math
import re
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path

EVENT_RE = re.compile(
    r"^\[(\d{2}):(\d{2}):(\d{2})\] \[(CREATED|MODIFIED|RENAME|DELETE)\] (.+)$"
)
ENTROPY_MARK = "  entropy="

CONFIGS = [("2s/10", 2, 10), ("10s/15", 10, 15)]
ENTROPY_THRESHOLD = 7.5
MAX_EXTENSIONS = 3
RULES = ["R0", "R1", "R3", "R4", "R5a", "R5b", "R6g1", "R6g2", "R7", "R7b",
         "R8a", "R8b"]
R8_DIVISORS = {"R8a": 3, "R8b": 2}
BENIGN_OR_CONTROL_STEMS = (
    "idle", "normal_only", "benign_heavy_only",
    "compressed_bulk", "copy_jpg", "copy_mixed",
)


class Event:
    __slots__ = ("idx", "ts", "type", "path", "dest", "ext", "entropy",
                 "role", "raw", "last_created")

    def __init__(self, idx, ts, etype, path, dest, ext, entropy, raw):
        self.idx = idx
        self.ts = ts
        self.type = etype
        self.path = path
        self.dest = dest
        self.ext = ext
        self.entropy = entropy
        self.raw = raw
        self.role = "new"
        self.last_created = None

    def token(self):
        if self.type == "RENAME":
            suffix = Path(self.dest).suffix.lower() if self.dest else ""
            return "RENAME->" + (suffix or "(none)")
        return self.type


def parse_ts(hh: str, mm: str, ss: str) -> int:
    return int(hh) * 3600 + int(mm) * 60 + int(ss)


def _ext(path: str) -> str:
    suffix = Path(path).suffix.lower()
    return suffix or "(none)"


def parse_log(path: Path) -> list[Event]:
    events: list[Event] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        match = EVENT_RE.match(line.strip())
        if not match:
            continue
        hh, mm, ss, etype, rest = match.groups()
        ts = parse_ts(hh, mm, ss)
        dest = None
        entropy = None
        if etype == "DELETE":
            file_path = rest.strip()
        else:
            body, marker, ent = rest.rpartition(ENTROPY_MARK)
            if not marker:
                body, ent = rest, ""
            body = body.strip()
            ent = ent.strip()
            if ent and ent != "n/a":
                entropy = float(ent)
            if etype == "RENAME":
                if " -> " in body:
                    src, dst = body.split(" -> ", 1)
                    file_path = src.strip()
                    dest = dst.strip()
                else:
                    file_path = body
            else:
                file_path = body
        ext_path = dest if (etype == "RENAME" and dest) else file_path
        events.append(Event(len(events), ts, etype, file_path, dest,
                            _ext(ext_path), entropy, line.strip()))
    return events


def classify(events: list[Event]) -> None:
    first: dict[str, str] = {}
    for e in events:
        if e.type == "RENAME":
            first.setdefault(e.path, "pre")
            if e.dest:
                first.setdefault(e.dest, "new")
        elif e.type == "DELETE":
            first.setdefault(e.path, "pre")
        elif e.type == "CREATED":
            first.setdefault(e.path, "new")
        else:  # MODIFIED
            first.setdefault(e.path, "pre")
    last_created: dict[str, int] = {}
    for e in events:
        e.role = first.get(e.path, "new")
        if e.type == "CREATED":
            e.last_created = last_created.get(e.path)
            last_created[e.path] = e.ts
        else:
            e.last_created = last_created.get(e.path)


def _trim(dq: deque, now: int, window: int) -> None:
    while dq and now - dq[0].ts > window:
        dq.popleft()


def _trim_ts(dq: deque, now: int, window: int) -> None:
    while dq and now - dq[0] > window:
        dq.popleft()


def is_destructive(e: Event) -> bool:
    return (
        e.type == "RENAME"
        or e.type == "DELETE"
        or (e.type == "MODIFIED" and e.role == "pre")
    )


def _high_entropy_ok(evidence: list[Event], threshold: int) -> bool:
    ev = [e for e in evidence
          if e.entropy is None or e.entropy >= ENTROPY_THRESHOLD]
    if len(ev) < threshold:
        return False
    high = [e for e in ev if e.entropy is not None]
    if len(high) * 2 < len(ev):
        return False
    if len({e.ext for e in high}) > MAX_EXTENSIONS:
        return False
    return True


def _baseline_ok(evidence: list[Event], threshold: int) -> bool:
    if len(evidence) < threshold:
        return False
    entropies = [e.entropy for e in evidence if e.entropy is not None]
    avg = sum(entropies) / len(entropies) if entropies else 0.0
    if len({e.ext for e in evidence}) > MAX_EXTENSIONS:
        return False
    return avg >= ENTROPY_THRESHOLD


def _restricted_evidence(evidence: list[Event], rule: str) -> list[Event]:
    out = []
    for e in evidence:
        if rule == "R3":
            allowed = e.type == "RENAME" or (
                e.type == "MODIFIED" and e.role == "pre")
        else:  # R4: only pre-existing paths (MODIFIED pre, RENAME)
            allowed = e.type == "RENAME" or (
                e.type == "MODIFIED" and e.role == "pre")
        if allowed:
            out.append(e)
    return out


def _r6_evidence(evidence: list[Event], grace: int) -> list[Event]:
    out = []
    for e in evidence:
        if e.type == "RENAME":
            out.append(e)
        elif e.type == "MODIFIED":
            if e.last_created is None or (e.ts - e.last_created) > grace:
                out.append(e)
    return out


def _r8_required(threshold: int, divisor: int) -> int:
    return math.ceil(threshold / divisor)


def _r8_ok(evidence: list[Event], threshold: int, divisor: int) -> bool:
    """R6g2 evidence, counted as distinct paths instead of events."""
    ev = [e for e in _r6_evidence(evidence, 2)
          if e.entropy is None or e.entropy >= ENTROPY_THRESHOLD]
    if len({e.path for e in ev}) < _r8_required(threshold, divisor):
        return False
    high = [e for e in ev if e.entropy is not None]
    if len(high) * 2 < len(ev):
        return False
    if len({e.ext for e in high}) > MAX_EXTENSIONS:
        return False
    return True


def _rule_hit(rule, evidence, destructive, threshold):
    ev_list = list(evidence)
    if rule == "R0":
        return _baseline_ok(ev_list, threshold)
    if rule == "R1":
        return _high_entropy_ok(ev_list, threshold)
    if rule in ("R3", "R4"):
        return _high_entropy_ok(_restricted_evidence(ev_list, rule), threshold)
    if rule in ("R5a", "R5b"):
        k = 3 if rule == "R5a" else threshold / 2.0
        return _high_entropy_ok(ev_list, threshold) and len(destructive) >= k
    if rule == "R6g1":
        return _high_entropy_ok(_r6_evidence(ev_list, 1), threshold)
    if rule == "R6g2":
        return _high_entropy_ok(_r6_evidence(ev_list, 2), threshold)
    if rule in R8_DIVISORS:
        return _r8_ok(ev_list, threshold, R8_DIVISORS[rule])
    if rule in ("R7", "R7b"):
        grace = 1 if rule == "R7" else 2
        r6 = _high_entropy_ok(_r6_evidence(ev_list, grace), threshold)
        r5 = _high_entropy_ok(ev_list, threshold) and len(destructive) >= 3
        return r6 or r5
    raise ValueError(rule)


def fires_detail(events, rule, window, threshold):
    """Return (fired, triggering_event_index, events_in_window_at_trigger)."""
    evidence: deque[Event] = deque()
    destructive: deque[int] = deque()
    for e in events:
        if e.type == "DELETE":
            destructive.append(e.ts)
            _trim_ts(destructive, e.ts, window)
            continue  # the live monitor never calls record() for DELETE
        evidence.append(e)
        _trim(evidence, e.ts, window)
        if is_destructive(e):
            destructive.append(e.ts)
        _trim_ts(destructive, e.ts, window)
        if _rule_hit(rule, evidence, destructive, threshold):
            return True, e.idx, list(evidence)
    return False, None, []


def fires(events: list[Event], rule: str, window: int, threshold: int) -> bool:
    return fires_detail(events, rule, window, threshold)[0]


def max_distinct_paths(events: list[Event], window: int) -> tuple[int, int]:
    """Largest number of distinct R6g2 evidence paths in any single window."""
    evidence: deque[Event] = deque()
    best = 0
    at_idx = None
    for e in events:
        if e.type == "DELETE":
            continue
        evidence.append(e)
        _trim(evidence, e.ts, window)
        count = len({x.path for x in _r6_evidence(list(evidence), 2)})
        if count > best:
            best = count
            at_idx = e.idx
    return best, at_idx


def max_alert_distinct_paths(events: list[Event],
                            window: int) -> tuple[int, int]:
    """Largest distinct-path count the R8 alert condition actually sees.

    Same as max_distinct_paths but keeps only scored-high or unscored (n/a)
    evidence, i.e. the set R8 counts after its high-entropy filter.
    """
    evidence: deque[Event] = deque()
    best = 0
    at_idx = None
    for e in events:
        if e.type == "DELETE":
            continue
        evidence.append(e)
        _trim(evidence, e.ts, window)
        ev = [x for x in _r6_evidence(list(evidence), 2)
              if x.entropy is None or x.entropy >= ENTROPY_THRESHOLD]
        count = len({x.path for x in ev})
        if count > best:
            best = count
            at_idx = e.idx
    return best, at_idx


def shapes(events: list[Event]) -> Counter:
    per_path: dict[str, list[str]] = defaultdict(list)
    for e in events:
        per_path[e.path].append(e.token())
    return Counter(" ".join(tokens) for tokens in per_path.values())


def family(stem: str) -> str:
    if stem.endswith("_2s_10"):
        return stem
    return re.sub(r"_\d+$", "", stem)


def fmt_shapes(counter: Counter) -> str:
    return "; ".join(f"{n}x {shape}" for shape, n in counter.most_common())


def print_matrix(title: str, rows: list[tuple[str, dict]]) -> None:
    print(f"\n{title}")
    header = f"{'name':44s} {'logs':>4s}"
    for label, _, _ in CONFIGS:
        header += " | " + " ".join(f"{r}({label})" for r in RULES)
    print(header)
    print("-" * len(header))
    for name, cells in rows:
        line = f"{name:44s} {cells['logs']:4d}"
        for label, _, _ in CONFIGS:
            for rule in RULES:
                fire, total = cells[(label, rule)]
                line += f" {fire:2d}/{total:<2d}"
        print(line)


def collect_captured(capture_dir: Path) -> list[tuple[str, dict, list[Event]]]:
    out = []
    for path in sorted(capture_dir.glob("*.log")):
        events = parse_log(path)
        classify(events)
        out.append((path.stem, {}, events))
    return out


def summarize_captured(items, quiet=False):
    scenario_cells: dict[str, dict] = {}
    for stem, _, events in items:
        scenario = re.sub(r"_\d+$", "", stem)
        cells = scenario_cells.setdefault(
            scenario, {"logs": 0, **{(label, rule): [0, 0]
                                    for label, _, _ in CONFIGS
                                    for rule in RULES}})
        cells["logs"] += 1
        for label, window, threshold in CONFIGS:
            for rule in RULES:
                cells[(label, rule)][1] += 1
                if fires(events, rule, window, threshold):
                    cells[(label, rule)][0] += 1
    rows = [(name, cells) for name, cells in sorted(scenario_cells.items())]
    return rows


def summarize_tracked(tracked_dir: Path):
    families: dict[str, dict] = {}
    for path in sorted(tracked_dir.glob("*.log")):
        events = parse_log(path)
        classify(events)
        fam = family(path.stem)
        cells = families.setdefault(
            fam, {"logs": 0,
                  "rename": 0, "delete": 0,
                  "destructive_logs": 0,
                  "prefix_r5a": 0, "prefix_r5b": 0,
                  "hiprefix_r5a": 0, "hiprefix_r5b": 0,
                  **{(label, rule): [0, 0]
                     for label, _, _ in CONFIGS for rule in RULES}})
        cells["logs"] += 1
        cells["rename"] += sum(1 for e in events if e.type == "RENAME")
        cells["delete"] += sum(1 for e in events if e.type == "DELETE")
        first_destructive = next(
            (i for i, e in enumerate(events) if is_destructive(e)), None)
        if first_destructive is not None:
            cells["destructive_logs"] += 1
            prefix = events[:first_destructive]
        else:
            prefix = events
        for label, window, threshold in CONFIGS:
            for rule in RULES:
                cells[(label, rule)][1] += 1
                if fires(events, rule, window, threshold):
                    cells[(label, rule)][0] += 1
            best, _ = max_distinct_paths(events, window)
            alert_best, _ = max_alert_distinct_paths(events, window)
            key = ("maxdist", label)
            cells[key] = max(cells.get(key, 0), best)
            key = ("maxalert", label)
            cells[key] = max(cells.get(key, 0), alert_best)
        # R5 on the benign prefix only (events before the first destructive one)
        if fires(prefix, "R5a", 2, 10):
            cells["prefix_r5a"] += 1
        if fires(prefix, "R5b", 2, 10):
            cells["prefix_r5b"] += 1
        # Stronger benign check: events before the first high-entropy event
        first_high = next(
            (i for i, e in enumerate(events)
             if e.entropy is not None and e.entropy >= ENTROPY_THRESHOLD),
            None)
        hi_prefix = events[:first_high] if first_high is not None else events
        if fires(hi_prefix, "R5a", 2, 10):
            cells["hiprefix_r5a"] += 1
        if fires(hi_prefix, "R5b", 2, 10):
            cells["hiprefix_r5b"] += 1
    return families


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", default="results/replay_capture")
    parser.add_argument("--tracked-dir", default="results/monitor_logs")
    args = parser.parse_args()

    capture_dir = Path(args.capture_dir)
    tracked_dir = Path(args.tracked_dir)

    print("=" * 78)
    print("CAPTURED LOGS (flag off, tuned 2s/10, N=3)")
    print("=" * 78)
    captured = collect_captured(capture_dir)
    for stem, _, events in captured:
        rename = sum(1 for e in events if e.type == "RENAME")
        delete = sum(1 for e in events if e.type == "DELETE")
        print(f"\n{stem}  events={len(events)}  rename={rename}  delete={delete}")
        print(f"  shapes: {fmt_shapes(shapes(events))}")

    benign_stems = BENIGN_OR_CONTROL_STEMS
    print("\n" + "=" * 78)
    print("BENIGN + COPY-CONTROL CAPTURE DETAIL "
          "(RENAME/DELETE and MODIFIED-after-CREATED gaps)")
    print("=" * 78)
    print(f"{'log':28s} {'ev':>4s} {'cre':>4s} {'mod':>4s} {'ren':>4s} "
          f"{'del':>4s} {'gap0':>5s} {'gap1':>5s} {'gap2':>5s} {'gap3+':>6s} "
          f"{'nogap':>6s}")
    for stem, _, events in captured:
        if not stem.startswith(benign_stems):
            continue
        created = sum(1 for e in events if e.type == "CREATED")
        modified = sum(1 for e in events if e.type == "MODIFIED")
        rename = sum(1 for e in events if e.type == "RENAME")
        delete = sum(1 for e in events if e.type == "DELETE")
        buckets = Counter()
        for e in events:
            if e.type != "MODIFIED":
                continue
            if e.last_created is None:
                buckets["none"] += 1
            else:
                gap = e.ts - e.last_created
                key = "0" if gap == 0 else "1" if gap == 1 else "2" if gap == 2 else "3+"
                buckets[key] += 1
        print(f"{stem:28s} {len(events):4d} {created:4d} {modified:4d} "
              f"{rename:4d} {delete:4d} {buckets['0']:5d} {buckets['1']:5d} "
              f"{buckets['2']:5d} {buckets['3+']:6d} {buckets['none']:6d}")

    print("\nBenign/control logs: firing rules and the window lines at the first fire")
    for stem, _, events in captured:
        if not stem.startswith(benign_stems):
            continue
        any_fire = False
        for label, window, threshold in CONFIGS:
            firing = []
            first = None
            for rule in RULES:
                fired, idx, window_events = fires_detail(
                    events, rule, window, threshold)
                if not fired:
                    continue
                firing.append(rule)
                if first is None:
                    first = (rule, idx, window_events)
            if first is None:
                print(f"  {stem} [{label}]: no rule fired")
                continue
            any_fire = True
            rule, idx, window_events = first
            print(f"  {stem} [{label}]: firing rules = "
                  f"{', '.join(firing)}; first = {rule} at event #{idx}")
            for ev in window_events[-12:]:
                print("    " + ev.raw)
        if not any_fire:
            print(f"  {stem}: no rule fired on either config")

    print("\n" + "=" * 78)
    print("CAPTURED BENIGN + COPY-CONTROL R8 DISTINCT-PATH MARGIN")
    print("=" * 78)
    print("maxR6 = largest number of distinct R6g2 evidence paths in any single")
    print("window; maxAlert = the same count after R8's high-entropy filter")
    print("(scored-high or n/a only), i.e. the value R8 compares to its need.")
    print(f"{'log':26s} {'config':10s} {'maxR6':>6s} {'maxAlert':>8s} "
          f"{'R8a need':>8s} {'R8b need':>8s} {'R8a':>5s} {'R8b':>5s}")
    for stem, _, events in captured:
        if not stem.startswith(BENIGN_OR_CONTROL_STEMS):
            continue
        for label, window, threshold in CONFIGS:
            best, _ = max_distinct_paths(events, window)
            alert_best, _ = max_alert_distinct_paths(events, window)
            need_a = _r8_required(threshold, 3)
            need_b = _r8_required(threshold, 2)
            fire_a = "FIRE" if fires(events, "R8a", window, threshold) else "not"
            fire_b = "FIRE" if fires(events, "R8b", window, threshold) else "not"
            print(f"{stem:26s} {label:10s} {best:6d} {alert_best:8d} "
                  f"{need_a:8d} {need_b:8d} {fire_a:>5s} {fire_b:>5s}")

    captured_rows = summarize_captured(captured)
    print_matrix("CAPTURED RULE MATRIX (FIRE count / logs)", captured_rows)

    print("\n" + "=" * 78)
    print("TRACKED LOGS (results/monitor_logs)")
    print("=" * 78)
    families = summarize_tracked(tracked_dir)
    total_logs = sum(c["logs"] for c in families.values())
    total_rename = sum(c["rename"] for c in families.values())
    total_delete = sum(c["delete"] for c in families.values())
    print(f"logs={total_logs}  rename_events={total_rename}  "
          f"delete_events={total_delete}")

    print("\nRENAME / DELETE counts and benign-prefix R5 check per family")
    print(f"{'family':44s} {'logs':>4s} {'ren':>5s} {'del':>5s} "
          f"{'destrLogs':>9s} {'prefR5a':>7s} {'prefR5b':>7s} "
          f"{'hiPref5a':>8s} {'hiPref5b':>8s}")
    for name, cells in sorted(families.items()):
        print(f"{name:44s} {cells['logs']:4d} {cells['rename']:5d} "
              f"{cells['delete']:5d} {cells['destructive_logs']:9d} "
              f"{cells['prefix_r5a']:7d} {cells['prefix_r5b']:7d} "
              f"{cells['hiprefix_r5a']:8d} {cells['hiprefix_r5b']:8d}")

    tracked_rows = [(name, cells) for name, cells in sorted(families.items())]
    print_matrix("TRACKED RULE MATRIX (FIRE count / logs)", tracked_rows)

    print("\n" + "=" * 78)
    print("TRACKED R8 DISTINCT-PATH MARGIN (max over the family's logs)")
    print("=" * 78)
    print("results/monitor_logs holds attack logs only (benign_heavy_attack*,")
    print("bcopy*); there is no pure benign or control log in this set. The")
    print("bcopy* logs do contain a benign copy prefix before the attack.")
    print(f"{'family':44s} {'config':16s} {'maxR6':>6s} {'maxAlert':>8s} "
          f"{'R8a need':>8s} {'R8b need':>8s} {'R8a':>9s} {'R8b':>9s}")
    for name, cells in sorted(families.items()):
        for label, window, threshold in CONFIGS:
            best = cells[("maxdist", label)]
            alert_best = cells[("maxalert", label)]
            need_a = _r8_required(threshold, 3)
            need_b = _r8_required(threshold, 2)
            fire_a, total_a = cells[(label, "R8a")]
            fire_b, total_b = cells[(label, "R8b")]
            print(f"{name:44s} {label:16s} {best:6d} {alert_best:8d} "
                  f"{need_a:8d} {need_b:8d} "
                  f"{fire_a:4d}/{total_a:<4d} {fire_b:4d}/{total_b:<4d}")

    print("\n" + "=" * 78)
    print("PLAIN SUMMARY")
    print("=" * 78)
    print("Captured scenarios: FIRE means the rule would alert somewhere in "
          "the log.")
    for name, cells in captured_rows:
        for label, _window, _threshold in CONFIGS:
            parts = []
            for rule in RULES:
                fire, total = cells[(label, rule)]
                parts.append(
                    f"{rule}={'FIRE' if fire == total and total else 'NOT'}")
            print(f"  {name:20s} {label}: " + "  ".join(parts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
