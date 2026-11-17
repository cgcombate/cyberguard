import csv, sys
from collections import deque
from datetime import datetime

def load(p):
    rows = []
    with open(p, newline="") as f:
        for r in csv.DictReader(f):
            ent = (r["entropy"] or "").strip()
            rows.append({
                "dt": datetime.fromisoformat(r["timestamp"]),
                "type": r["event_type"],
                "ext": r["extension"],
                "ent": float(ent) if ent else None,
            })
    return rows

def diag(path, window=10, threshold=15, ent_thr=7.5, max_ext=3):
    rows = [r for r in load(path) if r["type"] != "deleted"]
    w = deque()
    best = None
    near = []
    fired = None
    for r in rows:
        w.append(r)
        t = r["dt"].timestamp()
        while w and t - w[0]["dt"].timestamp() > window:
            w.popleft()
        cnt = len(w)
        if cnt < threshold:
            continue
        exts = {e["ext"] for e in w}
        scored = [e["ent"] for e in w if e["ent"] is not None]
        avg = sum(scored)/len(scored) if scored else 0.0
        rec = (r["dt"], cnt, len(exts), sorted(exts), avg)
        if len(exts) <= max_ext and avg >= ent_thr and fired is None:
            fired = rec
        # best avg among windows that satisfy the funnel
        if len(exts) <= max_ext:
            if best is None or avg > best[4]:
                best = rec
        else:
            near.append(rec)
    return fired, best, near

for name, path in (("run10 (shipped MISS)", sys.argv[1]), ("run1 (shipped HIT)", sys.argv[2])):
    fired, best, near = diag(path)
    print(f"=== {name}")
    if fired:
        print(f"  FIRED at {fired[0].strftime('%H:%M:%S')}: {fired[1]} ev, {fired[2]} ext {fired[3]}, avg {fired[4]:.3f}")
    else:
        print("  never fired")
    if best:
        print(f"  best funnel-passing window: {best[0].strftime('%H:%M:%S')}: {best[1]} ev, {best[2]} ext {best[3]}, avg {best[4]:.3f}")
    if near:
        worst = max(near, key=lambda x: x[1])
        print(f"  largest window blocked by funnel: {worst[0].strftime('%H:%M:%S')}: {worst[1]} ev, {worst[2]} ext {worst[3]}, avg {worst[4]:.3f}")
    print()
