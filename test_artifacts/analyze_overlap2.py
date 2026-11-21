import json
import os

with open('stress_test_overlap1/stress_results.json') as f:
    data = json.load(f)

for cycle in data['cycles']:
    cnum = cycle['cycle']
    print(f"=== Cycle {cnum} ===")
    
    copies = {}
    for cw in cycle['copy_windows']:
        key = cw['file']
        if key not in copies:
            copies[key] = []
        copies[key].append(cw)
    
    for m in cycle['modifications']:
        if m['overlaps_copy']:
            cw_file = m['overlapped_copy_file']
            if cw_file in copies:
                cw = None
                for c in copies[cw_file]:
                    if c['start'] <= m['timestamp'] <= c['end']:
                        cw = c
                        break
                
                if cw:
                    status = "SUCCESS" if cw['success'] else "FAILED"
                    mismatch = " SIZE_MISMATCH" if cw['size_mismatch'] else ""
                    fname = os.path.basename(cw_file)
                    print(f"  {m['operation']:10s} {m['file']:20s} -> copy of {fname:20s} {status}{mismatch} (attempt {cw['attempt']})")