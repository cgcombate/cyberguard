import json
import os

with open('stress_test_overlap2/stress_results.json') as f:
    data = json.load(f)

total_self_mod = 0
total_self_caught = 0
total_self_silent = 0
total_cross = 0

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
                    mod_file = m['file']
                    is_self = mod_file == os.path.basename(cw_file)
                    status = "SUCCESS" if cw['success'] else "FAILED"
                    mismatch = " SIZE_MISMATCH" if cw['size_mismatch'] else ""
                    typ = "SELF" if is_self else "CROSS"
                    
                    if is_self:
                        total_self_mod += 1
                        if cw['size_mismatch'] or not cw['success']:
                            total_self_caught += 1
                            result = "CAUGHT"
                        else:
                            total_self_silent += 1
                            result = "SILENT!"
                    else:
                        total_cross += 1
                        result = "OK (cross-file)"
                    
                    fname = os.path.basename(cw_file)
                    print(f"  [{typ}] {m['operation']:10s} {mod_file:20s} -> copy of {fname:20s} {status}{mismatch} => {result}")

print(f"\n=== SUMMARY ===")
print(f"Self-modifications (same file):     {total_self_mod}")
print(f"  Caught (size_mismatch/failed):    {total_self_caught}")
print(f"  Silent success (NOT caught):      {total_self_silent}")
print(f"Cross-file modifications:           {total_cross} (expected to succeed)")
print(f"Total overlapping modifications:    {total_self_mod + total_cross}")