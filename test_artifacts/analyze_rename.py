import json
import os

with open('stress_test_final/stress_results.json') as f:
    data = json.load(f)

# Find self-rename overlaps
for cycle in data['cycles']:
    cnum = cycle['cycle']
    copies = {}
    for cw in cycle['copy_windows']:
        key = cw['file']
        copies.setdefault(key, []).append(cw)
    for m in cycle['modifications']:
        if m['overlaps_copy']:
            cw_file = m['overlapped_copy_file']
            if cw_file in copies:
                cw = next((c for c in copies[cw_file] if c['start'] <= m['timestamp'] <= c['end']), None)
                if cw:
                    is_self = m['file'] == os.path.basename(cw_file)
                    if is_self and m['operation'] == 'rename':
                        fname = os.path.basename(cw_file)
                        status = 'SUCCESS' if cw['success'] else 'FAILED'
                        mismatch = ' SIZE_MISMATCH' if cw['size_mismatch'] else ''
                        print(f'Cycle {cnum}: [SELF-RENAME] {m["file"]:20s} -> copy of {fname:20s} {status}{mismatch} (attempt {cw["attempt"]})')
                        # Check for exceptions on this file
                        for d in data.get('concurrent', {}).get('details', []):
                            if d.get('event') == 'exception_caught' and d.get('file', '').endswith(fname):
                                if d.get('timestamp', 0) >= cw['start'] and d.get('timestamp', 0) <= cw['end']:
                                    print(f'  *** EXCEPTION: {d["exception_type"]}: {d["exception_msg"]} (attempt {d["attempt"]})')