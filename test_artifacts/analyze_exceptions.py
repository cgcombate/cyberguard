import json
import os

with open('stress_test_exceptions/stress_results.json') as f:
    data = json.load(f)

# Track exceptions per cycle
exc_counts = {}
self_rename_exceptions = []

for cycle in data['cycles']:
    cnum = cycle['cycle']
    print(f"=== Cycle {cnum} ===")
    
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
                    typ = 'SELF' if is_self else 'CROSS'
                    fname = os.path.basename(cw_file)
                    status = 'SUCCESS' if cw['success'] else 'FAILED'
                    mismatch = ' SIZE_MISMATCH' if cw['size_mismatch'] else ''
                    print(f"  [{typ}] {m['operation']:10s} {m['file']:20s} -> copy of {fname:20s} {status}{mismatch} (attempt {cw['attempt']})")
                    
                    if is_self and m['operation'] == 'rename':
                        # Check for exceptions in this copy window
                        for detail in data.get('concurrent', {}).get('details', []):
                            if detail.get('event') == 'exception_caught':
                                if detail.get('file', '').endswith(fname):
                                    if detail['timestamp'] >= cw['start'] and detail['timestamp'] <= cw['end']:
                                        print(f"    *** EXCEPTION CAUGHT: {detail['exception_type']}: {detail['exception_msg']} (attempt {detail['attempt']})")
                                        self_rename_exceptions.append(detail)

print("\n=== EXCEPTION COUNTS ===")
for cycle in data['cycles']:
    for detail in data.get('concurrent', {}).get('details', []):
        if detail.get('event') == 'exception_caught':
            exc = detail['exception_type']
            exc_counts[exc] = exc_counts.get(exc, 0) + 1

for exc, count in sorted(exc_counts.items()):
    print(f"  {exc}: {count}")

print(f"\nSelf-rename overlaps with exceptions: {len(self_rename_exceptions)}")
for exc in self_rename_exceptions:
    print(f"  {exc}")