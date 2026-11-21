import json

with open('stress_test_exceptions/stress_results.json') as f:
    data = json.load(f)

for cycle in data['cycles']:
    cnum = cycle['cycle']
    for cw in cycle['copy_windows']:
        if cw.get('size_mismatch') or not cw['success']:
            fname = cw['file'].split('\\')[-1]
            print(f"Cycle {cnum}: {fname} success={cw['success']} mismatch={cw['size_mismatch']} attempt={cw['attempt']}")