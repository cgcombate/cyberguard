import json

with open('stress_test_overlap1/stress_results.json') as f:
    data = json.load(f)

for cycle in data['cycles']:
    cnum = cycle['cycle']
    print(f"Cycle {cnum}:")
    for m in cycle['modifications']:
        if m['overlaps_copy']:
            print(f'  {m["operation"]:10s} {m["file"]} overlaps copy of {m["overlapped_copy_file"]}')
    
    # Count by operation
    ops = {}
    for m in cycle['modifications']:
        if m['overlaps_copy']:
            ops[m['operation']] = ops.get(m['operation'], 0) + 1
    print(f"  Overlap by type: {ops}")