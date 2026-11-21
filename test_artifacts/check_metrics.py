import json

with open('stress_test_exceptions/stress_results.json') as f:
    data = json.load(f)

print("Concurrent metrics:")
cm = data.get('concurrent', {})
for k, v in cm.items():
    if k != 'details':
        print(f"  {k}: {v}")
print(f"  details count: {len(cm.get('details', []))}")

print("\nCycle-level concurrent_metrics:")
for cycle in data['cycles']:
    # Check if cycle has its own metrics
    pass