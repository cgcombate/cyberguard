import urllib.request, json
try:
    d = urllib.request.urlopen('http://127.0.0.1:5000/api/status').read()
    j = json.loads(d)
    print('API Status OK')
    print(f'  active_alerts: {j["active_alerts"]}')
    print(f'  backup_interval_minutes: {j["backup_interval_minutes"]}')
    print(f'  total_snapshots: {j["total_snapshots"]}')
    print(f'  components:')
    for c in j['components']:
        print(f'    {c["component"]}: {c["state"]}')
except Exception as e:
    print(f'API Error: {e}')