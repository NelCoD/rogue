import json, os, sys, urllib.request
from pathlib import Path

if sys.argv[1]=='compare':
    files=sys.argv[2:] or [str(p) for p in sorted([*Path('state/results').glob('run.*.json'),*Path('state/results').glob('run-v4.*.json'),*Path('state/results').glob('run-h2.*.json'),*Path('state/results').glob('run-41.*.json'),*Path('state/results').glob('run-5.*.json')],key=lambda p:p.stat().st_mtime)[-2:]]
    if len(files)<2: raise SystemExit('Укажите два отчёта или выполните два новых прогона')
    for name in files:
        with open(name) as f: r=json.load(f)
        print(json.dumps({'file':name,'time':r.get('time'),'status':r.get('status'),'seed':r.get('seed'),'rules':r.get('rule_version'),'code_sha256':r.get('code_sha256',r.get('code_provenance',{}).get('lab_py_sha256')),'summary':r.get('summary')},ensure_ascii=False,indent=2))
    raise SystemExit(0)
root='http://127.0.0.1:'+os.environ.get('LAB_DASHBOARD_PORT','8765')
url=root+'/run'
body={'size':sys.argv[1], 'seed':int(sys.argv[2])}
if len(sys.argv)>3: body['per_group']=int(sys.argv[3])
req=urllib.request.Request(url,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':root})
with urllib.request.urlopen(req,timeout=600) as response: report=json.load(response)
print(json.dumps({k:v for k,v in report.items() if k!='sessions'},indent=2,ensure_ascii=False))
if report.get('status')!='ok': sys.exit(1)
