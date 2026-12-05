"""Three local relay stop/start cycles; do not run against another Compose project."""
import json, os, subprocess, time, urllib.request
from pathlib import Path

root=('http://127.0.0.1:'+__import__('os').environ.get('LAB_DASHBOARD_PORT','8765'))
paths=[Path('state/dpi/config.json'),Path('state/client/config.json')]
saved=[p.read_bytes() if p.exists() else None for p in paths]

def compose(*args):
    subprocess.run(['docker','compose',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
def call(path,body):
    request=urllib.request.Request(root+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':root})
    with urllib.request.urlopen(request,timeout=30) as response: return json.load(response)
def probe(): return call('/single',{'kind':'vpn','variant':'h2-failover','load':'short'})
def check(row,path):
    if row.get('outcome')!='success' or row.get('path')!=path or not row.get('observer'):
        raise RuntimeError('verified local probe failed')

running=set(subprocess.check_output(['docker','compose','ps','--status','running','--services'],text=True).split())
if not {'app','client','dpi','relay','relay_backup','exit','control','dashboard'} <= running:
    raise SystemExit('Required laboratory services must already be running')
stopped=False; durations=[]
try:
    call('/mode',{'mode':'pass'})
    for _ in range(3):
        check(probe(),'primary')
        stopped=True; compose('stop','relay'); started=time.monotonic()
        row=probe(); duration=round((time.monotonic()-started)*1000,2); check(row,'backup'); durations.append(duration)
        compose('start','relay'); stopped=False
        time.sleep(1); check(probe(),'primary')
finally:
    try:
        if stopped: compose('start','relay')
    finally:
        for path,data in zip(paths,saved):
            if data is None: path.unlink(missing_ok=True)
            else:
                temporary=path.with_name('config.security-switch.restore'); temporary.write_bytes(data); os.replace(temporary,path)
        if any((path.read_bytes() if path.exists() else None)!=data for path,data in zip(paths,saved)):
            raise RuntimeError('could not restore original settings')
print(json.dumps({'cycles':len(durations),'recovery_ms':durations,'settings_restored':True},ensure_ascii=False))
