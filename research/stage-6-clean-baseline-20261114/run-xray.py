"""Sequential Xray probes using the existing app request generator and DPI rules."""
import json
from pathlib import Path
import random
import subprocess
import sys
import time

base = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(__file__).resolve().parent
out.mkdir(parents=True, exist_ok=True)
if any((out / f'xray-{seed}.json').exists() for seed in (20261114, 8675309)):
    raise SystemExit('Xray reports already exist; choose a fresh output directory')
compose = ['docker', 'compose', '-f', 'compose.yaml', '-f', 'clean-image.yaml', '-f', 'xray-services.yaml']
probe = r'''import json, socket, sys, lab
original=lab.connect
original_write=lab.writejson
lab.writejson=lambda path, data: None if str(path)=='/client/config.json' else original_write(path, data)
class Adapter:
 def __init__(self, sock): self.sock=sock
 def __getattr__(self, name): return getattr(self.sock,name)
 def __enter__(self): return self
 def __exit__(self,*args): return self.sock.__exit__(*args)
 def sendall(self,data):
  if data==b'\x05\x01\x00\x03\x07control'+(11000).to_bytes(2,'big'):
   data=b'\x05\x01\x00\x01'+socket.inet_aton('172.30.145.3')+(11000).to_bytes(2,'big')
  return self.sock.sendall(data)
def connect(host,port):
 if (host,port)==('172.30.141.3',1080): return Adapter(original('172.30.141.4',1080))
 return original(host,port)
lab.connect=connect
r=lab.request('vpn','baseline',sys.argv[1]); print(json.dumps(r))'''
events = base / 'state/dpi-xray/events-5.jsonl'
reports = []
for seed in (20261114, 8675309):
    tasks = [load for load in ('short', 'large', 'sequential', 'long') for _ in range(5)]
    random.Random(seed).shuffle(tasks)
    rows = []
    for load in tasks:
        result = subprocess.run(compose + ['exec', '-T', 'app', 'python', '-c', probe, load], cwd=base,
                                text=True, capture_output=True, timeout=45)
        if result.returncode:
            raise SystemExit(f'probe process failed: {result.returncode}')
        row = json.loads(result.stdout)
        started = row.pop('_began')
        row.pop('_port', None)
        matches = []
        for _ in range(140):
            if events.exists():
                matches = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
                matches = [event for event in matches if event.get('time', 0) >= started and event.get('listen_port') == 8000]
            if matches:
                break
            time.sleep(.05)
        if len(matches) == 1:
            row['observer'] = matches[0]
            if matches[0]['action'] == 'blocked':
                row['outcome'] = 'blocked'
        rows.append(row)
        print(seed, load, row['outcome'], 'observations', len(matches), flush=True)
    summary = subprocess.run(compose + ['exec', '-T', 'app', 'python', '-c',
                             'import lab,json,sys; print(json.dumps(lab.summarize(json.load(sys.stdin))))'],
                             cwd=base, input=json.dumps(rows), text=True, capture_output=True, check=True)
    report = {'solution': 'Xray-core 26.9.9 VLESS/TLS', 'seed': seed, 'seed_controls': 'load order only',
              'rule_version': 'lab-rules-v4', 'per_load': 5, 'summary': json.loads(summary.stdout), 'sessions': rows}
    (out / f'xray-{seed}.json').write_text(json.dumps(report, indent=2) + '\n')
    reports.extend(rows)
if not all(row['outcome']=='success' and 'observer' in row and all(v is not None for v in row['observer']['rules'].values()) for row in reports):
    raise SystemExit(1)
