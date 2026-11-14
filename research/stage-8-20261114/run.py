"""Serial, mixed local experiment. Run only against the dedicated stage-8 copy."""
import argparse, json, os, random, subprocess, time
from pathlib import Path

p=argparse.ArgumentParser(); p.add_argument('base',type=Path); p.add_argument('output',type=Path); p.add_argument('--seed',type=int,required=True); p.add_argument('--per-cell',type=int,default=10)
a=p.parse_args(); base=a.base.resolve(); output=a.output.resolve()
if base != Path('/private/tmp/rogue-stage8-20261114') or not 1<=a.per_cell<=20: raise SystemExit('Unexpected lab or sample count')
if output.exists(): raise SystemExit('Choose a new result file')
if not output.name.startswith('mixed-') or output.suffix!='.json': raise SystemExit('Result name must be mixed-*.json')
if len(list(output.parent.glob('mixed-*.json'))) >= 10: raise SystemExit('Result history limit reached; preserve or move existing files before another run')
compose=['docker','compose','-f','compose.yaml','-f','image.yaml','-f','xray7.yaml']
groups=('tls','h2','xray','https','https_h2','https_no_alpn'); loads=('short','large','sequential','long')
probe=r'''import json,socket,sys,lab
name,load=sys.argv[1:]
if name=='xray':
 original=lab.connect; original_write=lab.writejson
 lab.writejson=lambda path,data: None if str(path)=='/client/config.json' else original_write(path,data)
 class Adapter:
  def __init__(self,sock): self.sock=sock
  def __getattr__(self,name): return getattr(self.sock,name)
  def __enter__(self): return self
  def __exit__(self,*args): return self.sock.__exit__(*args)
  def sendall(self,data):
   if data==b'\x05\x01\x00\x03\x07control'+(11000).to_bytes(2,'big'): data=b'\x05\x01\x00\x01'+socket.inet_aton('10.240.145.3')+(11000).to_bytes(2,'big')
   return self.sock.sendall(data)
 def connect(host,port):
  if (host,port)==('10.240.141.3',1080): return Adapter(original('10.240.141.4',1080))
  return original(host,port)
 lab.connect=connect
 r=lab.request('vpn','baseline',load)
else:
 kind,variant={'tls':('vpn','baseline'),'h2':('vpn','h2'),'https':('https','baseline'),'https_h2':('https_h2','baseline'),'https_no_alpn':('https_no_alpn','baseline')}[name]
 r=lab.measured(kind,variant,load)
print(json.dumps(r))'''
paths=[base/'state/dpi/config.json',base/'state/dpi-xray7/config.json',base/'state/client/config.json']
original={path:path.read_bytes() if path.exists() else None for path in paths}
def restore():
 for path,data in original.items():
  if data is None: path.unlink(missing_ok=True)
  else:
   temp=path.with_suffix('.stage8-restore'); temp.write_bytes(data); os.replace(temp,path)
def save(report):
 temp=output.with_suffix(output.suffix+'.tmp'); temp.write_text(json.dumps(report,indent=2)+'\n'); os.replace(temp,output)
def xray_events():
 path=base/'state/dpi-xray7/events-5.jsonl'
 try:return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
 except FileNotFoundError:return []
tasks=[(g,l) for g in groups for l in loads for _ in range(a.per_cell)]; random.Random(a.seed).shuffle(tasks)
report={'seed':a.seed,'per_cell':a.per_cell,'seed_controls':'task order only','rule_version':'lab-rules-v4','sessions':[],'status':'incomplete'}
try:
 cfg={'mode':'fingerprint_observe','blocked':'10.240.143.3','allow':['10.240.143.3'],'delay_ms':0,'max_hello_bytes':1024,'rule_version':'lab-rules-v4'}
 for path in paths[:2]:path.write_text(json.dumps(cfg))
 for i,(group,load) in enumerate(tasks,1):
  proc=subprocess.run(compose+['exec','-T','app','python','-c',probe,group,load],cwd=base,text=True,capture_output=True,timeout=45)
  if proc.returncode: raise RuntimeError(f'probe process failed for {group}/{load}, exit {proc.returncode}')
  row=json.loads(proc.stdout); row['group']=group
  if group=='xray':
   began=row.pop('_began'); row.pop('_port',None); matches=[]
   for _ in range(140):
    matches=[e for e in xray_events() if e.get('time',0)>=began and e.get('listen_port')==8000]
    if matches: break
    time.sleep(.05)
   if len(matches)==1:
    row['observer']=matches[0]
    if matches[0]['action']=='blocked':
     row['outcome']='blocked'
     if row['attempts'] and row['attempts'][-1]['outcome']=='error':row['attempts'][-1]['outcome']='blocked'
   row['observer_matches']=len(matches)
  report['sessions'].append(row); save(report)
  print(f'{i}/{len(tasks)} {group}/{load}: {row["outcome"]}, observation={"observer" in row}',flush=True)
  if 'observer' not in row:
   raise RuntimeError('Observer did not produce one unambiguous completed event; stopping before the next task')
 report['status']='complete'; save(report)
finally: restore()
