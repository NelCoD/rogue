"""Separate Go TLS HTTPS control; each request uses a new upstream TLS session."""
import json, os, random, subprocess, sys, time
from pathlib import Path
base=Path('/private/tmp/rogue-stage8-20261114'); out=Path(sys.argv[1]).resolve()
if out.exists(): raise SystemExit('Choose a new output')
if not out.name.startswith('caddy-') or out.suffix!='.json': raise SystemExit('Result name must be caddy-*.json')
if len(list(out.parent.glob('caddy-*.json'))) >= 10: raise SystemExit('Result history limit reached; preserve or move existing files before another run')
compose=['docker','compose','-f','compose.yaml','-f','image.yaml','-f','xray7.yaml','-f','caddy8.yaml']
probe=r'''import http.client,json,sys,time,lab
load=sys.argv[1]; start=time.monotonic(); began=time.time(); result={'load':load,'outcome':'error','first_verified_ms':None,'session_duration_ms':None,'useful_down':0,'useful_up':None}
try:
 c=http.client.HTTPConnection('10.240.141.5',8088,timeout=8); c.request('GET',lab.LOADS[load]['path']); response=c.getresponse(); body=response.read()
 if response.status!=200 or body!=lab.BODIES[lab.LOADS[load]['path']]: raise ValueError('response mismatch')
 result.update(outcome='success',first_verified_ms=(time.monotonic()-start)*1000,useful_down=len(body))
except (OSError,ValueError): pass
finally:
 c.close(); result['session_duration_ms']=(time.monotonic()-start)*1000
result['_began']=began
print(json.dumps(result))'''
paths=[base/'state/dpi/config.json']; originals={p:p.read_bytes() if p.exists() else None for p in paths}
def readlines(path):
 try:return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
 except FileNotFoundError:return []
def save():
 tmp=out.with_suffix('.tmp'); tmp.write_text(json.dumps(report,indent=2)+'\n'); os.replace(tmp,out)
report={'seed':314159,'seed_controls':'short/large task order','group':'caddy-go-tls','rule_version':'lab-rules-v4','status':'incomplete','sessions':[]}
try:
 paths[0].write_text(json.dumps({'mode':'fingerprint_observe','blocked':'10.240.143.3','allow':['10.240.143.3'],'delay_ms':0,'max_hello_bytes':1024,'rule_version':'lab-rules-v4'}))
 tasks=['short']*20+['large']*20; random.Random(314159).shuffle(tasks)
 for i,load in enumerate(tasks,1):
  proc=subprocess.run(compose+['exec','-T','app','python','-c',probe,load],cwd=base,text=True,capture_output=True,check=True,timeout=45); row=json.loads(proc.stdout); began=row.pop('_began')
  matches=[]
  for _ in range(140):
   mappings=[x for x in readlines(base/'state/client/connections-5.jsonl') if x.get('in_ip')=='10.240.141.5' and x.get('client_port')==1081 and x['time']>=began]
   events=readlines(base/'state/dpi/events-5.jsonl'); matches=[e for e in events for m in mappings if e.get('source_port')==m['out_port'] and e.get('listen_port')==m['dpi_port'] and e['time']>=began]
   if matches: break
   time.sleep(.05)
  if len(matches)==1: row['observer']=matches[0]
  row['observer_matches']=len(matches); report['sessions'].append(row); save(); print(f'{i}/40 {load}: {row["outcome"]} observation={len(matches)}',flush=True)
  if len(matches)!=1: raise RuntimeError('Observer event missing or ambiguous; stopping before the next task')
 report['status']='complete'; save()
finally:
 for path,data in originals.items():
  if data is None:path.unlink(missing_ok=True)
  else:
   tmp=path.with_suffix('.restore'); tmp.write_bytes(data); os.replace(tmp,path)
