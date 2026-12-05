"""Local failover experiments. Operates only on this Compose project's three named services."""
import datetime, hashlib, json, os, random, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path
import workload_contract

ROOT=('http://127.0.0.1:'+__import__('os').environ.get('LAB_DASHBOARD_PORT','8765'))
SEED=20261114
n=int(sys.argv[1]) if len(sys.argv)>1 else 2
if not 1 <= n <= 20: raise SystemExit('sessions per load must be between 1 and 20')
running=set(subprocess.check_output(['docker','compose','ps','--status','running','--services'],text=True).split())
if not {'app','client','dpi','relay','relay_backup','exit','control'} <= running:
    raise SystemExit('All laboratory services must already be running; no service was stopped')

def call(path, body):
    req=urllib.request.Request(ROOT+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':ROOT})
    with urllib.request.urlopen(req,timeout=30) as r: return json.load(r)
def compose(*args):
    subprocess.run(['docker','compose',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
def exec_python(role, script, *args):
    p=subprocess.run(['docker','compose','exec','-T',role,'python','-c',script,*args],check=True,capture_output=True,text=True,timeout=60)
    return json.loads(p.stdout)
def check(name, value):
    checks[name]=bool(value); print(name, 'PASS' if value else 'FAIL',flush=True)

def probe(variant, load): return call('/single',{'kind':'vpn','variant':variant,'load':load})
def run_scenario(name,variant='h2-failover'):
    tasks=[load for load in workload_contract.LOADS for _ in range(n)]
    random.Random(SEED).shuffle(tasks)
    rows=[probe(variant,load) for load in tasks]
    all_rows[name]=rows
    return rows

def pct(vals, p):
    if len(vals)<(20 if p==.95 else 2): return None
    vals=sorted(vals); return vals[round((len(vals)-1)*p)]
def summary(rows):
    observed=[r['observer'] for r in rows if r.get('observer')]
    ok=[r for r in rows if r['outcome']=='success']
    attempts=[a for r in rows for a in r['attempts']]
    connect=[r['connect_ms'] for r in ok if r['connect_ms'] is not None]
    lat=[a['latency_ms'] for a in attempts if a['outcome']=='success']
    elapsed=sum(r['latency_ms'] for r in ok)/1000
    return {'sessions':len(rows),'success':len(ok),'errors':len(rows)-len(ok),'path_primary':sum(r.get('path')=='primary' for r in rows),'path_backup':sum(r.get('path')=='backup' for r in rows),'path_unknown':sum(not r.get('path') for r in rows),'http_attempts':len(attempts),'http_success':sum(a['outcome']=='success' for a in attempts),'connect_n':len(connect),'connect_p50_ms':pct(connect,.5),'connect_p95_ms':pct(connect,.95),'request_n':len(lat),'request_p50_ms':pct(lat,.5),'request_p95_ms':pct(lat,.95),'useful_up_bytes':sum(r['useful_up'] for r in ok) if ok else None,'useful_down_bytes':sum(r['useful_down'] for r in ok) if ok else None,'useful_down_bytes_per_second':round(sum(r['useful_down'] for r in ok)/elapsed,2) if elapsed else None,'dpi_observed':len(observed),'dpi_up_bytes':sum(o['up_bytes'] for o in observed) if observed else None,'dpi_down_bytes':sum(o['down_bytes'] for o in observed) if observed else None}

checks={}; all_rows={}; stopped=set(); recovery=None; held_result=None; completed=False
paths=[Path('state/dpi/config.json'),Path('state/client/config.json')]
saved=[p.read_bytes() if p.exists() else None for p in paths]
held=None
runtime={}
try:
    runtime=exec_python('app', """import importlib.metadata, json, lab
print(json.dumps({'dependencies': {name: importlib.metadata.version(name) for name in ('h2','hpack','hyperframe')},
                  'rule_version': lab.RULE_VERSION}))""")

    hashes=exec_python('app',"import hashlib,json; print(json.dumps({n:hashlib.sha256(open('/lab/'+n,'rb').read()).hexdigest() for n in ('lab.py','h2_tunnel.py','workload_contract.py')}))")
    expected={n:hashlib.sha256(Path('lab',n).read_bytes()).hexdigest() for n in hashes}
    if hashes!=expected: raise RuntimeError('running app code does not match source')
    client_hashes=exec_python('client',"import hashlib,json; print(json.dumps({n:hashlib.sha256(open('/lab/'+n,'rb').read()).hexdigest() for n in ('lab.py','h2_tunnel.py','workload_contract.py')}))")
    if hashes!=client_hashes: raise RuntimeError('client code does not match app')
    call('/mode',{'mode':'pass'})
    base=run_scenario('single_primary','h2')
    check('single_primary',all(r['outcome']=='success' and r.get('path')=='primary' and r.get('observer',{}).get('listen_port')==8000 for r in base))
    normal=run_scenario('two_paths_normal')
    check('primary_through_dpi',all(r['outcome']=='success' and r.get('path')=='primary' and r.get('observer',{}).get('destination')==(__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.143.3:9000') for r in normal))
    # Establish a real keep-alive request before stopping the relay. No application
    # retry is performed on this socket after the relay is stopped.
    paths[1].write_text(json.dumps({'transport':'h2-failover'}))
    hold_script=r'''import socket,sys
s=socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.141.3'),1080),timeout=5); s.settimeout(8)
def exact(n):
 b=b''
 while len(b)<n:
  x=s.recv(n-len(b))
  if not x: raise EOFError()
  b+=x
 return b
s.sendall(b'\x05\x01\x00'); assert exact(2)==b'\x05\x00'
s.sendall(b'\x05\x01\x00\x03\x07control'+(11000).to_bytes(2,'big')); assert exact(10)[1]==0
s.sendall(b'GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
b=b''
while b'\r\n\r\n' not in b: b+=s.recv(4096)
h,b=b.split(b'\r\n\r\n',1); length=int(next(x.split(b':',1)[1] for x in h.split(b'\r\n') if x.lower().startswith(b'content-length:')))
while len(b)<length: b+=s.recv(4096)
assert b[:length]==b'Local control resource.\n'
print('READY',flush=True); sys.stdin.readline()
try:
 s.sendall(b'GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
 data=s.recv(4096); print('RESPONSE' if data.startswith(b'HTTP/1.1 200') else 'CLOSED',flush=True)
except (OSError,EOFError): print('CLOSED',flush=True)
s.close()'''
    held=subprocess.Popen(['docker','compose','exec','-T','app','python','-u','-c',hold_script],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    if held.stdout.readline().strip()!='READY': raise RuntimeError('held connection did not establish')
    compose('stop','relay'); stopped.add('relay'); failure_confirmed=time.monotonic()
    first=probe('h2-failover','short'); recovery=round((time.monotonic()-failure_confirmed)*1000,2)
    held.stdin.write('continue\n'); held.stdin.flush(); held_output,held_err=held.communicate(timeout=15); held_result=held_output.strip(); held=None
    check('open_session_closed',held_result=='CLOSED')
    backup=run_scenario('primary_failed'); backup.insert(0,first)
    check('backup_through_dpi',all(r['outcome']=='success' and r.get('path')=='backup' and r.get('observer',{}).get('destination')==(__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.146.3:9000') for r in backup))
    check('recovery_first_success',first['outcome']=='success' and first.get('path')=='backup')
    compose('start','relay'); stopped.remove('relay'); time.sleep(1)
    restored=run_scenario('primary_restored')
    check('primary_returns_next_connection',all(r['outcome']=='success' and r.get('path')=='primary' for r in restored))
    compose('stop','relay_backup'); stopped.add('relay_backup')
    backup_down=run_scenario('backup_failed')
    check('backup_failure_primary_works',all(r['outcome']=='success' and r.get('path')=='primary' for r in backup_down))
    compose('stop','relay'); stopped.add('relay')
    t=time.monotonic(); both=run_scenario('both_failed'); both_elapsed=time.monotonic()-t
    check('both_failed_bounded',all(r['outcome']!='success' and r['session_duration_ms']<7500 for r in both))
    compose('start','relay'); stopped.remove('relay'); compose('start','relay_backup'); stopped.remove('relay_backup'); time.sleep(1)
    compose('stop','exit'); stopped.add('exit')
    exit_down=run_scenario('common_exit_failed')
    check('common_exit_failure',all(r['outcome']!='success' and r['session_duration_ms']<7500 for r in exit_down))
    compose('start','exit'); stopped.remove('exit'); time.sleep(1)
    restored_exit=probe('h2-failover','short'); check('common_exit_restored',restored_exit['outcome']=='success' and restored_exit.get('path')=='primary')
    check('external_destination_rejected',call('/restricted',{}).get('rejected'))
    check('app_direct_bypass_rejected',all(v=='unreachable' for v in call('/bypass',{}).values()))
    auth_script=r'''import json,socket,ssl,h2_tunnel
out={}
for port in (8000,8002):
 def attempt(cert=True,trust=True,name='localhost'):
  try:
   ctx=ssl.create_default_context(cafile='/certs/ca.crt' if trust else None)
   if cert: ctx.load_cert_chain('/certs/client.crt','/certs/client.key')
   ctx.set_alpn_protocols(['h2'])
   with ctx.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'),port),timeout=3),server_hostname=name) as s:
    h=h2_tunnel.setup(s,True); h2_tunnel.wait_headers(s,h,True); return 'accepted'
  except ssl.SSLCertVerificationError: return 'server_cert_rejected'
  except (OSError,EOFError,ValueError,ssl.SSLError): return 'rejected'
 out[str(port)]={'valid':attempt(),'missing_client':attempt(cert=False),'wrong_name':attempt(name='wrong.invalid'),'untrusted_server':attempt(trust=False)}
print(json.dumps(out))'''
    auth=exec_python('client',auth_script)
    for port,result in auth.items():
        check('authentication_'+port,result=={'valid':'accepted','missing_client':'rejected','wrong_name':'server_cert_rejected','untrusted_server':'server_cert_rejected'})
    with tempfile.TemporaryDirectory(prefix='stage5-auth-',dir='state/results') as temp:
        subprocess.run(['python3','lab/certs.py'],env={**os.environ,'LAB_SECRETS_DIR':temp+'/secrets'},check=True,stdout=subprocess.DEVNULL)
        certdir='/results/'+Path(temp).name+'/secrets/client'
        bad_script=r'''import json,socket,ssl,sys,h2_tunnel
out={}
for port in (1082,1083):
 try:
  ctx=ssl.create_default_context(cafile='/ca.crt'); ctx.load_cert_chain(sys.argv[1]+'/client.crt',sys.argv[1]+'/client.key'); ctx.set_alpn_protocols(['h2'])
  with ctx.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.141.3'),port),timeout=3),server_hostname='localhost') as s:
   h=h2_tunnel.setup(s,True); h2_tunnel.wait_headers(s,h,True)
  out[str(port)]='accepted'
 except (OSError,EOFError,ValueError,ssl.SSLError): out[str(port)]='rejected'
print(json.dumps(out))'''
        bad=exec_python('app',bad_script,certdir)
        check('untrusted_client_both_paths',bad=={'1082':'rejected','1083':'rejected'})
    for role in ('dpi','relay','relay_backup'):
        result=subprocess.run(['docker','compose','exec','-T',role,'sh','-c','test ! -e /certs'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        check(role+'_has_no_certificates',result.returncode==0)
    completed=True
finally:
    if held is not None:
        held.kill(); held.communicate()
    for role in list(stopped):
        try: compose('start',role)
        except (subprocess.SubprocessError,OSError): pass
    for p,data in zip(paths,saved):
        if data is None: p.unlink(missing_ok=True)
        else:
            tmp=p.with_name('config.stage5.restore'); tmp.write_bytes(data); os.replace(tmp,p)
    check('configuration_restored',all((p.read_bytes() if p.exists() else None)==v for p,v in zip(paths,saved)))
    load_details = {name: {'body_bytes': len(workload_contract.BODIES[spec['path']]),
                           'requests': spec['requests']}
                    for name, spec in workload_contract.LOADS.items()}
    for name, spec in workload_contract.LOADS.items():
        if spec['pause_seconds']:
            load_details[name]['pause_seconds'] = spec['pause_seconds']
    report={'status':'ok' if completed and checks and all(checks.values()) else 'fail','time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'seed':SEED,'seed_controls':'order of loads only','per_load':n,'loads':load_details,'workload_spec_sha256':workload_contract.SPEC_SHA256,'rule_version':runtime.get('rule_version'),'mode':'pass','code_sha256':hashlib.sha256(Path('lab/lab.py').read_bytes()).hexdigest(),'h2_tunnel_sha256':hashlib.sha256(Path('lab/h2_tunnel.py').read_bytes()).hexdigest(),'compose_sha256':hashlib.sha256(Path('compose.yaml').read_bytes()).hexdigest(),'method':'monotonic time after docker compose stop relay returns until first complete, verified short response on backup; includes test and observer matching overhead','recovery_ms':recovery,'open_session':held_result,'checks':checks,'summary':{k:summary(v) for k,v in all_rows.items()},'by_load':{k:{load:summary([r for r in v if r['load']==load]) for load in workload_contract.LOADS} for k,v in all_rows.items()},'sessions':all_rows,'ip_packet_loss':None}
    report['runner_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report['requirements_sha256']=hashlib.sha256(Path('requirements.txt').read_bytes()).hexdigest()
    report['dependencies']=runtime.get('dependencies')
    out=Path('state/results/stage5-latest.json')
    # Keep only a bounded set of reports created by this stage; earlier archives untouched.
    out.write_text(json.dumps({k:v for k,v in report.items() if k!='sessions'},ensure_ascii=False,indent=2))
    archive=Path('state/results')/('stage5-run.'+str(time.time_ns())+'.json'); archive.write_text(json.dumps(report,ensure_ascii=False,indent=2))
    for old in sorted(out.parent.glob('stage5-run.*.json'),reverse=True)[10:]: old.unlink()
    print('report',archive,flush=True)
if not checks or not all(checks.values()): raise SystemExit(1)
