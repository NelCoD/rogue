import concurrent.futures, json, os, shutil, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path

ROOT=('http://127.0.0.1:'+__import__('os').environ.get('LAB_DASHBOARD_PORT','8765'))
def call(path,data):
    req=urllib.request.Request(ROOT+path,data=json.dumps(data).encode(),headers={'Content-Type':'application/json','Origin':ROOT})
    with urllib.request.urlopen(req,timeout=20) as r: return json.load(r)
def compose(*args): subprocess.run(['docker','compose',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def single(kind='vpn'): return call('/single',{'kind':kind,'variant':'baseline'})
def mode(m,**kw): return call('/mode',{'mode':m,**kw})
def check(name,condition,detail):
    print(name, 'PASS' if condition else 'FAIL', flush=True); outcomes[name]={'passed':condition,'detail':detail}

outcomes={}
with urllib.request.urlopen(ROOT+'/api') as response: original=json.load(response)['config']
dpi_config=Path('state/dpi/config.json')
original_dpi=dpi_config.read_bytes() if dpi_config.exists() else None
client_config=Path('state/client/config.json')
original_client=client_config.read_bytes() if client_config.exists() else None
stopped=set()
try:
    mode('pass'); r=single(); check('vpn pass',r['outcome']=='success',r)
    r=single('https'); check('HTTPS pass',r['outcome']=='success',r)
    r=call('/probe',{}); check('no client certificate',r['server_responded'] and not r['access_granted'],r)
    # Issue an unrelated CA/client identity in an isolated temporary directory.
    with tempfile.TemporaryDirectory(prefix='test-auth-',dir='state/results') as tmp:
        env={**os.environ,'LAB_SECRETS_DIR':tmp+'/secrets'}
        subprocess.run(['python3','lab/certs.py'],env=env,check=True,stdout=subprocess.DEVNULL)
        certdir='/results/'+Path(tmp).name+'/secrets/client'
        script="""import json,ssl,socket
ctx=ssl.create_default_context(cafile='/ca.crt'); ctx.load_cert_chain(%r+'/client.crt',%r+'/client.key')
granted=False; rejected=False
try:
 with ctx.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.141.3'),1082),timeout=4),server_hostname='localhost') as s:
  s.sendall(b'GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n'); granted=s.recv(1024).startswith(b'HTTP/1.1 200')
except (OSError,ssl.SSLError): rejected=True
print(json.dumps({'rejected':rejected,'granted':granted}))""" % (certdir,certdir)
        proc=subprocess.run(['docker','compose','exec','-T','app','python','-c',script],capture_output=True,text=True,check=True,timeout=15)
        r=json.loads(proc.stdout); check('untrusted client certificate',r['rejected'] and not r['granted'],r)
    r=call('/restricted',{}); check('external destination rejected',r['rejected'],r)
    r=call('/badname',{}); check('wrong server name rejected',r['rejected'],r); time.sleep(.3)
    r=call('/bypass',{}); check('app cannot bypass',all(x=='unreachable' for x in r.values()),r)
    mode('block_address'); r=single(); check('address block',r['outcome']=='blocked',r)
    mode('allowlist',allow=[]); r=single(); check('allowlist deny',r['outcome']=='blocked',r)
    mode('allowlist',allow=[(__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.143.3')]); r=single(); check('allowlist permit',r['outcome']=='success',r)
    mode('fingerprint_block'); r=single(); check('fingerprint block',r['outcome']=='blocked',r)
    r=single('https'); check('fingerprint HTTPS ALPN',r['outcome']=='success' and r['observer']['matched'] is False,r)
    r=single('https_no_alpn'); check('fingerprint HTTPS without ALPN false positive',r['outcome']=='blocked' and r['observer']['matched'] is True,r)
    mode('hello_size_block',max_hello_bytes=300); r=single(); check('TLS record size block',r['outcome']=='blocked',r)
    mode('hello_size_block',max_hello_bytes=18437); r=single(); check('TLS record size permit',r['outcome']=='success',r)
    mode('reset'); r=single(); check('forced disconnect',r['outcome']=='blocked',r)
    mode('delay',delay_ms=100); r=single(); check('delay',r['outcome']=='success' and r['latency_ms']>=100,r)
    mode('pass')
    # Exercise many simultaneous connections through the one authorized scenario.
    script="""import concurrent.futures,json,lab
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
 rows=list(pool.map(lambda i: lab.measured('vpn' if i%2==0 else 'https','baseline'),range(32)))
keys=[(x['observer']['listen_port'],x['observer']['source_port'],x['observer']['time']) for x in rows if 'observer' in x]
print(json.dumps({'success':sum(x['outcome']=='success' for x in rows),'observed':len(keys),'unique':len(set(keys)),'alpn_correct':sum((x['observer']['matched']==(x['kind']=='vpn')) for x in rows if 'observer' in x)}))"""
    proc=subprocess.run(['docker','compose','exec','-T','app','python','-c',script],capture_output=True,text=True,check=True,timeout=50)
    r=json.loads(proc.stdout); check('32 parallel connections and matching',r=={'success':32,'observed':32,'unique':32,'alpn_correct':32},r)
    mode('delay',delay_ms=400)
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        first=pool.submit(single); time.sleep(.15)
        def contender(i):
            try: call('/mode' if i%2==0 else '/run',{'mode':'reset'} if i%2==0 else {'size':'smoke'}); return 200
            except urllib.error.HTTPError as e: return e.code
        codes=list(pool.map(contender,range(10))); running=first.result()
    check('concurrent control rejected',codes==[409]*10 and running['outcome']=='success',{'codes':codes,'outcome':running['outcome']})
    mode('pass')
    # Hold an authenticated SOCKS stream open while exit is stopped.
    script="""import socket,sys,threading,time
s=socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.141.3'),1080),timeout=5)
def exact(n):
 b=b''
 while len(b)<n:
  x=s.recv(n-len(b))
  if not x: raise EOFError()
  b+=x
 return b
s.sendall(b'\\x05\\x01\\x00'); exact(2)
s.sendall(b'\\x05\\x01\\x00\\x03\\x07control'+(11000).to_bytes(2,'big')); assert exact(10)[1]==0
s.sendall(b'GET / HTTP/1.1\\r\\nHost: localhost\\r\\n'); s.settimeout(15)
def send_more():
 try:
  while True: s.sendall(b'x'); time.sleep(.05)
 except OSError: pass
threading.Thread(target=send_more,daemon=True).start(); print('READY',flush=True)
try: print('CLOSED' if not s.recv(1) else 'DATA',flush=True)
except OSError: print('CLOSED',flush=True)
s.close()"""
    held=subprocess.Popen(['docker','compose','exec','-T','app','python','-u','-c',script],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        ready=held.stdout.readline().strip()
        if ready!='READY': raise RuntimeError('held stream did not open')
        compose('stop','exit'); stopped.add('exit'); output,_=held.communicate(timeout=20)
        check('open stream closes on exit stop',held.returncode==0 and output.strip()=='CLOSED',output.strip())
    finally:
        if held.poll() is None: held.kill(); held.communicate()
        if 'exit' in stopped: compose('start','exit'); stopped.remove('exit')
    time.sleep(1); r=single(); check('new stream after active failure',r['outcome']=='success',r)
    for role in ('relay','exit'):
        compose('stop',role); stopped.add(role); r=single(); check(role+' stopped',r['outcome']!='success',r)
        compose('start',role); stopped.remove(role); time.sleep(1); r=single(); check(role+' recovered',r['outcome']=='success',r)
finally:
    for role in list(stopped):
        try: compose('start',role)
        except subprocess.CalledProcessError: pass
    if original_dpi is None:
        dpi_config.unlink(missing_ok=True)
    else:
        temporary=dpi_config.with_name('config.verify.restore')
        temporary.write_bytes(original_dpi); os.replace(temporary,dpi_config)
    if original_client is None:
        client_config.unlink(missing_ok=True)
    else:
        temporary=client_config.with_name('config.verify.restore')
        temporary.write_bytes(original_client); os.replace(temporary,client_config)
    previous=Path('state/results/verification.json')
    if previous.exists(): shutil.copy2(previous,previous.with_name('verification-5.'+str(time.time_ns())+'.json'))
    for old in sorted(previous.parent.glob('verification-5.*.json'),reverse=True)[10:]: old.unlink()
    previous.write_text(json.dumps(outcomes,indent=2,ensure_ascii=False))
if not all(v['passed'] for v in outcomes.values()): raise SystemExit(1)
