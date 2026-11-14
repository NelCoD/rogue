"""Local HTTP/2 security and recovery checks; never prints certificate material."""
import json, os, shutil, subprocess, tempfile, time, urllib.request
from pathlib import Path
ROOT=('http://127.0.0.1:'+__import__('os').environ.get('LAB_DASHBOARD_PORT','8765'))
def call(path,data):
    req=urllib.request.Request(ROOT+path,data=json.dumps(data).encode(),headers={'Content-Type':'application/json','Origin':ROOT})
    with urllib.request.urlopen(req,timeout=30) as response: return json.load(response)
def compose(*args): subprocess.run(['docker','compose',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def check(name,ok):
    checks[name]=bool(ok); print(name,'PASS' if ok else 'FAIL',flush=True)
checks={}; stopped=set()
paths=[Path('state/dpi/config.json'),Path('state/client/config.json')]
saved=[p.read_bytes() if p.exists() else None for p in paths]
try:
    call('/mode',{'mode':'pass'})
    script=r'''import json,ssl,socket
import h2_tunnel, h2.connection
out={}
def context(cert=True,trust=True):
 c=ssl.create_default_context(cafile='/certs/ca.crt' if trust else None)
 if cert: c.load_cert_chain('/certs/client.crt','/certs/client.key')
 c.set_alpn_protocols(['h2']); return c
def try_connect(cert=True,trust=True,name='localhost',authority='control:11000'):
 try:
  with context(cert,trust).wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'),8000),timeout=4),server_hostname=name) as s:
   c=h2_tunnel.setup(s,True) if authority=='control:11000' else h2.connection.H2Connection()
   if authority!='control:11000':
    if s.selected_alpn_protocol()!='h2': return False
    c.initiate_connection(); c.send_headers(1,[(':method','CONNECT'),(':authority',authority)]); s.sendall(c.data_to_send())
   h2_tunnel.wait_headers(s,c,True); return True
 except Exception: return False
def verify_rejected(trust,name):
 try:
  with context(True,trust).wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'),8000),timeout=4),server_hostname=name): pass
 except ssl.SSLCertVerificationError: return True
 except (OSError,ssl.SSLError): return False
 return False
out['valid_h2_connect']=try_connect()
out['no_client_cert_rejected']=not try_connect(cert=False)
out['wrong_name_rejected']=verify_rejected(True,'wrong.invalid')
out['untrusted_server_rejected']=verify_rejected(False,'localhost')
out['external_connect_rejected']=not try_connect(authority='example.com:443')
print(json.dumps(out))'''
    p=subprocess.run(['docker','compose','exec','-T','client','python','-c',script],check=True,capture_output=True,text=True,timeout=40)
    for name,ok in json.loads(p.stdout).items(): check(name,ok)
    with tempfile.TemporaryDirectory(prefix='h2-auth-',dir='state/results') as temp:
        subprocess.run(['python3','lab/certs.py'],env={**os.environ,'LAB_SECRETS_DIR':temp+'/secrets'},check=True,stdout=subprocess.DEVNULL)
        certdir='/results/'+Path(temp).name+'/secrets/client'
        untrusted=r'''import ssl,socket,sys
import h2_tunnel
c=ssl.create_default_context(cafile='/ca.crt'); c.load_cert_chain(sys.argv[1]+'/client.crt',sys.argv[1]+'/client.key'); c.set_alpn_protocols(['h2'])
try:
 with c.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.141.3'),1082),timeout=4),server_hostname='localhost') as s:
  h=h2_tunnel.setup(s,True); h2_tunnel.wait_headers(s,h,True)
 print('granted')
except (OSError,ValueError,EOFError,ssl.SSLError): print('rejected')'''
        p=subprocess.run(['docker','compose','exec','-T','app','python','-c',untrusted,certdir],check=True,capture_output=True,text=True,timeout=15)
        check('untrusted_client_cert_rejected',p.stdout.strip()=='rejected')
    for variant in ('baseline','h2'):
        r=call('/single',{'kind':'vpn','variant':variant}); check(variant+'_request',r.get('outcome')=='success')
    r=call('/single',{'kind':'https_h2','variant':'baseline'}); check('https_h2_request',r.get('outcome')=='success' and r.get('observer',{}).get('alpn')==['h2'])
    check('external_socks_rejected',call('/restricted',{}).get('rejected'))
    check('direct_bypass_rejected',all(v=='unreachable' for v in call('/bypass',{}).values()))
    isolation=r'''import json,socket
out={}
for name,addr in [('dpi_https',((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'),8001)),('relay_https',((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.143.3'),9001)),('https_server',((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.144.4'),10443))]:
 try:
  with socket.create_connection(addr,timeout=1): out[name]=False
 except OSError: out[name]=True
print(json.dumps(out))'''
    p=subprocess.run(['docker','compose','exec','-T','app','python','-c',isolation],check=True,capture_output=True,text=True,timeout=10)
    check('https_direct_bypass_rejected',all(json.loads(p.stdout).values()))
    credential_checks=[subprocess.run(['docker','compose','exec','-T',role,'sh','-c','test ! -e /certs'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0 for role in ('dpi','relay')]
    check('dpi_relay_no_certificate_mount',all(credential_checks))
    call('/mode',{'mode':'fingerprint_block'})
    for kind,variant in (('vpn','h2'),('https_h2','baseline')):
        r=call('/single',{'kind':kind,'variant':variant}); check(kind+'_blocking',r.get('outcome')=='blocked')
    call('/mode',{'mode':'pass'})
    for role in ('relay','exit'):
        compose('stop',role); stopped.add(role)
        r=call('/single',{'kind':'vpn','variant':'h2'}); check(role+'_failure',r.get('outcome')!='success')
        compose('start',role); stopped.remove(role); time.sleep(1)
        r=call('/single',{'kind':'vpn','variant':'h2'}); check(role+'_new_connection_recovers',r.get('outcome')=='success')
finally:
    for role in list(stopped):
        try: compose('start',role)
        except subprocess.CalledProcessError: pass
    for p,data in zip(paths,saved):
        if data is None: p.unlink(missing_ok=True)
        else:
            tmp=p.with_name('config.verify-h2.restore'); tmp.write_bytes(data); os.replace(tmp,p)
    check('configuration_restored',all((p.read_bytes() if p.exists() else None)==data for p,data in zip(paths,saved)))
    out=Path('state/results/verification-h2-extra.json')
    if out.exists(): shutil.copy2(out,out.with_name('verify-5-extra.'+str(time.time_ns())+'.json'))
    for old in sorted(out.parent.glob('verify-5-extra.*.json'),reverse=True)[10:]: old.unlink()
    out.write_text(json.dumps(checks,indent=2)+'\n')
if not all(checks.values()): raise SystemExit(1)
