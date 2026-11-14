import json, os, subprocess, tempfile
from pathlib import Path

def run(*args):
    return subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def probe(role,script,*args):
    p=subprocess.run(['docker','compose','exec','-T',role,'python','-c',script,*args],check=True,capture_output=True,text=True,timeout=40)
    return json.loads(p.stdout)

valid=r'''import json,socket,ssl,h2_tunnel
out={}
for port in (8000,8002):
 def attempt(cert=True, trust=True, name='localhost'):
  try:
   c=ssl.create_default_context(cafile='/certs/ca.crt' if trust else None)
   if cert: c.load_cert_chain('/certs/client.crt','/certs/client.key')
   c.set_alpn_protocols(['h2'])
   with c.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'),port),timeout=4),server_hostname=name) as s:
    h=h2_tunnel.setup(s,True); h2_tunnel.wait_headers(s,h,True); return 'accepted'
  except ssl.SSLCertVerificationError: return 'server_certificate_rejected'
  except ssl.SSLError as e: return 'tls_'+str(e.reason)
  except (OSError,EOFError,ValueError): return 'network_or_protocol_error'
 out[str(port)]={'valid_before':attempt(),'missing':attempt(cert=False),'wrong_name':attempt(name='wrong.invalid'),'untrusted_server':attempt(trust=False),'valid_after':attempt()}
print(json.dumps(out))'''
invalid=r'''import json,socket,ssl,sys,h2_tunnel
out={}
for port in (1082,1083):
 out[str(port)]={}
 for name,path in [('expired',sys.argv[1]),('untrusted',sys.argv[2])]:
  c=ssl.create_default_context(cafile='/ca.crt'); c.load_cert_chain(path+'/client.crt',path+'/client.key'); c.set_alpn_protocols(['h2'])
  try:
   with c.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.141.3'),port),timeout=4),server_hostname='localhost') as s:
    h=h2_tunnel.setup(s,True); h2_tunnel.wait_headers(s,h,True); result='accepted'
  except ssl.SSLError as e: result='tls_'+str(e.reason)
  except (OSError,EOFError,ValueError): result='network_or_protocol_error'
  out[str(port)][name]=result
print(json.dumps(out))'''
with tempfile.TemporaryDirectory(prefix='security-auth-',dir='state/results') as temp:
    t=Path(temp).resolve(); (t/'issued').mkdir(); (t/'index').touch(); (t/'serial').write_text('1000\n')
    key=t/'client.key'; csr=t/'client.csr'; crt=t/'client.crt'; root=Path('secrets/ca').resolve()
    (t/'ca.cnf').write_text('[ca]\ndefault_ca=local\n[local]\ndatabase='+str(t/'index')+'\nnew_certs_dir='+str(t/'issued')+'\ncertificate='+str(root/'ca.crt')+'\nprivate_key='+str(root/'ca.key')+'\nserial='+str(t/'serial')+'\ndefault_md=sha256\npolicy=policy\nx509_extensions=client\n[policy]\ncommonName=supplied\n[client]\nextendedKeyUsage=clientAuth\n')
    run('openssl','req','-new','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(csr),'-subj','/CN=expired-test')
    run('openssl','ca','-batch','-notext','-config',str(t/'ca.cnf'),'-startdate','20200101000000Z','-enddate','20200102000000Z','-in',str(csr),'-out',str(crt))
    env={**os.environ,'LAB_SECRETS_DIR':str(t/'untrusted')}
    subprocess.run(['python3','lab/certs.py'],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    a=probe('client',valid); b=probe('app',invalid,'/results/'+t.name,'/results/'+t.name+'/untrusted/client')
    print(json.dumps({'paths':a,'invalid_client':b},indent=2))
    ok=all(x['valid_before']=='accepted' and x['valid_after']=='accepted' and x['missing'].startswith('tls_') and x['wrong_name']=='server_certificate_rejected' and x['untrusted_server']=='server_certificate_rejected' for x in a.values()) and all('EXPIRED' in x['expired'] and ('UNKNOWN_CA' in x['untrusted'] or 'CERTIFICATE' in x['untrusted']) for x in b.values())
    if not ok: raise SystemExit(1)
