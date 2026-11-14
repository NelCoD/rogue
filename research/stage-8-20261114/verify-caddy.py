"""Local positive/negative TLS identity probe on the dedicated Go control."""
import json,subprocess,time
from pathlib import Path
base=Path('/private/tmp/rogue-stage8-20261114'); path=base/'Caddyfile'; out=Path(__file__).resolve().parent/'caddy-security.json'
if out.exists():raise SystemExit('Choose a fresh output location')
compose=['docker','compose','-f','compose.yaml','-f','image.yaml','-f','xray7.yaml','-f','caddy8.yaml']
probe="""import http.client, json, lab
c=http.client.HTTPConnection('10.240.141.5',8088,timeout=8)
try:
 c.request('GET','/short'); r=c.getresponse(); body=r.read(); print(json.dumps({'status':r.status,'verified':r.status==200 and body==lab.BODIES['/short']}))
finally:c.close()
"""
def call():
 p=subprocess.run(compose+['exec','-T','app','python','-c',probe],cwd=base,text=True,capture_output=True,check=True,timeout=20); return json.loads(p.stdout)
def restart():
 subprocess.run(compose+['restart','caddy_control'],cwd=base,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(1)
original=path.read_bytes(); checks={}
try:
 checks['valid_before']=call()['verified']
 text=original.decode(); assert 'tls_server_name localhost' in text
 path.write_text(text.replace('tls_server_name localhost','tls_server_name wrong.invalid')); restart()
 bad=call(); checks['wrong_name_rejected']=not bad['verified'] and bad['status']==502
finally:
 path.write_bytes(original); restart()
checks['valid_after']=call()['verified']; checks['configuration_restored']=path.read_bytes()==original
out.write_text(json.dumps(checks,indent=2)+'\n'); print(json.dumps(checks));
if not all(checks.values()):raise SystemExit(1)
