"""Exercise faults in the stage-7 project only; restore configuration and stopped services."""
import json
import subprocess
import sys
import time
from pathlib import Path

base=Path(sys.argv[1]).resolve(); output=Path(sys.argv[2]).resolve()
compose=['docker','compose','-f','compose.yaml','-f','image.yaml','-f','xray7.yaml']
probe=r'''import json,socket,time,lab
start=time.monotonic(); ok=False
try:
 with socket.create_connection(('172.31.141.4',1080),timeout=3) as s:
  s.settimeout(5); s.sendall(b'\x05\x01\x00'); assert lab.exact(s,2)==b'\x05\x00'
  s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('172.31.145.3')+(11000).to_bytes(2,'big'))
  assert lab.exact(s,10)[1]==0
  s.sendall(b'GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
  raw=b''
  while True:
   b=s.recv(65536)
   if not b: break
   raw+=b
  head,body=raw.split(b'\r\n\r\n',1); ok=head.startswith(b'HTTP/1.1 200') and body==lab.BODIES['/short']
except (OSError,EOFError,AssertionError,ValueError): pass
print(json.dumps({'ok':ok,'ms':round((time.monotonic()-start)*1000,2)}))'''
held=r'''import socket,sys,lab
s=socket.create_connection(('172.31.141.4',1080),timeout=3);s.settimeout(6)
s.sendall(b'\x05\x01\x00');assert lab.exact(s,2)==b'\x05\x00'
s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('172.31.145.3')+(11000).to_bytes(2,'big'));assert lab.exact(s,10)[1]==0
s.sendall(b'GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
raw=b''
while b'\r\n\r\n' not in raw: raw+=s.recv(4096)
head,body=raw.split(b'\r\n\r\n',1)
while len(body)<len(lab.BODIES['/short']): body+=s.recv(4096)
assert body==lab.BODIES['/short']; print('READY',flush=True); sys.stdin.readline()
try:
 s.sendall(b'GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
 print('CLOSED' if not s.recv(1) else 'DATA',flush=True)
except OSError: print('CLOSED',flush=True)
'''
def run(*args, **kw): return subprocess.run(compose+list(args),cwd=base,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,**kw)
def check(): return json.loads(run('exec','-T','app','python','-c',probe,timeout=20).stdout)
def action(op,service): run(op,service,timeout=30)
config=base/'state/dpi-xray7/config.json'; saved=config.read_bytes() if config.exists() else None
stopped=set(); result={}; process=None
try:
 result['normal']=check()
 process=subprocess.Popen(compose+['exec','-T','app','python','-u','-c',held],cwd=base,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 if process.stdout.readline().strip()!='READY': raise RuntimeError('held session not ready')
 action('stop','relay_xray7');stopped.add('relay_xray7')
 process.stdin.write('\n');process.stdin.flush();result['open_after_relay_stop']=process.stdout.readline().strip()
 process.wait(timeout=12); result['new_relay_stopped']=check()
 action('start','relay_xray7');stopped.remove('relay_xray7');time.sleep(1);result['new_relay_restored']=check()
 action('stop','xray_server7');stopped.add('xray_server7');result['new_server_stopped']=check()
 action('start','xray_server7');stopped.remove('xray_server7');time.sleep(1);result['new_server_restored']=check()
 config.write_text(json.dumps({'mode':'reset','blocked':'172.31.143.4','allow':[],'delay_ms':0}))
 result['new_dpi_reset']=check()
 config.write_text(json.dumps({'mode':'delay','blocked':'172.31.143.4','allow':[],'delay_ms':100}))
 result['new_dpi_delay']=check()
finally:
 if process and process.poll() is None: process.kill();process.wait()
 for name in list(stopped):
  try: action('start',name)
  except subprocess.CalledProcessError: pass
 if saved is None: config.unlink(missing_ok=True)
 else: config.write_bytes(saved)
result['new_after_restore']=check(); result['configuration_restored']=(config.read_bytes() if config.exists() else None)==saved
output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
valid=(result['normal']['ok'] and result['open_after_relay_stop']=='CLOSED' and not result['new_relay_stopped']['ok'] and result['new_relay_restored']['ok'] and not result['new_server_stopped']['ok'] and result['new_server_restored']['ok'] and not result['new_dpi_reset']['ok'] and result['new_dpi_delay']['ok'] and result['new_after_restore']['ok'] and result['configuration_restored'])
if not valid: raise SystemExit(1)
