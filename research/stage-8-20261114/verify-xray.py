"""Negative and positive probes for the temporary Xray topology."""
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

base = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(__file__).resolve().parent
out.mkdir(parents=True, exist_ok=True)
if (out / 'xray-security.json').exists():
    raise SystemExit('Xray security report already exists; choose a fresh output directory')
compose = ['docker', 'compose', '-f', 'compose.yaml', '-f', 'image.yaml', '-f', 'xray7.yaml']
script = r'''import json,socket,lab
def request(ip,port):
 try:
  with socket.create_connection(('10.240.141.4',1080),timeout=4) as s:
   s.settimeout(4); s.sendall(b'\x05\x01\x00'); assert lab.exact(s,2)==b'\x05\x00'
   s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(ip)+port.to_bytes(2,'big'))
   reply=lab.exact(s,10)
   if reply[1]!=0: return False
   s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
   raw=b''
   while True:
    part=s.recv(65536)
    if not part: break
    raw+=part
   head,body=raw.split(b'\r\n\r\n',1)
   return head.startswith(b'HTTP/1.1 200') and body==lab.BODIES['/']
 except (OSError,EOFError,ValueError,AssertionError): return False
def reachable(ip,port):
 try:
  with socket.create_connection((ip,port),timeout=1): return True
 except OSError: return False
print(json.dumps({'control':request('10.240.145.3',11000),
                  'external':request('10.240.145.2',10000),
                  'direct_dpi':reachable('10.240.142.4',8000),
                  'direct_server':reachable('10.240.144.5',10000),
                  'direct_resource':reachable('10.240.145.3',11000)}))'''
def probe():
    p = subprocess.run(compose + ['exec', '-T', 'app', 'python', '-c', script], cwd=base, capture_output=True, text=True, check=True, timeout=45)
    return json.loads(p.stdout)
def restart():
    subprocess.run(compose + ['restart', 'xray_client7'], cwd=base, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
path = base / 'xray-stage7/client.json'
original = path.read_bytes()
checks = {}
try:
    first = probe()
    checks['valid_response_before'] = first['control']
    checks['forbidden_local_no_response'] = not first['external']
    checks['app_no_direct_bypass'] = not any(first[name] for name in ('direct_dpi', 'direct_server', 'direct_resource'))
    config = json.loads(original)
    config['outbounds'][0]['settings']['vnext'][0]['users'][0]['id'] = str(uuid.uuid4())
    path.write_text(json.dumps(config)); path.chmod(0o600); restart()
    checks['wrong_uuid_rejected'] = not probe()['control']
    config = json.loads(original)
    config['outbounds'][0]['streamSettings']['tlsSettings']['serverName'] = 'wrong.invalid'
    path.write_text(json.dumps(config)); path.chmod(0o600); restart()
    checks['wrong_server_name_rejected'] = not probe()['control']
finally:
    path.write_bytes(original); path.chmod(0o600); restart()
checks['valid_response_after'] = probe()['control']
checks['client_configuration_restored'] = path.read_bytes() == original
inspect = subprocess.run(compose + ['ps', '--format', 'json'], cwd=base, text=True, capture_output=True, check=True)
containers = [json.loads(line) for line in inspect.stdout.splitlines() if line.strip()]
checks['xray_no_published_ports'] = all(not c.get('Publishers') for c in containers if c['Service'] in ('dpi_xray7','relay_xray7','xray_client7','xray_server7'))
(out / 'xray-security.json').write_text(json.dumps(checks, indent=2) + '\n')
print(json.dumps(checks, indent=2))
if not all(checks.values()): raise SystemExit(1)
