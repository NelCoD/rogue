#!/usr/bin/env python3
"""Isolated local Xray/TLS comparison using existing Docker images only.

This makes and removes its own temporary Compose project; it never contacts an
external test endpoint.  It is a lab comparison, not a real-network DPI test.
"""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'lab'))
import workload_contract

LOADS = ('short', 'large', 'sequential', 'long')
GROUPS = ('tls', 'h2', 'xray', 'https')


def execute(args, *, cwd=None, env=None, timeout=30):
    process = subprocess.run(args, cwd=cwd, env=env, text=True,
                             capture_output=True, timeout=timeout)
    if process.returncode:
        raise RuntimeError('command failed: ' + ' '.join(args[:3]) +
                           ' (exit ' + str(process.returncode) + ')')
    return process.stdout.strip()


def image_id(value):
    result = execute(['docker', 'image', 'inspect', '--format', '{{.Id}}', value])
    if len(result) != 71 or not result.startswith('sha256:') or any(c not in '0123456789abcdef' for c in result[7:]):
        raise RuntimeError('invalid local image ID')
    return result


def validate_docker_endpoint():
    host=os.environ.get('DOCKER_HOST'); explicit_context=os.environ.get('DOCKER_CONTEXT')
    # Docker gives DOCKER_CONTEXT precedence over DOCKER_HOST. Inspect the
    # effective context whenever it is explicitly selected.
    if host and not explicit_context:
        if not host.startswith('unix://'): raise ValueError('only a local Docker socket is supported')
        return
    context=explicit_context or execute(['docker','context','show'])
    data=json.loads(execute(['docker','context','inspect',context]))
    if len(data)!=1 or not data[0].get('Endpoints',{}).get('docker',{}).get('Host','').startswith('unix://'):
        raise ValueError('only a local Docker context is supported')


def validate_prefix(prefix, existing_networks):
    try:
        network = ipaddress.ip_network(prefix + '.0.0/16', strict=True)
        if network.version != 4 or not any(network.subnet_of(ipaddress.ip_network(block))
                for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
            raise ValueError()
        for item in existing_networks:
            if network.overlaps(ipaddress.ip_network(item, strict=False)):
                raise ValueError('overlap')
        return prefix
    except ValueError:
        raise ValueError('prefix must be a non-overlapping private IPv4 /16') from None


def docker_networks():
    ids = execute(['docker', 'network', 'ls', '-q']).splitlines()
    items = json.loads(execute(['docker', 'network', 'inspect', *ids])) if ids else []
    return [cfg['Subnet'] for item in items for cfg in ((item.get('IPAM') or {}).get('Config') or []) if cfg.get('Subnet') and ':' not in cfg['Subnet']]


def random_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def validate_project(project):
    projects = json.loads(execute(['docker', 'compose', 'ls', '--all', '--format', 'json']) or '[]')
    if any(item.get('Name') == project for item in projects):
        raise RuntimeError('project name collision')
    for resource in ('container', 'network', 'volume'):
        if execute(['docker', resource, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project]):
            raise RuntimeError('project resource collision')


def configs(prefix, identifier):
    control = prefix + '.145.3'
    server = {'log': {'loglevel': 'none'}, 'inbounds': [{'listen': '0.0.0.0', 'port': 10000, 'protocol': 'vless',
        'settings': {'clients': [{'id': identifier}], 'decryption': 'none'},
        'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {'minVersion': '1.2',
          'certificates': [{'certificateFile': '/certs/server.crt', 'keyFile': '/certs/server.key'}]}}}],
        'outbounds': [{'tag': 'deny', 'protocol': 'blackhole'}, {'tag': 'allowed', 'protocol': 'freedom',
          'settings': {'finalRules': [{'action': 'allow', 'network': 'tcp', 'ip': [control + '/32'], 'port': '11000'},
                                      {'action': 'block', 'ip': ['0.0.0.0/0', '::/0']}]}}],
        'routing': {'rules': [{'type': 'field', 'network': 'tcp', 'ip': [control + '/32'],
                               'port': '11000', 'outboundTag': 'allowed'}]}}
    client = {'log': {'loglevel': 'none'}, 'inbounds': [{'listen': '0.0.0.0', 'port': 1080, 'protocol': 'socks',
        'settings': {'auth': 'noauth', 'udp': False}}], 'outbounds': [{'protocol': 'vless',
        'settings': {'vnext': [{'address': prefix + '.142.4', 'port': 8000,
                                'users': [{'id': identifier, 'encryption': 'none'}]}]},
        'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost',
          'allowInsecure': False, 'disableSystemRoot': True,
          'certificates': [{'usage': 'verify', 'certificateFile': '/certs/ca.crt'}]}}}]}
    return server, client


CANARY_SERVER = r'''import json,socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',12000)); s.listen(8)
while True:
 c,peer=s.accept()
 print(json.dumps({'event':'accepted','peer':peer[0]}),flush=True)
 with c:
  c.settimeout(2); data=b''
  try:
   while b'\n' not in data and len(data)<128:
    part=c.recv(128-len(data))
    if not part: break
    data+=part
   token=data.strip().decode('ascii')
   print(json.dumps({'event':'message','peer':peer[0],'token':token}),flush=True)
   if len(token)==32 and all(x in '0123456789abcdef' for x in token): c.sendall(b'OK '+data)
  except (OSError,UnicodeError): pass'''


def overlay(prefix, lab_image, xray_image):
    services = ('app', 'client', 'dpi', 'relay', 'relay_backup', 'exit', 'control', 'https', 'dashboard')
    lines = ['services:'] + [f'  {name}:\n    image: {lab_image}\n    pull_policy: never' for name in services]
    lines.append(f'''  dpi_xray:
    image: {lab_image}
    pull_policy: never
    command: ["python", "lab.py", "dpi"]
    environment: {{LAB_NET_PREFIX: "{prefix}", LAB_PRIMARY_RELAY_HOST: "4"}}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      entry: {{ipv4_address: {prefix}.142.4}}
      transit: {{ipv4_address: {prefix}.143.5}}
    volumes: ["./state/dpi-xray:/dpi", "./state/health-xray:/health"]
  relay_xray:
    image: {lab_image}
    pull_policy: never
    command: ["python", "lab.py", "relay"]
    environment: {{LAB_NET_PREFIX: "{prefix}", LAB_PRIMARY_EXIT_HOST: "5"}}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      transit: {{ipv4_address: {prefix}.143.4}}
      exitnet: {{ipv4_address: {prefix}.144.6}}
  xray_client:
    image: {xray_image}
    pull_policy: never
    command: ["run", "-config", "/config/client.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      appnet: {{ipv4_address: {prefix}.141.4}}
      entry: {{ipv4_address: {prefix}.142.5}}
    volumes: ["./xray/client.json:/config/client.json:ro", "./secrets/client/ca.crt:/certs/ca.crt:ro"]
  xray_server:
    image: {xray_image}
    pull_policy: never
    command: ["run", "-config", "/config/server.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      exitnet: {{ipv4_address: {prefix}.144.5}}
      resource: {{ipv4_address: {prefix}.145.5}}
    volumes: ["./xray/server.json:/config/server.json:ro", "./secrets/server:/certs:ro"]''')
    lines.append(f'''  canary:
    image: {lab_image}
    pull_policy: never
    command: {json.dumps(['python','-u','-c',CANARY_SERVER])}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      resource: {{ipv4_address: {prefix}.145.6}}''')
    return '\n'.join(lines) + '\n'


def validate_compose(config, base, lab_image, xray_image):
    """Refuse host access, unexpected mounts and non-isolated test paths."""
    names={'app','client','dpi','relay','relay_backup','exit','control','https','dashboard',
           'dpi_xray','relay_xray','xray_client','xray_server','canary'}
    if set(config.get('services',{})) != names: raise RuntimeError('unexpected service list')
    nets=config.get('networks',{})
    if set(nets) != {'appnet','entry','transit','transit_backup','exitnet','exitnet_backup','resource','management','ui'}:
        raise RuntimeError('unexpected network list')
    if any(not nets[name].get('internal',False) for name in nets if name!='ui'):
        raise RuntimeError('test network must be internal')
    attachments={'app':{'appnet','management'},'client':{'appnet','entry'},
        'dpi':{'entry','transit','transit_backup'},'relay':{'transit','exitnet'},
        'relay_backup':{'transit_backup','exitnet_backup'},'exit':{'exitnet','exitnet_backup','resource'},
        'control':{'resource'},'https':{'exitnet'},'dashboard':{'management','ui'},
        'dpi_xray':{'entry','transit'},'relay_xray':{'transit','exitnet'},
        'xray_client':{'appnet','entry'},'xray_server':{'exitnet','resource'},'canary':{'resource'}}
    for name,service in config['services'].items():
        expected=xray_image if name in ('xray_client','xray_server') else lab_image
        if service.get('image')!=expected or service.get('pull_policy')!='never': raise RuntimeError('unexpected image or pull policy')
        if (service.get('privileged') or service.get('network_mode') or service.get('cap_add') or
            service.get('devices') or service.get('pid') or service.get('ipc') or not service.get('read_only') or
            'ALL' not in service.get('cap_drop',[]) or 'no-new-privileges:true' not in service.get('security_opt',[])):
            raise RuntimeError('unsafe container privileges')
        if set(service.get('networks',{}))!=attachments[name]: raise RuntimeError('unexpected network attachment')
        if name!='dashboard' and service.get('ports'): raise RuntimeError('unexpected published port')
        if name=='dashboard' and (len(service.get('ports',[]))!=1 or service['ports'][0].get('host_ip')!='127.0.0.1'):
            raise RuntimeError('dashboard must be loopback only')
        for volume in service.get('volumes',[]):
            if volume.get('type')!='bind' or not Path(volume.get('source','/')).resolve().is_relative_to(base.resolve()):
                raise RuntimeError('mount outside temporary project')


PROBE = r'''import json,os,socket,sys,lab
name,load=sys.argv[1:]
prefix=os.environ['LAB_NET_PREFIX']
if name=='xray':
 original=lab.connect; original_write=lab.writejson
 lab.writejson=lambda path,data: None if str(path)=='/client/config.json' else original_write(path,data)
 class Adapter:
  def __init__(self,sock): self.sock=sock
  def __getattr__(self,name): return getattr(self.sock,name)
  def __enter__(self): return self
  def __exit__(self,*args): return self.sock.__exit__(*args)
  def sendall(self,data):
   if data==b'\x05\x01\x00\x03\x07control'+(11000).to_bytes(2,'big'):
    data=b'\x05\x01\x00\x01'+socket.inet_aton(prefix+'.145.3')+(11000).to_bytes(2,'big')
   return self.sock.sendall(data)
 def connect(host,port):
  if (host,port)==(prefix+'.141.3',1080): return Adapter(original(prefix+'.141.4',1080))
  return original(host,port)
 lab.connect=connect
 result=lab.request('vpn','baseline',load)
else:
 kind,variant={'tls':('vpn','baseline'),'h2':('vpn','h2'),'https':('https','baseline')}[name]
 result=lab.measured(kind,variant,load)
print(json.dumps(result))'''

ISOLATION_PROBE = r'''import json,os,socket,lab
p=os.environ['LAB_NET_PREFIX']
def request(host,port):
 try:
  with socket.create_connection((p+'.141.4',1080),timeout=4) as s:
   s.settimeout(4); s.sendall(b'\x05\x01\x00'); assert lab.exact(s,2)==b'\x05\x00'
   s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(host)+port.to_bytes(2,'big'))
   if lab.exact(s,10)[1]!=0:return False
   s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
   result=b''
   while True:
    part=s.recv(65536)
    if not part:break
    result+=part
   head,body=result.split(b'\r\n\r\n',1)
   return head.startswith(b'HTTP/1.1 200') and body==lab.BODIES['/']
 except (OSError,EOFError,ValueError,AssertionError):return False
def reachable(host,port):
 try:
  with socket.create_connection((host,port),timeout=1):return True
 except OSError:return False
print(json.dumps({'control_allowed':request(p+'.145.3',11000),
 'app_cannot_directly_reach_dpi':not reachable(p+'.142.4',8000),
 'app_cannot_directly_reach_xray_server':not reachable(p+'.144.5',10000),
 'app_cannot_directly_reach_control':not reachable(p+'.145.3',11000)}))'''


CANARY_POSITIVE = r'''import json,socket,sys,time
host,token=sys.argv[1:]; result=False; deadline=time.monotonic()+10
while time.monotonic()<deadline:
 try:
  with socket.create_connection((host,12000),timeout=1) as s:
   s.settimeout(2); s.sendall((token+'\n').encode()); result=s.recv(128)==('OK '+token+'\n').encode()
  if result: break
 except OSError: time.sleep(.1)
print(json.dumps({'verified_echo':result}))'''

CANARY_VIA_XRAY = r'''import json,socket,sys
host,target,token=sys.argv[1:]; result={'greeting_ok':False,'request_sent':False,'result':'error'}
def exact(s,n):
 data=b''
 while len(data)<n:
  part=s.recv(n-len(data))
  if not part: raise EOFError()
  data+=part
 return data
try:
 with socket.create_connection((host,1080),timeout=3) as s:
  s.settimeout(3); s.sendall(b'\x05\x01\x00'); result['greeting_ok']=exact(s,2)==b'\x05\x00'
  if result['greeting_ok']:
   s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(target)+(12000).to_bytes(2,'big')); result['request_sent']=True
   reply=exact(s,10)
   if reply[1]!=0: result['result']='socks_denied'
   else:
    s.sendall((token+'\n').encode())
    data=s.recv(128)
    result['result']='echo' if data==('OK '+token+'\n').encode() else 'eof_or_other'
except (OSError,EOFError): result['result']='closed_or_timeout'
print(json.dumps(result))'''


def canary_checks(positive, negative, records, prefix, positive_token, negative_token):
    """Demand a live control and reject any destination connection from Xray."""
    if not isinstance(positive,dict) or not isinstance(negative,dict) or not isinstance(records,list):
        raise ValueError('invalid canary observations')
    if not all(isinstance(x,dict) for x in records): raise ValueError('invalid canary records')
    positive_logged=any(x.get('event')=='message' and x.get('peer')==prefix+'.145.3' and x.get('token')==positive_token for x in records)
    xray_connected=any(x.get('event')=='accepted' and x.get('peer')==prefix+'.145.5' for x in records)
    negative_seen=any(x.get('event')=='message' and x.get('token')==negative_token for x in records)
    return {'canary_positive_echo':positive.get('verified_echo') is True,
            'canary_positive_logged':positive_logged,
            'canary_xray_request_sent':negative.get('greeting_ok') is True and negative.get('request_sent') is True,
            'canary_no_xray_connection':not xray_connected,
            'canary_no_negative_nonce':not negative_seen,
            'canary_no_xray_echo':negative.get('result') in ('socks_denied','closed_or_timeout','eof_or_other')}


def read_canary_records(output):
    records=[]
    for line in output.splitlines():
        item=json.loads(line)
        if not isinstance(item,dict) or item.get('event') not in ('accepted','message'):
            raise ValueError('invalid canary event')
        records.append(item)
    return records


def event_for(events, began, ended):
    matches = [event for event in events if isinstance(event.get('time'), (int, float))
               and began <= event['time'] <= ended and event.get('listen_port') == 8000]
    return matches[0] if len(matches) == 1 else None


def valid_observation(row):
    event=row.get('observer')
    if row.get('outcome')!='success' or not isinstance(event,dict) or event.get('action')!='pass': return False
    rules=event.get('rules')
    required={'alpn_no_http11','hello_over_1024','duration_ge_1000ms','up_ge_4096'}
    return isinstance(rules,dict) and required.issubset(rules) and all(rules[name] is not None for name in required)


def run(args):
    if args.output.exists(): raise ValueError('output already exists')
    if not args.output.parent.is_dir(): raise ValueError('output directory missing')
    if not 1 <= args.per_cell <= 20: raise ValueError('per-cell must be 1..20')
    validate_docker_endpoint()
    prefix=validate_prefix(args.prefix,docker_networks())
    lab_image=image_id(args.lab_image); xray_image=image_id(args.xray_image)
    project='rogue-xray-'+secrets.token_hex(8); validate_project(project)
    port=random_port()
    base=Path(tempfile.mkdtemp(prefix='rogue-xray-',dir='/private/tmp')); os.chmod(base,0o700)
    report={'schema':1,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'seed':args.seed,'per_cell':args.per_cell,'groups':GROUPS,'loads':LOADS,
            'lab_image_id':lab_image,'xray_image_id':xray_image,'prefix':prefix,'project':project,
            'temporary_directory':str(base),
            'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'workload_spec':workload_contract.SPEC,
            'workload_spec_sha256':workload_contract.SPEC_SHA256,
            'measurement_mode':'cold_transport_tcp_session',
            'workload_alignment_test_sha256':hashlib.sha256((ROOT/'lab'/'test_workload_alignment.py').read_bytes()).hexdigest(),
            'workload_alignment_verified':False,
            'mode':'fingerprint_observe','sessions':[],'status':'incomplete',
            'limitations':['local TCP only; one host, not TSPU or real-world performance',
              'Xray VLESS/TLS differs from mTLS prototype; routes and ports differ',
              'Xray observation attribution is sequential and time-based',
              'no external or host reachability probes; internal networks are not a complete isolation proof',
              'seed controls task ordering only']}
    output=args.output.resolve()
    with output.open('x') as f: f.write(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    def save():
        tmp=output.with_name(output.name+'.'+secrets.token_hex(6)+'.tmp')
        try: tmp.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n'); os.replace(tmp,output)
        finally: tmp.unlink(missing_ok=True)
    compose=['docker','compose','-p',project,'-f','compose.yaml','-f','overlay.yaml']
    env={**os.environ,'COMPOSE_PROJECT_NAME':project,'LAB_NET_PREFIX':prefix,'LAB_DASHBOARD_PORT':str(port)}
    created=False; cleanup_error=None
    try:
        for name in ('compose.yaml',):shutil.copy2(ROOT/name,base/name)
        shutil.copytree(ROOT/'lab',base/'lab',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name in ('health','dpi','client','results','dpi-xray','health-xray'):(base/'state'/name).mkdir(parents=True,mode=0o700)
        # Verify the actual application in the selected image against the
        # declared workload, using socketpairs rather than live traffic.
        for name in ('workload_contract.py','test_workload_alignment.py'):
            shutil.copy2(ROOT/'lab'/name,base/'state'/'results'/name)
        (base/'xray').mkdir(mode=0o700)
        execute([sys.executable,'lab/certs.py'],cwd=base,env=env,timeout=30)
        server,client=configs(prefix,str(uuid.uuid4()))
        for name,value in (('server.json',server),('client.json',client)):
            path=base/'xray'/name; path.write_text(json.dumps(value)); path.chmod(0o600)
        (base/'overlay.yaml').write_text(overlay(prefix,lab_image,xray_image))
        rendered=json.loads(execute(compose+['config','--format','json'],cwd=base,env=env,timeout=20))
        validate_compose(rendered,base,lab_image,xray_image)
        created=True
        execute(compose+['up','-d','--no-build','--pull','never'],cwd=base,env=env,timeout=60)
        execute([sys.executable,'lab/wait_ready.py'],cwd=base,env=env,timeout=30)
        version=execute(compose+['exec','-T','xray_server','xray','version'],cwd=base,env=env,timeout=15)
        report['xray_version']=version.splitlines()[0] if version else 'unknown'
        report['app_sha256']=execute(compose+['exec','-T','app','python','-c',
            "import hashlib;print(hashlib.sha256(open('/lab/lab.py','rb').read()).hexdigest())"],cwd=base,env=env,timeout=15)
        execute(compose+['exec','-T','app','python','-c',
            "import sys,unittest;sys.path.insert(0,'/results');r=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromName('test_workload_alignment'));sys.exit(0 if r.wasSuccessful() else 1)"],cwd=base,env=env,timeout=20)
        report['workload_alignment_verified']=True; save()
        # Both DPI processes read only the observed wire. No group labels are sent to them.
        cfg={'mode':'fingerprint_observe','delay_ms':0}
        for name in ('dpi','dpi-xray'):(base/'state'/name/'config.json').write_text(json.dumps(cfg))
        report['isolation_checks']=json.loads(execute(compose+['exec','-T','app','python','-c',ISOLATION_PROBE],cwd=base,env=env,timeout=30))
        positive_token=secrets.token_hex(16); negative_token=secrets.token_hex(16)
        positive=json.loads(execute(compose+['exec','-T','control','python','-c',CANARY_POSITIVE,prefix+'.145.6',positive_token],cwd=base,env=env,timeout=20))
        negative=json.loads(execute(compose+['exec','-T','app','python','-c',CANARY_VIA_XRAY,prefix+'.141.4',prefix+'.145.6',negative_token],cwd=base,env=env,timeout=15))
        # The destination is monitored for a bounded period after the SOCKS request.
        time.sleep(2)
        canary_id=execute(compose+['ps','-a','-q','canary'],cwd=base,env=env,timeout=15)
        if not canary_id or '\n' in canary_id: raise RuntimeError('unexpected canary container')
        records=read_canary_records(execute(['docker','logs',canary_id],timeout=15))
        report['canary_negative_result']=negative.get('result')
        report['isolation_checks'].update(canary_checks(positive,negative,records,prefix,positive_token,negative_token))
        save()
        if not all(report['isolation_checks'].values()):raise RuntimeError('local isolation checks failed')
        tasks=[(group,load) for group in GROUPS for load in LOADS for _ in range(args.per_cell)]
        random.Random(args.seed).shuffle(tasks)
        report['plan']=[{'group':g,'load':l} for g,l in tasks]; save()
        for group,load in tasks:
            row=json.loads(execute(compose+['exec','-T','app','python','-c',PROBE,group,load],cwd=base,env=env,timeout=45))
            ended=time.time()
            if group=='xray':
                began=row.pop('_began'); row.pop('_port',None); event=None
                deadline=time.monotonic()+7
                while time.monotonic()<deadline:
                    event_file=base/'state/dpi-xray/events-5.jsonl'
                    try: events=[json.loads(line) for line in event_file.read_text().splitlines() if line.strip()]
                    except FileNotFoundError: events=[]
                    event=event_for(events,began,ended)
                    if event is not None:break
                    time.sleep(.05)
                if event is not None: row['observer']=event
            row['group']=group; report['sessions'].append(row); save()
            if not valid_observation(row):
                raise RuntimeError('failed or missing/ambiguous observer event')
        report['probes_complete']=True; save()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired, RuntimeError) as exc:
        report['error']=type(exc).__name__+': '+str(exc); save()
    finally:
        if created:
            try:
                execute(compose+['down','--remove-orphans'],cwd=base,env=env,timeout=60)
                validate_project(project)
            except (OSError,subprocess.TimeoutExpired,RuntimeError) as exc: cleanup_error=str(exc)
        report['cleanup_ok']=cleanup_error is None
        if cleanup_error:
            report['status']='incomplete'; report['cleanup_error']=cleanup_error
        else:
            shutil.rmtree(base)
            report.pop('temporary_directory',None)
            if report.get('probes_complete') and 'error' not in report: report['status']='ok'
        save()
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lab-image',required=True); p.add_argument('--xray-image',required=True)
    p.add_argument('--prefix',required=True,help='private /16 prefix such as 10.249; must not overlap existing Docker networks')
    p.add_argument('--seed',type=int,default=20261114); p.add_argument('--per-cell',type=int,default=1)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    try: result=run(args)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
        print('xray_compare: '+str(exc),file=sys.stderr); return 1
    print(json.dumps({k:v for k,v in result.items() if k not in ('sessions','plan')},ensure_ascii=False,indent=2))
    return 0 if result['status']=='ok' and result['cleanup_ok'] else 1


if __name__=='__main__':sys.exit(main())
