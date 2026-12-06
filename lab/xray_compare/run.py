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
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'lab'))
import workload_contract
import resource_metrics
from xray_compare import nodelay, profiles
from local_docker import require_local_endpoint
from packet_dataset import capture as dataset_capture
from packet_dataset import scenarios as dataset_scenarios
from aligned import xray_cases as aligned_xray

LOADS = tuple(workload_contract.LOADS)
GROUPS = ('tls', 'h2', 'xray', 'https')


def execute(args, *, cwd=None, env=None, timeout=30):
    process = subprocess.run(args, cwd=cwd, env=env, text=True,
                             capture_output=True, timeout=timeout)
    if process.returncode:
        raise RuntimeError('command failed: ' + ' '.join(args[:3]) +
                           ' (exit ' + str(process.returncode) + '): '+process.stderr[-800:].strip())
    return process.stdout.strip()


def image_id(value):
    result = execute(['docker', 'image', 'inspect', '--format', '{{.Id}}', value])
    if len(result) != 71 or not result.startswith('sha256:') or any(c not in '0123456789abcdef' for c in result[7:]):
        raise RuntimeError('invalid local image ID')
    return result


def validate_docker_endpoint():
    require_local_endpoint(execute)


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


def overlay(prefix, lab_image, xray_image, *, matrix=False, diagnostic=None, no_tickets=False, reuse=False):
    services = ('app', 'client', 'dpi', 'relay', 'relay_backup', 'exit', 'control', 'https')
    lines = ['services:']
    for name in services:
        lines.append(f'  {name}:\n    image: {lab_image}\n    pull_policy: never')
        if diagnostic and name in ('client','exit'):
            lines.append('    command: ' + nodelay.command(name, diagnostic, no_tickets))
    for slot in profiles.slots(matrix):
        suffix=profiles.suffix(slot)
        idle = ', LAB_XHTTP_REUSE: "1"' if reuse and profiles.XRAY[slot] in profiles.XHTTP else ''
        lines.append(f'''  dpi_xray{suffix}:
    image: {lab_image}
    pull_policy: never
    command: ["python", "lab.py", "dpi"]
    environment: {{LAB_NET_PREFIX: "{prefix}", LAB_PRIMARY_RELAY_HOST: "{slot}"{idle}}}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      entry: {{ipv4_address: {prefix}.142.{slot}}}
      transit: {{ipv4_address: {prefix}.143.{slot+1}}}
    volumes: ["./state/dpi-xray{suffix}:/dpi", "./state/health-xray{suffix}:/health"]
  relay_xray{suffix}:
    image: {lab_image}
    pull_policy: never
    command: ["python", "lab.py", "relay"]
    environment: {{LAB_NET_PREFIX: "{prefix}", LAB_PRIMARY_EXIT_HOST: "{slot+1}"{idle}}}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      transit: {{ipv4_address: {prefix}.143.{slot}}}
      exitnet: {{ipv4_address: {prefix}.144.{slot+2}}}
  xray_client{suffix}:
    image: {xray_image}
    pull_policy: never
    command: ["run", "-config", "/config/client.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      appnet: {{ipv4_address: {prefix}.141.{slot}}}
      entry: {{ipv4_address: {prefix}.142.{slot+1}}}
    volumes: ["./xray{suffix}/client.json:/config/client.json:ro", "./secrets/client/ca.crt:/certs/ca.crt:ro"]
  xray_server{suffix}:
    image: {xray_image}
    pull_policy: never
    command: ["run", "-config", "/config/server.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      exitnet: {{ipv4_address: {prefix}.144.{slot+1}}}
      resource: {{ipv4_address: {prefix}.145.{slot+1}}}
    volumes: ["./xray{suffix}/server.json:/config/server.json:ro", "./secrets/server:/certs:ro"]''')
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


def validate_compose(config, base, lab_image, xray_image, *, matrix=False):
    """Refuse host access, unexpected mounts and non-isolated test paths."""
    nets=config.get('networks',{})
    if set(nets) != {'appnet','entry','transit','transit_backup','exitnet','exitnet_backup','resource','management'}:
        raise RuntimeError('unexpected network list')
    if any(not nets[name].get('internal',False) for name in nets):
        raise RuntimeError('test network must be internal')
    attachments={'app':{'appnet','management'},'client':{'appnet','entry'},
        'dpi':{'entry','transit','transit_backup'},'relay':{'transit','exitnet'},
        'relay_backup':{'transit_backup','exitnet_backup'},'exit':{'exitnet','exitnet_backup','resource'},
        'control':{'resource'},'https':{'exitnet'},
        'canary':{'resource'}}
    for slot in profiles.slots(matrix):
        suffix=profiles.suffix(slot)
        attachments.update({'dpi_xray'+suffix:{'entry','transit'},'relay_xray'+suffix:{'transit','exitnet'},
                            'xray_client'+suffix:{'appnet','entry'},'xray_server'+suffix:{'exitnet','resource'}})
    if set(config.get('services',{})) != set(attachments): raise RuntimeError('unexpected service list')
    for name,service in config['services'].items():
        expected=xray_image if name.startswith('xray_') else lab_image
        if service.get('image')!=expected or service.get('pull_policy')!='never': raise RuntimeError('unexpected image or pull policy')
        if (service.get('privileged') or service.get('network_mode') or service.get('cap_add') or
            service.get('devices') or service.get('pid') or service.get('ipc') or not service.get('read_only') or
            'ALL' not in service.get('cap_drop',[]) or 'no-new-privileges:true' not in service.get('security_opt',[])):
            raise RuntimeError('unsafe container privileges')
        if set(service.get('networks',{}))!=attachments[name]: raise RuntimeError('unexpected network attachment')
        if service.get('ports'): raise RuntimeError('published ports are not allowed')
        for volume in service.get('volumes',[]):
            if volume.get('type')!='bind' or not Path(volume.get('source','/')).resolve().is_relative_to(base.resolve()):
                raise RuntimeError('mount outside temporary project')


PROBE = r'''import json,os,socket,sys,time,lab
name,load=sys.argv[1:3]
if name!='matrix' and len(sys.argv)>3: lab.LOADS[load]=json.loads(sys.argv[3])
prefix=os.environ['LAB_NET_PREFIX']
if name in ('xray','matrix'):
 proxy=prefix+'.141.'+(sys.argv[3] if name=='matrix' else '4')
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
  if (host,port)==(prefix+'.141.3',1080): return Adapter(original(proxy,1080))
  return original(host,port)
 lab.connect=connect
 if name=='matrix': start_ns=time.monotonic_ns()
 result=lab.request('vpn','baseline',load)
 if name=='matrix': result.update(start_ns=start_ns,end_ns=time.monotonic_ns(),_ended=time.time())
else:
 kind,variant={'tls':('vpn','baseline'),'h2':('vpn','h2'),'https':('https','baseline')}[name]
 result=lab.measured(kind,variant,load)
print(json.dumps(result))'''

def wait_local_health(base,timeout=20):
    """Check the same fresh listener heartbeats without a dashboard or host port."""
    roles=('app','client','dpi','relay','relay_backup','exit','control','https')
    deadline=time.monotonic()+timeout; missing=list(roles)
    while time.monotonic()<deadline:
        now=time.time(); missing=[]
        for role in roles:
            try:
                if not 0<=now-json.loads((base/'state'/'health'/(role+'.json')).read_text())['time']<6: missing.append(role)
            except (OSError,ValueError,KeyError,TypeError): missing.append(role)
        if not missing: return
        time.sleep(.25)
    raise RuntimeError('local listener heartbeats unavailable: '+','.join(missing))

ISOLATION_PROBE = r'''import json,os,socket,sys,lab
p=os.environ['LAB_NET_PREFIX']; slot=int(sys.argv[1]) if len(sys.argv)>1 else 4
def request(host,port):
 try:
  with socket.create_connection((p+'.141.'+str(slot),1080),timeout=4) as s:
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
 'app_cannot_directly_reach_dpi':not reachable(p+'.142.'+str(slot),8000),
 'app_cannot_directly_reach_xray_server':not reachable(p+'.144.'+str(slot+1),10000),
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


def canary_checks(positive, negative, records, prefix, positive_token, negative_token, slot=4):
    """Demand a live control and reject any destination connection from Xray."""
    if not isinstance(positive,dict) or not isinstance(negative,dict) or not isinstance(records,list):
        raise ValueError('invalid canary observations')
    if not all(isinstance(x,dict) for x in records): raise ValueError('invalid canary records')
    positive_logged=any(x.get('event')=='message' and x.get('peer')==prefix+'.145.3' and x.get('token')==positive_token for x in records)
    xray_connected=any(x.get('event')=='accepted' and x.get('peer')==prefix+'.145.'+str(slot+1) for x in records)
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


def sni_cases(seed):
    cases=[]
    rng=random.Random(seed)
    for mode in ('nonmatch','block'):
        groups=['xray','https']; rng.shuffle(groups)
        cases.extend({'mode':mode,'group':group} for group in groups)
    return cases


def sni_case_valid(case,row,events):
    expected_action='blocked' if case['mode']=='block' else 'pass'
    expected_outcome='error' if case['mode']=='block' else 'success'
    outcome=row.get('application_outcome',row.get('outcome'))
    if (not isinstance(events,list) or not events or outcome!=expected_outcome or
            (case['group']=='https' and len(events)!=1)):
        return False
    return all(isinstance(event,dict) and event.get('mode')=='sni_block'
               and event.get('sni_present') is True and event.get('action')==expected_action
               and (expected_action!='blocked' or event.get('reason')=='SNI rule') for event in events)


def shared_case_valid(case,row,events):
    action='blocked' if case['mode']=='drop' else 'pass'
    expected='error' if case['mode']=='drop' else 'success'
    wire_mode='reset' if case['mode']=='drop' else 'pass'
    outcome=row.get('application_outcome',row.get('outcome'))
    if not isinstance(events,list) or not events or outcome!=expected or (case['group']=='https' and len(events)!=1):
        return False
    return all(isinstance(e,dict) and e.get('mode')==wire_mode and e.get('action')==action
               and (action!='blocked' or e.get('reason')=='forced disconnect') for e in events)


def run_sni_cases(base,compose,env,seed,report,save,shared=False,bulk=False):
    """Apply the same fixed SNI rule to Xray and an HTTPS control.

    Control and Xray use separate existing proxy paths, but the same SNI and
    rule. Xray may retry inside one app request: preserve every event in the
    bounded sequential window, rather than selecting one as representative.
    """
    plan=sni_cases(seed)
    if shared:
        plan=[{**case,'mode':('pass' if case['mode']=='nonmatch' else 'drop')} for case in plan]
        if bulk:
            expanded=[]
            for case in plan:
                expanded.append({**case,'load':'short'})
                if case['group']=='xray': expanded.append({**case,'load':'large'})
            plan=expanded
    field='shared_experiment' if shared else 'sni_experiment'
    report[field]={'plan':plan,'cases':[],'status':'incomplete'}; save()
    for case in plan:
        cfg=({'mode':'reset' if case['mode']=='drop' else 'pass'} if shared else
             {'mode':'sni_block','blocked_sni':['localhost' if case['mode']=='block' else 'unrelated.invalid']})
        for name in ('dpi','dpi-xray'):
            path=base/'state'/name/'config.json'; tmp=path.with_suffix('.new')
            tmp.write_text(json.dumps(cfg)); os.replace(tmp,path)
        group=case['group']; event_path=base/'state'/('dpi-xray' if group=='xray' else 'dpi')/'events-5.jsonl'
        port=8000 if group=='xray' else 8001
        before=resource_metrics.snapshot(compose,('xray_client','xray_server'),cwd=base,env=env) if shared and group=='xray' else None
        started=time.time()
        row=json.loads(execute(compose+['exec','-T','app','python','-c',PROBE,group,case.get('load','short')],cwd=base,env=env,timeout=60))
        ended=time.time()
        after=resource_metrics.snapshot(compose,('xray_client','xray_server'),cwd=base,env=env) if shared and group=='xray' else None
        matches=[]; deadline=time.monotonic()+7
        while time.monotonic()<deadline:
            try:
                events=[json.loads(line) for line in event_path.read_text().splitlines() if line.strip()]
                matches=[e for e in events if isinstance(e.get('time'),(float,int)) and started<=e['time']<=ended and e.get('listen_port')==port]
            except FileNotFoundError: matches=[]
            if matches: break
            time.sleep(.05)
        item={**case,'application':row,'observer_events':matches,'observer_match_count':len(matches),
              'attribution':'sequential time window; Xray retries are multiple transport attempts in one application session'}
        item['passed']=shared_case_valid(case,row,matches) if shared else sni_case_valid(case,row,matches)
        if shared and group=='xray':
            item['resource_metrics']={'before':before,'after':after,'delta':resource_metrics.delta(before,after)}
            item['passed']=item['passed'] and item['resource_metrics']['delta']['status']=='ok'
        report[field]['cases'].append(item); save()
        if not item['passed']: raise RuntimeError('SNI scenario failed or observation ambiguous')
    report[field]['status']='pass'; save()


def check_isolation(compose,base,env,prefix,slot):
    checks=json.loads(execute(compose+['exec','-T','app','python','-c',ISOLATION_PROBE,str(slot)],cwd=base,env=env,timeout=30))
    positive_token=secrets.token_hex(16); negative_token=secrets.token_hex(16)
    positive=json.loads(execute(compose+['exec','-T','control','python','-c',CANARY_POSITIVE,prefix+'.145.6',positive_token],cwd=base,env=env,timeout=20))
    negative=json.loads(execute(compose+['exec','-T','app','python','-c',CANARY_VIA_XRAY,prefix+'.141.'+str(slot),prefix+'.145.6',negative_token],cwd=base,env=env,timeout=15))
    # The destination is monitored for a bounded period after the SOCKS request.
    time.sleep(2)
    canary_id=execute(compose+['ps','-a','-q','canary'],cwd=base,env=env,timeout=15)
    if not canary_id or '\n' in canary_id: raise RuntimeError('unexpected canary container')
    records=read_canary_records(execute(['docker','logs',canary_id],timeout=15))
    checks.update(canary_checks(positive,negative,records,prefix,positive_token,negative_token,slot))
    return checks,negative.get('result')


def replace_report(tmp, output):
    # A Windows reader can briefly hold the destination without FILE_SHARE_DELETE.
    for retry in range(7):
        try:
            os.replace(tmp, output)
            return
        except PermissionError:
            if os.name != 'nt' or retry == 6:
                raise
            time.sleep(.025 * 2**retry)


def run(args, *, matrix=False):
    reuse = getattr(args,'xhttp_reuse',False)
    if args.output.exists(): raise ValueError('output already exists')
    if not args.output.parent.is_dir(): raise ValueError('output directory missing')
    if not 1 <= args.per_cell <= 20: raise ValueError('per-cell must be 1..20')
    validate_docker_endpoint()
    prefix=validate_prefix(args.prefix,docker_networks())
    lab_image=image_id(args.lab_image); xray_image=image_id(args.xray_image)
    project='rogue-xray-'+secrets.token_hex(8); validate_project(project)
    base=Path(tempfile.mkdtemp(prefix='rogue-xray-')).resolve()
    report={'schema':1,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'seed':args.seed,'per_cell':args.per_cell,'groups':GROUPS,'loads':LOADS,
            'lab_image_id':lab_image,'xray_image_id':xray_image,'prefix':prefix,'project':project,
            'temporary_directory':str(base),
            'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'resource_metrics_sha256':hashlib.sha256((ROOT/'lab'/'resource_metrics.py').read_bytes()).hexdigest(),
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
    packet_dataset=getattr(args,'packet_dataset',False)
    if packet_dataset:
        report['packet_dataset']={'status':'incomplete','cases':[],
            'capture_source_sha256':hashlib.sha256((ROOT/'lab'/'packet_capture.py').read_bytes()).hexdigest(),
            'sidecar_source_sha256':hashlib.sha256((ROOT/'lab'/'packet_dataset'/'capture.py').read_bytes()).hexdigest(),
            'scenario_spec':dataset_scenarios.SPEC,'scenario_sha256':dataset_scenarios.SHA256,
            'limits':['same project and client implementations for all samples',
                      'Xray and HTTPS take different fixed paths and client IP addresses',
                      'packet timing uses userspace receive clock; offload may change observed packet boundaries',
                      'each sample is a separate application session, not an independent project']}
    output=args.output.resolve()
    with output.open('x') as f: f.write(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    def save():
        tmp=output.with_name(output.name+'.'+secrets.token_hex(6)+'.tmp')
        try: tmp.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n'); replace_report(tmp,output)
        finally: tmp.unlink(missing_ok=True)
    compose=['docker','compose','-p',project,'-f','compose.yaml','-f','overlay.yaml']
    # The common image validates this environment value even without a UI.
    env={**os.environ,'COMPOSE_PROJECT_NAME':project,'LAB_NET_PREFIX':prefix,'LAB_DASHBOARD_PORT':'8765'}
    created=False; cleanup_error=None; stage='preparation'
    try:
        for name in ('compose.yaml',):shutil.copy2(ROOT/name,base/name)
        # Comparison needs no dashboard: remove its block and non-internal UI
        # network only from this disposable copy, leaving the baseline intact.
        compose_path=base/'compose.yaml'; text=compose_path.read_text()
        start_marker='  dashboard:\n'; end_marker='\nnetworks:\n'; ui='  ui: {}\n'
        if text.count(start_marker)!=1 or text.count(end_marker)!=1 or text.count(ui)!=1:
            raise RuntimeError('unexpected dashboard or UI network configuration')
        start=text.index(start_marker); end=text.index(end_marker,start)
        compose_path.write_text((text[:start]+text[end:]).replace(ui,'',1))
        shutil.copytree(ROOT/'lab',base/'lab',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name in ('health','dpi','client','results'):(base/'state'/name).mkdir(parents=True,mode=0o700)
        # Verify the actual application in the selected image against the
        # declared workload, using socketpairs rather than live traffic.
        for name in ('workload_contract.py','test_workload_alignment.py'):
            shutil.copy2(ROOT/'lab'/name,base/'state'/'results'/name)
        execute([sys.executable,'lab/certs.py'],cwd=base,env=env,timeout=30)
        for slot in profiles.slots(matrix):
            suffix=profiles.suffix(slot)
            for role in ('dpi','health'):
                (base/'state'/(role+'-xray'+suffix)).mkdir(mode=0o700)
            folder=base/('xray'+suffix)
            folder.mkdir(mode=0o700)
            server,client=configs(prefix,str(uuid.uuid4()))
            if matrix:
                profiles.configure(server,client,prefix,slot,execute,xray_image,reuse=reuse)
            for name,value in (('server.json',server),('client.json',client)):
                path=folder/name; path.write_text(json.dumps(value)); path.chmod(0o600)
        diagnostic = nodelay.plan(args.seed,args.per_cell) if getattr(args,'nodelay_ab',False) else None
        no_tickets = getattr(args,'nodelay_no_tickets',False)
        (base/'overlay.yaml').write_text(overlay(prefix,lab_image,xray_image,matrix=matrix,
                                                diagnostic=diagnostic,no_tickets=no_tickets,reuse=reuse))
        rendered=json.loads(execute(compose+['config','--format','json'],cwd=base,env=env,timeout=20))
        validate_compose(rendered,base,lab_image,xray_image,matrix=matrix)
        report['network_configuration']={'all_compose_networks_internal':True,'published_ports':0,'dashboard_started':False}
        created=True
        stage='start_services'
        execute(compose+['up','-d','--no-build','--pull','never'],cwd=base,env=env,timeout=60)
        stage='listener_readiness'
        wait_local_health(base)
        stage='xray_version'
        version=execute(compose+['exec','-T','xray_server','xray','version'],cwd=base,env=env,timeout=15)
        report['xray_version']=version.splitlines()[0] if version else 'unknown'
        report['app_sha256']=execute(compose+['exec','-T','app','python','-c',
            "import hashlib;print(hashlib.sha256(open('/lab/lab.py','rb').read()).hexdigest())"],cwd=base,env=env,timeout=15)
        stage='workload_alignment'
        execute(compose+['exec','-T','app','python','-c',
            "import sys,unittest;sys.path.insert(0,'/results');r=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromName('test_workload_alignment'));sys.exit(0 if r.wasSuccessful() else 1)"],cwd=base,env=env,timeout=20)
        report['workload_alignment_verified']=True; save()
        cfg={'mode':'fingerprint_observe','delay_ms':0}
        (base/'state/dpi/config.json').write_text(json.dumps(cfg))
        stage='isolation_controls'
        for slot in profiles.slots(matrix):
            directory=base/'state'/('dpi-xray'+profiles.suffix(slot))
            (directory/'config.json').write_text(json.dumps(cfg))
            checks,negative=check_isolation(compose,base,env,prefix,slot)
            if matrix:
                report.setdefault('profile_checks',{})[profiles.XRAY[slot]]=checks
            else:
                report['isolation_checks']=checks
                report['canary_negative_result']=negative
            save()
            if not all(checks.values()):raise RuntimeError(f'local isolation checks failed for slot {slot}')
        if diagnostic:
            stage='nodelay_diagnostic'
            report['no_tickets']=no_tickets
            nodelay.measure(execute,compose,base,env,report,save,PROBE,output,diagnostic)
            report['probes_complete']=True
            return report
        if matrix:
            stage='profile_comparison'
            profiles.measure(execute,compose,base,env,report,save,PROBE,
                             output if args.matrix_capture else None,reuse=reuse)
            report['probes_complete']=True
            return report  # finally verifies cleanup and saves the final status.
        tasks=[(group,load) for group in GROUPS for load in LOADS for _ in range(args.per_cell)]
        if packet_dataset:
            tasks += [(group,load) for group in ('xray','https') for load in dataset_scenarios.EXTRA for _ in range(args.per_cell)]
        random.Random(args.seed).shuffle(tasks)
        report['plan']=[{'group':g,'load':l} for g,l in tasks]; save()
        stage='workload_sessions'
        for group,load in tasks:
            dataset_row=None; sensor=None
            if packet_dataset and group in ('xray','https'):
                dataset_row={'group':group,'load':load,'status':'incomplete','capture':None}
                report['packet_dataset']['cases'].append(dataset_row); save()
                obs,local,remote,port=(('dpi_xray',prefix+'.142.4',prefix+'.142.5',8000) if group=='xray' else
                                       ('dpi',prefix+'.142.3',prefix+'.142.2',8001))
                sensor=dataset_capture.start(execute,compose,base,env,project,lab_image,obs,local,remote,port,'tcp')
            try:
                extra=[json.dumps(dataset_scenarios.EXTRA[load])] if load in dataset_scenarios.EXTRA else []
                row=json.loads(execute(compose+['exec','-T','app','python','-c',PROBE,group,load,*extra],cwd=base,env=env,timeout=60))
            finally:
                if sensor is not None:
                    time.sleep(.3)
                    try:
                        dataset_row['capture']=dataset_capture.stop(execute,sensor)
                    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
                        dataset_row['capture_error']=str(exc)
                        raise
                    finally:
                        save()
            if dataset_row is not None:
                dataset_row['application_outcome']=row.get('application_outcome',row.get('outcome'))
                dataset_row['measurement_mode']='cold_transport_tcp_session'
                cap=dataset_row['capture']
                dataset_row['status']='observed' if cap.get('packets') and cap.get('quality')=='no_known_capture_loss' else 'inconclusive'
                save()
                if dataset_row['status']!='observed': raise RuntimeError('packet dataset capture incomplete or empty')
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
        if getattr(args,'sni_experiment',False):
            stage='sni_experiment'
            run_sni_cases(base,compose,env,args.seed,report,save)
        if getattr(args,'shared_policy',False):
            stage='shared_experiment'
            run_sni_cases(base,compose,env,args.seed,report,save,shared=True,bulk=getattr(args,'bulk',False))
        if getattr(args,'aligned',False):
            stage='aligned_experiment'
            node_image=image_id(args.aligned_node_image) if getattr(args,'aligned_node_image',None) else None
            aligned_xray.run(execute,compose,base,env,project,lab_image,prefix,args.seed,report,save,node_image,
                             getattr(args,'aligned_groups',None),getattr(args,'aligned_loads',None))
        if packet_dataset:
            report['packet_dataset']['status']='pass'; save()
        report['probes_complete']=True; save()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired, RuntimeError) as exc:
        report['error']=type(exc).__name__+': '+str(exc); report['failure_stage']=stage
        if created and stage=='listener_readiness':
            report['service_diagnostics']={}
            for role in ('app','client','dpi','relay','relay_backup','exit','control','https'):
                try:
                    cid=execute(compose+['ps','-a','-q',role],cwd=base,env=env,timeout=10)
                    if cid:
                        state=json.loads(execute(['docker','inspect','--format','{{json .State}}',cid],timeout=10))
                        observed=subprocess.run(['docker','logs','--tail','12',cid],capture_output=True,text=True,timeout=10)
                        logs=observed.stdout+'\n'+observed.stderr
                        report['service_diagnostics'][role]={'status':state.get('Status'),'exit_code':state.get('ExitCode'),
                                                               'oom_killed':state.get('OOMKilled'),'logs':logs[-1500:]}
                except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired): pass
        save()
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
    p.add_argument('--matrix',action='store_true',help='compare Rogue and four VLESS profiles with identical SOCKS workloads')
    p.add_argument('--nodelay-ab',action='store_true',help='test TCP_NODELAY independently at both Rogue TLS endpoints')
    p.add_argument('--nodelay-no-tickets',action='store_true',help='disable TLS 1.3 session tickets only in the diagnostic exit')
    p.add_argument('--matrix-capture',action='store_true',help='also save packet metadata per matrix branch (.packets.json.gz)')
    p.add_argument('--xhttp-reuse',action='store_true',help='require one primed outer connection per XHTTP branch')
    p.add_argument('--sni-experiment',action='store_true',help='also run local matching/nonmatching SNI rule against Xray and HTTPS')
    p.add_argument('--shared-policy',action='store_true',help='also test pass versus unconditional TCP disconnect with HTTPS control')
    p.add_argument('--bulk',action='store_true',help='add large HTTP session to shared-policy Xray cases')
    p.add_argument('--packet-dataset',action='store_true',help='capture each Xray and HTTPS workload in a separate sensor window')
    p.add_argument('--aligned',action='store_true',help='record paired cold/warm Xray, HTTP/1.1, HTTP/2 and TLS 1.2 controls')
    p.add_argument('--aligned-node-image',help='optional local Node image for an additional independent HTTPS stack')
    p.add_argument('--aligned-groups',nargs='+',choices=(*aligned_xray.GROUPS,'node_https1'))
    p.add_argument('--aligned-loads',nargs='+',choices=aligned_xray.LOADS)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    if args.nodelay_no_tickets and not args.nodelay_ab:
        p.error('--nodelay-no-tickets requires --nodelay-ab')
    if args.nodelay_ab and (args.matrix or args.sni_experiment or args.shared_policy or args.aligned or args.packet_dataset):
        p.error('--nodelay-ab is a separate experiment')
    if args.matrix_capture and not args.matrix: p.error('--matrix-capture requires --matrix')
    if args.xhttp_reuse and not args.matrix_capture: p.error('--xhttp-reuse requires --matrix --matrix-capture')
    if args.matrix and (args.sni_experiment or args.shared_policy or args.aligned or args.packet_dataset):
        p.error('--matrix is a separate experiment')
    if args.bulk and not args.shared_policy: p.error('--bulk requires --shared-policy')
    if (args.aligned_node_image or args.aligned_groups or args.aligned_loads) and not args.aligned: p.error('aligned options require --aligned')
    try: result=run(args,matrix=args.matrix)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
        print('xray_compare: '+str(exc),file=sys.stderr); return 1
    display={k:v for k,v in result.items() if k not in ('sessions','plan','aligned','packet_dataset')}
    for key in ('aligned','packet_dataset'):
        if key in result: display[key]={'status':result[key].get('status'),'cases':len(result[key].get('cases',[]))}
    print(json.dumps(display,ensure_ascii=False,indent=2))
    return 0 if result['status']=='ok' and result['cleanup_ok'] else 1


if __name__=='__main__':sys.exit(main())
