#!/usr/bin/env python3
"""Run one disposable, local-only AWG TCP-over-TUN connectivity experiment.

Requires pre-existing local images and a local Docker daemon. No images are
pulled. A successful result is not a VPN security or censorship-resistance test.
"""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent))
import awg_preflight
import workload_contract
from awg_lab import keys, prepare, roles


class Unsupported(RuntimeError): pass
class Inconclusive(RuntimeError): pass


def command(args, *, timeout=30):
    proc=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
    if proc.returncode: raise RuntimeError('command failed: '+args[0]+' exit '+str(proc.returncode))
    return proc.stdout.strip()


def local_docker():
    host=os.environ.get('DOCKER_HOST'); explicit_context=os.environ.get('DOCKER_CONTEXT')
    if host and not explicit_context:
        if not host.startswith('unix://'): raise ValueError('only local Docker socket supported')
        return
    context=explicit_context or command(['docker','context','show'])
    doc=json.loads(command(['docker','context','inspect',context]))
    if len(doc)!=1 or not doc[0].get('Endpoints',{}).get('docker',{}).get('Host','').startswith('unix://'):
        raise ValueError('only local Docker context supported')


def ensure_image(image):
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',image): raise ValueError('full local image ID required')
    actual=command(['docker','image','inspect','--format','{{.Id}}',image])
    if actual!=image: raise ValueError('local image ID mismatch')


def ensure_subnets(prefix):
    prepare.validate_prefix(prefix); requested=ipaddress.ip_network(prefix+'.0.0/16')
    ids=command(['docker','network','ls','-q']).splitlines()
    rows=json.loads(command(['docker','network','inspect',*ids])) if ids else []
    for row in rows:
        for config in ((row.get('IPAM') or {}).get('Config') or []):
            value=config.get('Subnet')
            if value and ':' not in value and requested.overlaps(ipaddress.ip_network(value,strict=False)):
                raise ValueError('requested prefix overlaps an existing Docker network')


def ensure_project_unused(project):
    projects=json.loads(command(['docker','compose','ls','--all','--format','json']) or '[]')
    if any(x.get('Name')==project for x in projects): raise RuntimeError('generated project collision')
    for resource in ('container','network','volume'):
        if command(['docker',resource,'ls','-q','--filter','label=com.docker.compose.project='+project]):
            raise RuntimeError('generated project has existing resources')


PROBE=r'''import errno,fcntl,json,os,struct
result={'device_open':False,'created':False,'errno':None}
try:
 fd=os.open('/dev/net/tun',os.O_RDWR); result['device_open']=True
 try:
  fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'awgtst%d',0x0001|0x1000)); result['created']=True
 finally: os.close(fd)
except OSError as exc: result['errno']=exc.errno
print(json.dumps(result))'''

UDP_PEER_SERVER=r'''import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('10.253.240.1',12001)); s.settimeout(1)
deadline=time.monotonic()+60
while time.monotonic()<deadline:
 try:
  data,source=s.recvfrom(2048)
  if source[0] in ('10.253.240.1','10.253.240.2'): s.sendto(data,source)
 except socket.timeout: pass
s.close()'''

UDP_PEER_CLIENT=r'''import json,secrets,socket,sys,time
role=sys.argv[1]; local='10.253.240.1' if role=='control' else '10.253.240.2'
sizes=(32,512,1200); deadline=time.monotonic()+8; success=False
while time.monotonic()<deadline:
 try:
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
   s.settimeout(1); s.bind((local,0))
   for n in sizes:
    payload=secrets.token_bytes(n); s.sendto(payload,('10.253.240.1',12001)); data,source=s.recvfrom(2048)
    if data!=payload or source!=('10.253.240.1',12001): raise ValueError('invalid echo')
  success=True; break
 except (OSError,ValueError): time.sleep(.1)
print(json.dumps({'success':success,'verified_sizes':sizes if success else [],'role':role}))
if not success: raise SystemExit(1)'''


def udp_peer_probe(server,client):
    """Application UDP on the two AWG peer namespaces, not the app adapter."""
    command(['docker','exec','-d',server,'python','-u','-c',UDP_PEER_SERVER],timeout=15)
    control=json.loads(command(['docker','exec',server,'python','-c',UDP_PEER_CLIENT,'control'],timeout=20))
    peer=json.loads(command(['docker','exec',client,'python','-c',UDP_PEER_CLIENT,'client'],timeout=20))
    if not (control.get('success') is True and peer.get('success') is True and control.get('verified_sizes')==[32,512,1200] and peer.get('verified_sizes')==[32,512,1200]):
        raise RuntimeError('AWG peer UDP verification failed')
    return {'status':'pass','scope':'peer_TUN_only','positive_control':control,'peer':peer,
            'limitations':['not from the app container or to the external control container']}


def tun_probe(image,device,capability):
    args=['docker','run','--rm','--pull','never','--network','none','--read-only','--cap-drop','ALL',
          '--security-opt','no-new-privileges:true','--entrypoint','python']
    if device: args+=['--device','/dev/net/tun:/dev/net/tun:rw']
    if capability: args+=['--cap-add','NET_ADMIN']
    try: return json.loads(command(args+[image,'-c',PROBE],timeout=20))
    except (RuntimeError,ValueError,subprocess.TimeoutExpired):
        return {'probe_error':True,'device_open':None,'created':None,'errno':None}


def parse_role(log,role):
    parsed=[]
    for line in log.splitlines():
        try: row=json.loads(line)
        except ValueError: continue
        if isinstance(row,dict) and row.get('role')==role: parsed.append(row)
    return parsed

def collect_workloads(app,report,plan,project,app_log=None):
    """Collect every completed row even when the app did not finish its plan."""
    if app_log is None: app_log=command(['docker','logs',app],timeout=15)
    app_rows=parse_role(app_log,'app')
    identities=parse_role(app_log,'workload_identity')
    report['workload_runtime_sha_verified']=(len(identities)==1 and
        identities[0].get('roles_sha256')==report['source_sha256']['roles.py'] and
        identities[0].get('contract_sha256')==report['source_sha256']['workload_contract.py'] and
        identities[0].get('workload_spec_sha256')==workload_contract.SPEC_SHA256)
    rows=[entry.get('session') for entry in parse_role(app_log,'workload_session')]
    report['workload_sessions']=rows
    report['workload_complete']=(report['workload_runtime_sha_verified'] and len(rows)==len(plan) and
        all(isinstance(row,dict) and row.get('load')==case['load'] and row.get('repetition')==case['repetition']
            and row.get('tunnel_id')==project and row.get('measurement_mode')=='warm_tunnel_tcp_session'
            for row,case in zip(rows,plan)) and
        any(x.get('workload_complete') is True and x.get('workload_sessions')==len(rows) for x in app_rows))
    return rows


def assess_observer(obs,profile,seed):
    if obs.get('profile')!=profile or obs.get('seed')!=seed or obs.get('parameters')!=roles.PROFILES[profile]:
        raise RuntimeError('observer did not apply requested profile')
    directions=obs.get('directions',{}); pending=obs.get('pending_at_stop',{}); reordered=obs.get('reordered',{})
    if not all(isinstance(x,dict) for x in (directions,pending,reordered)):
        raise RuntimeError('invalid observer counters')
    for name in ('client_to_server','server_to_client'):
        counts=directions.get(name,{})
        if not isinstance(counts,dict): raise RuntimeError('invalid observer counters')
        fields=('received','received_bytes','simulated_drops','queue_drops','forwarded','forwarded_bytes','send_errors')
        if any(type(counts.get(k)) is not int or counts[k]<0 for k in fields) or type(pending.get(name)) is not int or type(reordered.get(name)) is not int or pending[name]<0 or reordered[name]<0:
            raise RuntimeError('invalid observer counters')
        if counts['received']!=counts['simulated_drops']+counts['queue_drops']+counts['forwarded']+counts['send_errors']+pending[name]:
            raise RuntimeError('observer accounting mismatch')
        if counts['queue_drops'] or counts['send_errors']: raise RuntimeError('observer queue overflow or send error')
    if any(pending.values()): raise Inconclusive('observer queue contained pending datagrams at shutdown')
    if profile=='loss' and not sum(x['simulated_drops'] for x in directions.values()):
        raise Inconclusive('no simulated drop observed in this short session')
    if profile=='reorder' and not sum(reordered.values()):
        raise Inconclusive('no reordering observed in this short session')
    return directions


def run(args):
    if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be a new file in an existing directory')
    suite=getattr(args,'suite',False) is True
    udp_probe=getattr(args,'udp_probe',False) is True
    per_cell=getattr(args,'per_cell',1) if suite else 1
    plan=workload_contract.build_plan(args.seed,per_cell) if suite else []
    local_docker(); ensure_image(args.awg_image); ensure_image(args.lab_image); ensure_subnets(args.prefix)
    project='rogue-awg-'+secrets.token_hex(8); ensure_project_unused(project)
    output=args.output.resolve(); temporary=Path(tempfile.mkdtemp(prefix='rogue-awg-',dir='/private/tmp')); os.chmod(temporary,0o700)
    report={'schema':1,'status':'incomplete','time':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'project':project,'prefix':args.prefix,'backend':args.backend,'profile':args.profile,
            'seed':args.seed,'impairment_parameters':roles.PROFILES[args.profile], 'awg_image_id':args.awg_image,
            'awg_profile':args.awg_profile,'awg_profile_parameters':{'client':roles.AWG_PROFILES[args.awg_profile], 'server':{}},
            'lab_image_id':args.lab_image,'temporary_directory':str(temporary),
            'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in
                             (ROOT/'run.py',ROOT/'prepare.py',ROOT/'roles.py',ROOT/'keys.py',ROOT.parent/'udp_impair.py',ROOT.parent/'workload_contract.py')},
            'limitations':['local Docker IPv4 TCP-over-TUN smoke only; no actual internet or Windows',
                'fixed experimental AWG profile; resistance not measured',
                'host routes, host reachability, IPv6 and DNS are not verified',
                'TUN capability probes are separate no-network containers, not all possible failures',
                'image provenance and security not verified by this runner',
                'seed controls random decisions only for an identical datagram arrival order']}
    if suite:
        report.update(workload_spec=workload_contract.SPEC,workload_spec_sha256=workload_contract.SPEC_SHA256,
                      measurement_mode='warm_tunnel_tcp_session',workload_per_load=per_cell,
                      workload_plan=plan,workload_complete=False,workload_sessions=[],tunnel_id=project,
                      workload_runtime_sha_verified=False,
                      workload_alignment_verified=False,
                      workload_alignment_fixture_sha256=hashlib.sha256((ROOT.parent/'test_awg_workloads.py').read_bytes()).hexdigest())
        report['limitations'].extend(['all TCP sessions share one prewarmed AWG tunnel',
              'AWG and other transports are not interleaved session-by-session',
              'observer byte counters include warmup, suite and teardown traffic',
              'workload alignment fixture runs on host Python; container uses copied source and independently verifies responses'])
    if udp_probe:
        report['limitations'].extend(['UDP application probe connects directly between the two AWG peer TUN addresses, not through the app adapter',
                                      'observer counters also include the optional peer UDP probe'])
    fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f: json.dump(report,f)
    def save():
        path=output.with_name(output.name+'.'+secrets.token_hex(6)+'.tmp')
        try:
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2,ensure_ascii=False)
            os.replace(path,output)
        finally: path.unlink(missing_ok=True)
    compose=None; app=None; created=False; cleanup_error=None
    try:
        if suite:
            command([sys.executable,'-m','unittest','discover','-s',str(ROOT.parent),'-p','test_awg_workloads.py'],timeout=30)
            report['workload_alignment_verified']=True; save()
        probes={'without_device':tun_probe(args.awg_image,False,False),
                'without_net_admin':tun_probe(args.awg_image,True,False),
                'with_net_admin':tun_probe(args.awg_image,True,True)}
        report['tun_probes']=probes; save()
        if (probes['without_device'].get('created') is not False or
            probes['without_device'].get('device_open') is not False or
            probes['without_device'].get('errno')!=2):
            raise Unsupported('missing-device control did not produce ENOENT')
        if (probes['without_net_admin'].get('created') is not False or
            probes['without_net_admin'].get('errno') not in (1,13)):
            raise Unsupported('missing-capability control did not produce EPERM/EACCES')
        if probes['with_net_admin'].get('created') is not True:
            raise Unsupported('isolated TUN creation unavailable')
        keydir=keys.generate(temporary/'keys')
        material={name:keydir/name for name in ('client.key','client.pub','server.key','server.pub')}
        base=prepare.prepare(temporary/'lab',args.prefix,args.awg_image,args.lab_image,material,args.backend,args.profile,args.seed,args.awg_profile,suite,per_cell,project if suite else '')
        compose=['docker','compose','-p',project,'-f',str(base/'compose.json')]
        config=json.loads(command(compose+['config','--format','json'],timeout=20))
        errors=awg_preflight.inspect(config,base,{args.awg_image,args.lab_image})
        if errors: raise RuntimeError('normalized Compose preflight failed')
        created=True
        command(compose+['up','-d','--no-build','--pull','never'],timeout=60)
        app=command(compose+['ps','-a','-q','app'])
        observer=command(compose+['ps','-a','-q','observer'])
        client=command(compose+['ps','-a','-q','awg_client']); server=command(compose+['ps','-a','-q','awg_server'])
        if any(not x or '\n' in x for x in (app,observer,client,server)): raise RuntimeError('unexpected service IDs')
        status=command(['docker','wait',app],timeout=60+30*per_cell if suite else 45)
        app_log=command(['docker','logs',app])
        app_rows=parse_role(app_log,'app')
        if suite:
            rows=collect_workloads(app,report,plan,project,app_log)
        observer_rows=parse_role(command(['docker','logs',observer]),'observer')
        result=next((x for x in app_rows if x.get('verified_response') is True),None)
        directions={x.get('seen') for x in observer_rows}
        report['app_exit_code']=status; report['app_result']=result
        report['observer_saw_bidirectional_udp']={'client_to_server','server_to_client'}<=directions
        save()
        if udp_probe:
            report['peer_udp_probe']=udp_peer_probe(server,client); save()
        command(compose+['stop','--timeout','3','observer'],timeout=10)
        observer_rows=parse_role(command(['docker','logs',observer]),'observer')
        stopped=[x for x in observer_rows if x.get('status')=='stopped']
        if len(stopped)!=1 or not isinstance(stopped[0].get('directions'),dict):
            raise RuntimeError('observer final counters unavailable')
        obs=stopped[0]; report['observer']=obs
        for role,container in (('client',client),('server',server)):
            verified=[x for x in parse_role(command(['docker','logs',container]),role) if x.get('status')=='profile_verified']
            expected={'jc':0,'jmin':0,'jmax':0}
            if role=='client': expected.update(roles.AWG_PROFILES[args.awg_profile])
            expected_profile=args.awg_profile if role=='client' else 'default'
            if len(verified)!=1 or verified[0].get('junk')!=expected or verified[0].get('profile')!=expected_profile or verified[0].get('backend')!=args.backend:
                raise RuntimeError('AWG '+role+' profile not confirmed by UAPI readback')
            report[role+'_profile_readback']=verified[0]
        if result is not None and result.get('direct_tcp')!={'control':'unreachable','server_tun':'unreachable'}:
            raise RuntimeError('direct TCP bypass control failed')
        if status!='0' or result is None or not report['observer_saw_bidirectional_udp']:
            raise RuntimeError('verified AWG response or bidirectional UDP observation missing')
        if suite and (not report['workload_complete'] or any(row.get('outcome')!='success' for row in rows)):
            raise RuntimeError('AWG workload suite incomplete or unsuccessful')
        directions=assess_observer(obs,args.profile,args.seed)
        if any(directions[name]['forwarded']<1 or directions[name]['forwarded_bytes']<1 for name in ('client_to_server','server_to_client')):
            raise RuntimeError('observer final counters lack bidirectional UDP')
        report['status']='ok'
    except Inconclusive as exc:
        report['status']='inconclusive'; report['reason']=str(exc)
    except Unsupported as exc:
        report['status']='unsupported'; report['reason']=str(exc)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
        report['status']='fail'; report['reason']=type(exc).__name__+': '+str(exc)
    finally:
        if suite and app:
            if created and report['status']!='ok':
                try: command(compose+['stop','--timeout','2','app'],timeout=8)
                except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
                    report['workload_stop_error']='could not stop app before log collection'
            try: collect_workloads(app,report,plan,project)
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
                report['workload_collection_error']='could not collect app logs before cleanup'
        if created:
            try:
                command(compose+['down','--remove-orphans'],timeout=60)
                for resource in ('container','network','volume'):
                    if command(['docker',resource,'ls','-q','--filter','label=com.docker.compose.project='+project]):
                        raise RuntimeError('project resources remain')
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
                cleanup_error=type(exc).__name__
        report['cleanup_ok']=cleanup_error is None
        if cleanup_error:
            report['status']='incomplete'; report['cleanup_error']=cleanup_error
        else:
            shutil.rmtree(temporary); report.pop('temporary_directory',None)
        save()
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--awg-image',required=True); p.add_argument('--lab-image',required=True)
    p.add_argument('--prefix',required=True); p.add_argument('--backend',choices=('uapi','cli'),default='uapi')
    p.add_argument('--profile',choices=tuple(roles.PROFILES),default='baseline'); p.add_argument('--seed',type=int,default=20261114)
    p.add_argument('--awg-profile',choices=tuple(roles.AWG_PROFILES),default='default')
    p.add_argument('--suite',action='store_true',help='measure four HTTP loads in one prewarmed AWG tunnel')
    p.add_argument('--udp-probe',action='store_true',help='verify UDP directly between peer TUN addresses (not the app adapter)')
    p.add_argument('--per-cell',type=int,default=1,help='TCP sessions per load in --suite, 1..20')
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    try: result=run(a)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
        p.exit(1,'awg_lab: '+type(exc).__name__+': '+str(exc)+'\n')
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result['status']=='ok' else 2 if result['status'] in ('unsupported','inconclusive') else 1


if __name__=='__main__': raise SystemExit(main())
