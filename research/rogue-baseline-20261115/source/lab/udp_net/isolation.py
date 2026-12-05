#!/usr/bin/env python3
"""Test two controlled UDP boundaries, without probing external addresses.

Creates a temporary Compose project using an already local image. The test
does not contact the Internet or any existing host service. The dedicated
"outside" echo server is another experiment container, not the Internet.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
COMPOSE = ROOT/'isolation_compose.yaml'
ROLES = ROOT/'isolation_roles.py'
EXPECTED = {'client':{'front'}, 'proxy':{'front','back'}, 'server':{'back'},
            'outside':{'outside'}, 'outside_control':{'outside'}}
COMMANDS = {'client':'wait', 'proxy':'proxy', 'server':'echo',
            'outside':'echo', 'outside_control':'wait'}
PORT = 41993


def command(args, env=None, timeout=35):
    result=subprocess.run(args,env=env,capture_output=True,text=True,timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'{args[0]} failed ({result.returncode}): {result.stderr.strip()}')
    return result.stdout.strip()


def verify_config(config, image):
    services=config.get('services',{}); networks=config.get('networks',{})
    if set(services)!=set(EXPECTED) or set(networks)!={'front','back','outside'}:
        raise RuntimeError('unexpected Compose topology')
    if any(not v.get('internal') or v.get('external') for v in networks.values()):
        raise RuntimeError('all networks must be internal and project-owned')
    for name,service in services.items():
        mounts=service.get('volumes',[])
        if (service.get('image')!=image or service.get('pull_policy')!='never' or
            service.get('build') or service.get('ports') or service.get('network_mode') or
            service.get('privileged') or service.get('devices') or service.get('cap_add') or
            service.get('entrypoint') or service.get('command')!=['python','/lab/isolation_roles.py',COMMANDS[name]] or
            not service.get('read_only') or 'ALL' not in service.get('cap_drop',[]) or
            set(service.get('networks',{}))!=EXPECTED[name] or len(mounts)!=1 or
            mounts[0].get('type')!='bind' or not mounts[0].get('read_only') or
            mounts[0].get('source')!=str(ROLES) or mounts[0].get('target')!='/lab/isolation_roles.py'):
            raise RuntimeError('unsafe Compose configuration for '+name)


def ipv4_default_route(raw):
    if not isinstance(raw,str): return None
    try:
        return any(parts[1]=='00000000' and int(parts[3],16)&1
                   for line in raw.splitlines()[1:]
                   if len(parts:=line.split())>=4)
    except ValueError: return None


def assessment(probes, server_seen, outside_seen):
    positive=probes['through_proxy']=='response' and probes['outside_control']=='response'
    direct_seen=probes['direct_server']=='response' or server_seen
    outside_direct=probes['direct_outside']=='response' or outside_seen
    if direct_seen or outside_direct: return 'fail'
    if not positive: return 'inconclusive'
    if any(probes[name] not in ('socket_error','timeout') for name in ('direct_server','direct_outside')):
        return 'inconclusive'
    return 'pass'


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True,help='already local trusted image with Python')
    args=parser.parse_args(argv)
    created=False; cleanup_error=None
    try:
        host=os.environ.get('DOCKER_HOST')
        if host and not os.environ.get('DOCKER_CONTEXT'):
            endpoint=host
        else:
            context=os.environ.get('DOCKER_CONTEXT') or command(['docker','context','show'])
            endpoint=json.loads(command(['docker','context','inspect','--format','{{json .Endpoints.docker.Host}}',context]))
        if not isinstance(endpoint,str) or not endpoint.startswith('unix://'):
            raise RuntimeError('only a local unix Docker socket is supported')
        image=command(['docker','image','inspect','--format','{{.Id}}',args.image])
        if not image.startswith('sha256:') or len(image)!=71:
            raise RuntimeError('invalid local image ID')
        project='rogue-iso-'+secrets.token_hex(8)
        projects=json.loads(command(['docker','compose','ls','--all','--format','json']) or '[]')
        if any(x.get('Name')==project for x in projects): raise RuntimeError('project name collision')
        for kind in ('container','network','volume'):
            if command(['docker',kind,'ls','-q','--filter','label=com.docker.compose.project='+project]):
                raise RuntimeError('project resource collision: '+kind)
        compose=['docker','compose','-p',project,'-f',str(COMPOSE)]
        env={**os.environ,'UDP_ISOLATION_IMAGE':image}
        verify_config(json.loads(command(compose+['config','--format','json'],env)),image)
        created=True
        try:
            command(compose+['up','-d','--no-build','--pull','never'],env,timeout=45)
            networks=command(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+project]).splitlines()
            if len(networks)!=3: raise RuntimeError('expected three isolated networks')
            inspected=json.loads(command(['docker','network','inspect',*networks]))
            if any(not n.get('Internal') or n.get('Labels',{}).get('com.docker.compose.project')!=project for n in inspected):
                raise RuntimeError('unexpected network settings')
            ids={role:command(compose+['ps','-q',role],env) for role in EXPECTED}
            if any(not v or '\n' in v for v in ids.values()): raise RuntimeError('missing or duplicate containers')
            def address(role,network):
                data=json.loads(command(['docker','inspect','--format','{{json .NetworkSettings.Networks}}',ids[role]]))
                value=data[project+'_'+network]['IPAddress']
                if not value: raise RuntimeError('missing IPv4 address')
                return value
            proxy_ip=address('proxy','front'); server_ip=address('server','back'); outside_ip=address('outside','outside')
            nonce=secrets.token_hex(12)
            labels={x:'local-isolation:'+nonce+':'+x for x in ('proxy','outside_control','direct_server','direct_outside')}
            def probe(role,ip,label):
                value=command(compose+['exec','-T',role,'python','/lab/isolation_roles.py','probe',ip,str(PORT),label],env)
                return json.loads(value)
            # Allow for listener startup without turning a single timeout into a successful negative test.
            through=outside_control=None
            for _ in range(15):
                through=probe('client',proxy_ip,labels['proxy'])
                outside_control=probe('outside_control',outside_ip,labels['outside_control'])
                if through['outcome']=='response' and outside_control['outcome']=='response': break
                time.sleep(.1)
            direct=probe('client',server_ip,labels['direct_server'])
            outside_direct=probe('client',outside_ip,labels['direct_outside'])
            raw_routes=json.loads(command(compose+['exec','-T','client','python','/lab/isolation_roles.py','routes'],env))
            server_logs=command(['docker','logs',ids['server']]); outside_logs=command(['docker','logs',ids['outside']])
            server_positive=labels['proxy'] in server_logs
            outside_positive=labels['outside_control'] in outside_logs
            server_negative=labels['direct_server'] in server_logs
            outside_negative=labels['direct_outside'] in outside_logs
            outcomes={'through_proxy':through['outcome'] if server_positive else 'missing_echo_log',
                      'outside_control':outside_control['outcome'] if outside_positive else 'missing_echo_log',
                      'direct_server':direct['outcome'],'direct_outside':outside_direct['outcome']}
            status=assessment(outcomes,server_negative,outside_negative)
            result={'schema':1,'project':project,'image_id':image,'status':status,
                    'model':'five containers and three project-owned internal Docker networks',
                    'outcomes':outcomes,'probe_errno':{'direct_server':direct['errno'],'direct_outside':outside_direct['errno']},
                    'target_logs':{'server_positive_seen':server_positive,'outside_positive_seen':outside_positive,
                                   'server_direct_seen':server_negative,'outside_direct_seen':outside_negative},
                    'client_ipv4_default_route_present':ipv4_default_route(raw_routes['ipv4']),
                    'ipv6':'not evaluated','host_access':'not tested: no safely bound host listener',
                    'internet_access':'not tested: no external address contacted',
                    'limitations':['controlled UDP ports and addresses only; timeout is not a firewall diagnosis',
                                   'Docker internal alone does not establish isolation from the host',
                                   'no IP packet capture; only endpoint observations',
                                   'results apply only to this Docker backend and configuration'],
                    'sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (COMPOSE,ROLES,Path(__file__))}}
        finally:
            if created:
                try: command(compose+['down','--remove-orphans'],env,timeout=45)
                except Exception as exc: cleanup_error=str(exc)
        if cleanup_error: raise RuntimeError('cleanup failed for '+project+': '+cleanup_error)
        result['cleanup']='completed'
        print(json.dumps(result,ensure_ascii=False,sort_keys=True))
        return 0 if status=='pass' else 1 if status=='fail' else 2
    except (OSError,ValueError,KeyError,subprocess.TimeoutExpired,RuntimeError) as exc:
        if cleanup_error: print('cleanup failed: '+cleanup_error,file=sys.stderr)
        print('udp isolation: '+str(exc),file=sys.stderr)
        return 1


if __name__=='__main__': raise SystemExit(main())
