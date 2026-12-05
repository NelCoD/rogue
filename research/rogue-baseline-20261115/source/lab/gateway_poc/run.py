#!/usr/bin/env python3
"""Run the fixed-destination, disposable local gateway experiment."""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
sys.path.insert(0,str(LAB))
from awg_lab.run import local_docker, ensure_image, ensure_project_unused, ensure_subnets
from tun_poc.run import certs, cmd, wait_for
import workload_contract


def compose_doc(image,keys,prefix):
    common={'image':image,'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
      'security_opt':['no-new-privileges:true'],'pids_limit':64,'mem_limit':'256m',
      'tmpfs':['/tmp:rw,noexec,nosuid,size=4m'],'working_dir':'/work',
      'environment':{'PYTHONPATH':'/work:/work/tun:/work/gateway','GATEWAY_PREFIX':prefix},
      'volumes':[str(HERE)+':/work/gateway:ro',str(LAB/'tun_poc')+':/work/tun:ro',str(LAB/'workload_contract.py')+':/work/workload_contract.py:ro']}
    def svc(**kwargs): return {**common,**kwargs}
    def networks(octet,address): return {octet:{'ipv4_address':prefix+'.'+address}}
    services={
      'app':svc(command=['sleep','300'],networks=networks('appnet','1.2')),
      'resource':svc(command=['python','/work/gateway/resource.py','resource'],networks=networks('resourcenet','3.3')),
      'trap':svc(command=['python','/work/gateway/resource.py','trap'],networks=networks('resourcenet','3.4')),
      'server':svc(command=['python','/work/gateway/gateway.py','server'],cap_add=['NET_ADMIN'],devices=['/dev/net/tun:/dev/net/tun:rw'],
        sysctls={'net.ipv4.ip_forward':'1'},networks={**networks('underlay','2.3'),**networks('resourcenet','3.2')},
        volumes=common['volumes']+[str(keys/'server')+':/certs:ro']),
      'client':svc(command=['sh','-c','python /work/gateway/gateway.py client > /tmp/peer.log 2>&1; sleep 300'],cap_add=['NET_ADMIN'],
        devices=['/dev/net/tun:/dev/net/tun:rw'],sysctls={'net.ipv4.ip_forward':'1'},
        networks={**networks('appnet','1.3'),**networks('underlay','2.2')},
        volumes=common['volumes']+[str(keys/'client')+':/certs:ro']),
      'app_setup':svc(network_mode='service:app',cap_add=['NET_ADMIN'],
        command=['sh','-c',f'ip route add {prefix}.1.20/32 via {prefix}.1.3 && ip route add {prefix}.1.21/32 via {prefix}.1.3']),
      'resource_setup':svc(network_mode='service:resource',cap_add=['NET_ADMIN'],
        command=['ip','route','add',prefix+'.3.20/32','via',prefix+'.3.2'])}
    nets={name:{'internal':True,'ipam':{'config':[{'subnet':prefix+'.'+str(num)+'.0/24'}]}} for name,num in [('appnet',1),('underlay',2),('resourcenet',3)]}
    return {'services':services,'networks':nets}


def run(args):
    local_docker(); ensure_image(args.image); ensure_subnets(args.prefix)
    if ipaddress.ip_network(args.prefix+'.0.0/16').overlaps(ipaddress.ip_network('10.253.240.0/30')):
        raise ValueError('prefix overlaps fixed TUN subnet')
    if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be a new file in an existing directory')
    project='rogue-gateway-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-gateway-')); os.chmod(root,0o700)
    source=[HERE/'run.py',HERE/'gateway.py',HERE/'resource.py',HERE/'probes.py',HERE/'translate.py',LAB/'tun_poc'/'peer.py',LAB/'tun_poc'/'control.py',LAB/'tun_poc'/'checks.py',LAB/'tun_poc'/'run.py',LAB/'workload_contract.py']
    report={'schema':1,'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'project':project,'temporary_directory':str(root),'image_id':args.image,'prefix':args.prefix,'mtu':1400,
      'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in source},
      'workload_spec':workload_contract.SPEC,'workload_spec_sha256':workload_contract.SPEC_SHA256,
      'limitations':['local Docker Linux only; no internet, Windows or DPI test','TCP-over-TCP; no loss/reordering, DNS, IPv6 or VPS test',
       'one warm TLS tunnel, one sample per workload; not comparable to Xray or AWG',
       'local image provenance, complete host isolation and behavior after crash are not proven']}
    try:
        fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2)
    except BaseException:
        shutil.rmtree(root,ignore_errors=True); raise
    def save():
        temp=args.output.with_name(args.output.name+'.'+secrets.token_hex(4)+'.tmp')
        try:
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2,ensure_ascii=False)
            os.replace(temp,args.output)
        finally: temp.unlink(missing_ok=True)
    comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]; created=False
    try:
        report['docker_version']=cmd(['docker','version','--format','{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'])
        report['host_openssl']=cmd(['openssl','version'])
        certs(root/'certs'); (root/'compose.json').write_text(json.dumps(compose_doc(args.image,root/'certs',args.prefix)))
        created=True
        cmd(comp+['up','-d','--no-build','--pull','never','app','resource','trap','server'],timeout=60)
        def logs(role): return cmd(comp+['logs','--no-color','--no-log-prefix',role])
        wait_for(lambda:'"event": "listening"' in logs('server'))
        wait_for(lambda:'"event": "resource_started"' in logs('resource'))
        wait_for(lambda:'"event": "trap_started"' in logs('trap'))
        def check(role,name,timeout=45): return json.loads(cmd(comp+['exec','-T',role,'python','/work/gateway/probes.py',name],timeout=timeout).splitlines()[-1])
        report['direct_controls_before']=check('server','controls')
        report['before_route']=check('app','unrouted')
        cmd(comp+['run','--rm','--no-deps','app_setup'],timeout=30)
        cmd(comp+['run','--rm','--no-deps','resource_setup'],timeout=30)
        report['app_route']=cmd(comp+['exec','-T','app','ip','-4','route','get',args.prefix+'.1.20'])
        report['resource_route']=cmd(comp+['exec','-T','resource','ip','-4','route','get',args.prefix+'.3.20'])
        if ('via '+args.prefix+'.1.3') not in report['app_route'] or ('via '+args.prefix+'.3.2') not in report['resource_route']:
            raise RuntimeError('unexpected application or resource route')
        report['server_forward_route']=cmd(comp+['exec','-T','server','ip','-4','route','get',args.prefix+'.3.3','from',args.prefix+'.3.20','iif','rogue0'])
        report['server_rp_filter']=cmd(comp+['exec','-T','server','sh','-c','for f in /proc/sys/net/ipv4/conf/*/rp_filter; do printf "%s " "$f"; cat "$f"; done'])
        report['resource_rp_filter']=cmd(comp+['exec','-T','resource','sh','-c','for f in /proc/sys/net/ipv4/conf/*/rp_filter; do printf "%s " "$f"; cat "$f"; done'])
        report['server_forwarding']=cmd(comp+['exec','-T','server','sh','-c','for f in /proc/sys/net/ipv4/conf/*/forwarding; do printf "%s " "$f"; cat "$f"; done'])
        report['server_snmp_before']=cmd(comp+['exec','-T','server','cat','/proc/net/snmp'])
        report['resource_snmp_before']=cmd(comp+['exec','-T','resource','cat','/proc/net/snmp'])
        save()
        wrong=cmd(comp+['run','--rm','--no-deps','client','python','/work/tun/checks.py','wrong_server'],timeout=20)
        report['server_identity']=json.loads(wrong.splitlines()[-1])
        bad=cmd(comp+['run','--rm','--no-deps','client','python','/work/tun/checks.py','bad_auth'],timeout=20)
        report['bad_auth']=json.loads(bad.splitlines()[-1])
        injected=cmd(comp+['run','--rm','--no-deps','client','python','/work/gateway/probes.py','injected'],timeout=25)
        report['server_policy_probe']=json.loads(injected.splitlines()[-1])
        def stopped_server_events():
            return [json.loads(line) for line in logs('server').splitlines() if line.startswith('{') and json.loads(line).get('event')=='relay_stopped']
        wait_for(lambda:bool(stopped_server_events()))
        injection_event=stopped_server_events()[-1]
        report['server_injection_counters']=injection_event['counters']
        report['server_injection_rejected_samples']=injection_event['rejected_samples']
        samples=report['server_injection_rejected_samples']
        trap=any(x.get('direction')=='in' and x.get('src')==args.prefix+'.1.2' and x.get('dst')==args.prefix+'.3.4' for x in samples)
        spoof=any(x.get('direction')=='in' and x.get('src')==args.prefix+'.1.9' and x.get('dst')==args.prefix+'.3.3' for x in samples)
        if report['server_injection_counters']['received']<1 or report['server_injection_counters']['rejected_in']<3 or not (trap and spoof):
            raise RuntimeError('server did not observe allowed and rejected injection packets')
        report['direct_controls_after_policy']=check('server','controls')
        cmd(comp+['up','-d','--no-build','--pull','never','client'],timeout=60)
        def client_log(): return cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])
        wait_for(lambda:'"event": "authenticated"' in client_log())
        report['direct_routes_after_tunnel']=check('app','unrouted')
        net_ids=cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+project]).splitlines()
        if len(net_ids)!=3: raise RuntimeError('unexpected network count')
        nets=json.loads(cmd(['docker','network','inspect',*net_ids]))
        report['networks']=[{'name':net['Name'],'internal':net['Internal'],'subnets':[x.get('Subnet') for x in net['IPAM']['Config']]} for net in nets]
        report['routes']={role:cmd(comp+['exec','-T',role,'ip','-4','route','show']) for role in ('app','client','server','resource','trap')}
        if any(not net['internal'] for net in report['networks']) or any('default ' in x for x in report['routes'].values()):
            raise RuntimeError('network or default-route control failed')
        report['container_runtime']=cmd(comp+['exec','-T','server','python','-c','import platform,ssl; print(platform.python_version(),ssl.OPENSSL_VERSION)'])
        report['ip_forward']={role:cmd(comp+['exec','-T',role,'cat','/proc/sys/net/ipv4/ip_forward']) for role in ('client','server')}
        if any(x!='1' for x in report['ip_forward'].values()): raise RuntimeError('forwarding disabled')
        report['positive']=check('app','positive',75)
        report['direct_controls_after']=check('server','controls')
        save()
        cmd(comp+['stop','--timeout','2','server'],timeout=15)
        wait_for(lambda:'"event": "relay_stopped"' in client_log())
        report['after_stop']=check('app','stopped')
        report['resource_and_trap_alive_after_stop']=check('resource','controls')
        report['client_tun_removed_after_stop']='rogue0' not in cmd(comp+['exec','-T','client','ip','-o','link','show'])
        report['client_events']=[json.loads(line) for line in client_log().splitlines() if line.startswith('{')]
        stop=next(x for x in report['client_events'] if x.get('event')=='relay_stopped')
        trap_dropped=any(x.get('direction')=='out' and x.get('src')==args.prefix+'.1.2' and x.get('dst')==args.prefix+'.3.4' for x in stop['rejected_samples'])
        if not (report['client_tun_removed_after_stop'] and report['after_stop']['resource_unreachable_after_stop'] and stop['counters']['sent']>0 and stop['counters']['received']>0 and trap_dropped):
            raise RuntimeError('tunnel shutdown or client packet filter control failed')
        report['status']='pass'
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,StopIteration) as exc:
        report['status']='fail'; report['reason']=str(exc)
        if created:
            for role in ('server','resource','trap','client'):
                try: report[role+'_log']=cmd(comp+['logs','--no-color','--no-log-prefix',role])[-4000:]
                except Exception: pass
            try: report['client_peer_log']=cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])[-4000:]
            except Exception: pass
            for role in ('server','resource'):
                try: report[role+'_snmp_after']=cmd(comp+['exec','-T',role,'cat','/proc/net/snmp'])
                except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=40)
            remaining={kind:cmd(['docker',kind,'ls','-q','--filter','label=com.docker.compose.project='+project]) for kind in ('container','network','volume')}
            report['cleanup_ok']=not any(remaining.values())
            if not report['cleanup_ok']: report['remaining_resources']=remaining; report['status']='fail'
        except Exception as exc:
            report['cleanup_ok']=False; report['cleanup_error']=str(exc); report['status']='fail'
        shutil.rmtree(root,ignore_errors=True); report['temporary_directory_removed']=not root.exists()
        if not report['temporary_directory_removed']: report['status']='fail'
        save()
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True); parser.add_argument('--prefix',default='10.251')
    parser.add_argument('--output',type=Path,required=True); args=parser.parse_args()
    try:
        result=run(args); print(json.dumps(result,indent=2,ensure_ascii=False)); sys.exit(0 if result['status']=='pass' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('gateway_poc: '+str(exc),file=sys.stderr); sys.exit(1)
