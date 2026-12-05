#!/usr/bin/env python3
"""Disposable local TUN gateway with kernel nftables NAT; no internet."""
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

HERE=Path(__file__).resolve().parent; LAB=HERE.parent
RECORD_CONFIG = LAB.parent/'server'/'record-padding.cnf'
sys.path.insert(0,str(LAB))
from awg_lab.run import local_docker,ensure_image,ensure_project_unused,ensure_subnets
from tun_poc.run import certs,cmd,wait_for
from gateway_poc.run import compose_doc as old_compose
import workload_contract


def compose_doc(image,keys,prefix,nodelay='default'):
    doc=old_compose(image,keys,prefix)
    del doc['services']['resource_setup']
    for entry in doc['services'].values():
        entry['volumes']=entry['volumes']+[str(HERE)+':/work/nat:ro']
        entry['environment']={**entry['environment'],'PYTHONPATH':'/work:/work/tun:/work/gateway:/work/nat'}
    doc['services']['resource']['command']=['python','/work/nat/resource.py']
    doc['services']['server']['command']=['python','/work/nat/peer.py','server']
    doc['services']['client']['command']=['sh','-c','python /work/nat/peer.py client > /tmp/peer.log 2>&1; sleep 300']
    for role in ('client','server'):
        doc['services'][role]['environment']['ROGUE_TCP_NODELAY']=nodelay
        doc['services'][role]['environment']['OPENSSL_CONF']='/work/rogue-record-padding.cnf'
        doc['services'][role]['volumes'].append(str(RECORD_CONFIG)+':/work/rogue-record-padding.cnf:ro')
    return doc


def stats(text):
    lines=text.splitlines(); i=next(i for i,x in enumerate(lines) if x.startswith('Ip:'))
    return dict(zip(lines[i].split()[1:],map(int,lines[i+1].split()[1:])))


def run(args):
    local_docker(); ensure_image(args.image); ensure_subnets(args.prefix)
    if ipaddress.ip_network(args.prefix+'.0.0/16').overlaps(ipaddress.ip_network('10.253.240.0/30')): raise ValueError('prefix overlaps TUN')
    if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be a new file in an existing directory')
    project='rogue-nat-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-nat-')); os.chmod(root,0o700)
    paths=[HERE/'run.py',HERE/'peer.py',HERE/'nft_kernel.py',HERE/'resource.py',HERE/'probes.py',
           LAB/'gateway_poc'/'run.py',LAB/'gateway_poc'/'probes.py',LAB/'gateway_poc'/'resource.py',
           LAB/'tun_poc'/'run.py',LAB/'tun_poc'/'peer.py',LAB/'tun_poc'/'checks.py',LAB/'tun_poc'/'control.py',LAB/'workload_contract.py']
    report={'schema':1,'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'project':project,
       'temporary_directory':str(root),'image_id':args.image,'prefix':args.prefix,'tun_mtu':1400,'nat_backend':'Linux kernel nf_tables / conntrack',
       'fault_after_start':args.fault_after_start,'tcp_nodelay_mode':getattr(args,'tcp_nodelay','default'),
       'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
       'tls_record_config_sha256':hashlib.sha256(RECORD_CONFIG.read_bytes()).hexdigest(),
       'workload_spec':workload_contract.SPEC,'workload_spec_sha256':workload_contract.SPEC_SHA256,
       'limitations':['local Linux Docker only; no internet, Windows, VPS or censorship tests',
         'experimental custom fixed-rule netlink controller; not an audited firewall or production setup',
         'only app/resource fixed IPv4 endpoints; TCP-over-TCP; no controlled loss or DNS/IPv6',
         'one warm tunnel per run; no fair Xray/AWG comparison; host and image trust not established']}
    if args.suite:
        report.update(measurement_mode='warm_tunnel_tcp_session',seed=args.seed,workload_per_load=args.per_cell,
                      tunnel_id=project,workload_plan=workload_contract.build_plan(args.seed,args.per_cell),
                      workload_sessions=[],workload_complete=False)
        paths.append(HERE/'workload.py')
        report['source_sha256']['nat_poc/workload.py']=hashlib.sha256((HERE/'workload.py').read_bytes()).hexdigest()
    try:
        fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2)
    except BaseException:
        shutil.rmtree(root,ignore_errors=True); raise
    def save():
        tmp=args.output.with_name(args.output.name+'.'+secrets.token_hex(4)+'.tmp')
        try:
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2,ensure_ascii=False)
            os.replace(tmp,args.output)
        finally: tmp.unlink(missing_ok=True)
    comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]; created=False
    try:
        report['docker_version']=cmd(['docker','version','--format','{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'])
        atomic=cmd(['docker','run','--rm','--pull','never','--network','none','--cap-drop','ALL',
                    '--cap-add','NET_ADMIN','--security-opt','no-new-privileges','--read-only',
                    '--name',project+'-atomic','--label','org.codex.rogue-nat='+project,
                    '-v',str(HERE/'nft_kernel.py')+':/nft_kernel.py:ro','--entrypoint','python',
                    args.image,'/nft_kernel.py','atomic-probe'],timeout=25)
        report['nft_atomic_probe']=json.loads(atomic.splitlines()[-1]); save()
        certs(root/'certs'); (root/'compose.json').write_text(json.dumps(compose_doc(args.image,root/'certs',args.prefix,report['tcp_nodelay_mode'])))
        created=True
        cmd(comp+['up','-d','--no-build','--pull','never','app','resource','trap','server'],timeout=60)
        def logs(role): return cmd(comp+['logs','--no-color','--no-log-prefix',role])
        wait_for(lambda:'"event": "listening"' in logs('server'))
        wait_for(lambda:'"event": "resource_started"' in logs('resource'))
        wait_for(lambda:'"event": "trap_started"' in logs('trap'))
        if args.fault_after_start: raise RuntimeError('intentional failure after NAT server start')
        def check(role,which,name,timeout=45):
            out=cmd(comp+['exec','-T',role,'python','/work/'+which+'/probes.py',name],timeout=timeout)
            return json.loads(out.splitlines()[-1])
        def nft(role):
            code='import json,nft_kernel; print(json.dumps(nft_kernel.dump_rules()))'
            return json.loads(cmd(comp+['exec','-T',role,'python','-c',code]))
        def ipstats(role): return stats(cmd(comp+['exec','-T',role,'cat','/proc/net/snmp']))
        report['direct_controls_before']=check('server','gateway','controls')
        report['before_route']=check('app','gateway','unrouted')
        cmd(comp+['run','--rm','--no-deps','app_setup'],timeout=30)
        report['app_route']=cmd(comp+['exec','-T','app','ip','-4','route','get',args.prefix+'.1.20'])
        if ('via '+args.prefix+'.1.3') not in report['app_route']: raise RuntimeError('unexpected application route')
        wrong=cmd(comp+['run','--rm','--no-deps','client','python','/work/tun/checks.py','wrong_server'],timeout=20)
        bad=cmd(comp+['run','--rm','--no-deps','client','python','/work/tun/checks.py','bad_auth'],timeout=20)
        report['server_identity']=json.loads(wrong.splitlines()[-1]); report['bad_auth']=json.loads(bad.splitlines()[-1])
        injected=cmd(comp+['run','--rm','--no-deps','client','python','/work/nat/probes.py','injected'],timeout=25)
        report['server_policy_probe']=json.loads(injected.splitlines()[-1])
        def stopped_server_events(): return [json.loads(x) for x in logs('server').splitlines() if x.startswith('{') and json.loads(x).get('event')=='relay_stopped']
        wait_for(lambda:bool(stopped_server_events()))
        event=stopped_server_events()[-1]; report['server_injection_event']=event
        samples=event['rejected_samples']
        if event['counters']['received']<1 or event['counters']['rejected_in']<2 or not all(any(x.get('direction')=='in' and x.get('src')==src and x.get('dst')==dst for x in samples) for src,dst in ((args.prefix+'.1.2',args.prefix+'.3.4'),(args.prefix+'.1.9',args.prefix+'.3.3'))):
            raise RuntimeError('server packet policy not confirmed')
        report['direct_controls_after_policy']=check('server','gateway','controls')
        cmd(comp+['up','-d','--no-build','--pull','never','client'],timeout=60)
        def client_log(): return cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])
        wait_for(lambda:'"event": "authenticated"' in client_log())
        client_auth=next(json.loads(x) for x in client_log().splitlines() if x.startswith('{') and json.loads(x).get('event')=='authenticated')
        server_auth=[json.loads(x) for x in logs('server').splitlines() if x.startswith('{') and json.loads(x).get('event')=='authenticated'][-1]
        report['transport_socket_readback']={'client':client_auth['tcp_nodelay'],'server':server_auth['tcp_nodelay']}
        if report['tcp_nodelay_mode']!='default' and any(value!=int(report['tcp_nodelay_mode']=='on') for value in report['transport_socket_readback'].values()):
            raise RuntimeError('transport socket setting mismatch')
        report['direct_routes_after_tunnel']=check('app','gateway','unrouted')
        ids=cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+project]).splitlines()
        if len(ids)!=3: raise RuntimeError('unexpected network count')
        nets=json.loads(cmd(['docker','network','inspect',*ids]))
        report['networks']=[{'name':n['Name'],'internal':n['Internal'],'subnets':[x.get('Subnet') for x in n['IPAM']['Config']]} for n in nets]
        report['routes']={role:cmd(comp+['exec','-T',role,'ip','-4','route','show']) for role in ('app','client','server','resource','trap')}
        if any(not n['internal'] for n in report['networks']) or any('default ' in x for x in report['routes'].values()): raise RuntimeError('network or default route control failed')
        report['kernel']=cmd(comp+['exec','-T','server','uname','-r'])
        report['container_runtime']=cmd(comp+['exec','-T','server','python','-c','import platform,ssl; print(platform.python_version(),ssl.OPENSSL_VERSION)'])
        report['ip_stats_before']={role:ipstats(role) for role in ('app','client','server','resource')}
        save()
        report['mtu']=check('app','nat','mtu')
        report['icmp_echo']=check('app','nat','icmp_echo')
        report['fragmentation']=check('app','nat','fragmentation')
        report['positive']=check('app','gateway','positive',75)
        if args.suite:
            # Container CPU includes measurement execs; interface bytes include all
            # IP traffic on the underlay, not Ethernet overhead or app-only bytes.
            counter_code="""import json,pathlib,subprocess,sys,time
route=subprocess.check_output(['ip','-4','route','get',sys.argv[1]],text=True).split()
dev=route[route.index('dev')+1]
cpu=dict(line.split() for line in pathlib.Path('/sys/fs/cgroup/cpu.stat').read_text().splitlines() if len(line.split())==2)
base=pathlib.Path('/sys/class/net')/dev/'statistics'
print(json.dumps({'monotonic_ns':time.monotonic_ns(),'interface':dev,'cpu_usage_usec':int(cpu['usage_usec']),'rx_bytes':int((base/'rx_bytes').read_text()),'tx_bytes':int((base/'tx_bytes').read_text())}))"""
            def counter(role,target):
                try: return json.loads(cmd(comp+['exec','-T',role,'python','-c',counter_code,target]).splitlines()[-1])
                except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError) as exc: return {'error':type(exc).__name__}
            targets={'client':args.prefix+'.2.3','server':args.prefix+'.2.2'}
            before={role:counter(role,target) for role,target in targets.items()}
            expected_src=report['source_sha256']['nat_poc/workload.py']
            expected_contract=report['source_sha256']['workload_contract.py']
            for case in report['workload_plan']:
                out=cmd(comp+['exec','-T','app','python','/work/nat/workload.py',case['load'],str(case['repetition']),project],timeout=40)
                row=json.loads(out.splitlines()[-1]); report['workload_sessions'].append(row); save()
                if (row.get('workload_source_sha256')!=expected_src or row.get('contract_source_sha256')!=expected_contract or
                    row.get('load')!=case['load'] or row.get('repetition')!=case['repetition'] or row.get('tunnel_id')!=project):
                    raise RuntimeError('workload identity or plan mismatch')
            after={role:counter(role,target) for role,target in targets.items()}
            report['workload_resources']={'scope':'peer container cgroup CPU and underlay interface IP bytes, includes measurement overhead and background traffic; snapshots sequential', 'before':before,'after':after,'delta':{}}
            for role in targets:
                a,b=before[role],after[role]
                if 'error' not in a and 'error' not in b and a['interface']==b['interface'] and all(b[k]>=a[k] for k in ('cpu_usage_usec','rx_bytes','tx_bytes','monotonic_ns')):
                    report['workload_resources']['delta'][role]={k:b[k]-a[k] for k in ('cpu_usage_usec','rx_bytes','tx_bytes','monotonic_ns')}
                else: report['workload_resources']['delta'][role]=None
            report['workload_complete']=True; save()
            if any(row.get('outcome')!='success' for row in report['workload_sessions']):
                raise RuntimeError('one or more workload sessions failed')
        forward=cmd(comp+['exec','-T','server','ip','-4','route','get',args.prefix+'.3.3']).split()
        interface=forward[forward.index('dev')+1]
        if not interface.startswith('eth') or not interface[3:].isdigit(): raise RuntimeError('unexpected resource interface')
        cmd(comp+['exec','-T','server','ip','link','set','dev',interface,'mtu','1300'])
        try: report['remote_mtu']=check('app','nat','remote_mtu')
        finally: cmd(comp+['exec','-T','server','ip','link','set','dev',interface,'mtu','1500'])
        report['direct_controls_after']=check('server','gateway','controls')
        report['ip_stats_after']={role:ipstats(role) for role in ('app','client','server','resource')}
        report['ip_fragment_deltas']={role:{name:report['ip_stats_after'][role][name]-report['ip_stats_before'][role][name] for name in ('FragOKs','FragFails','FragCreates','ReasmReqds','ReasmOKs','ReasmFails')} for role in report['ip_stats_before']}
        if report['ip_fragment_deltas']['app']['FragCreates']<1 or not any(report['ip_fragment_deltas'][r]['ReasmOKs']>0 for r in ('client','server','resource')):
            raise RuntimeError('fragmentation or reassembly not evidenced by IP counters')
        report['nft_rules']={role:nft(role) for role in ('client','server')}
        cf=[x for x in report['nft_rules']['client'] if x['chain']=='forward']
        cp=[x for x in report['nft_rules']['client'] if x['chain']=='prerouting']
        sf=[x for x in report['nft_rules']['server'] if x['chain']=='forward']
        sp=[x for x in report['nft_rules']['server'] if x['chain']=='postrouting']
        if not (len(cf)==4 and len(cp)==2 and len(sf)==3 and len(sp)==1 and
                all(x['counters'][0]['packets']>0 for x in (cf[0],cf[1],cf[2],cf[3],cp[0],cp[1],sf[0],sf[1],sp[0])) and
                'nat' in cp[0]['expressions'] and 'nat' in sp[0]['expressions']):
            raise RuntimeError('kernel NAT or deny counters not confirmed')
        save()
        cmd(comp+['stop','--timeout','2','server'],timeout=15)
        wait_for(lambda:'"event": "relay_stopped"' in client_log())
        report['after_stop']=check('app','gateway','stopped')
        report['resource_and_trap_alive_after_stop']=check('resource','gateway','controls')
        report['client_tun_removed_after_stop']='rogue0' not in cmd(comp+['exec','-T','client','ip','-o','link','show'])
        report['client_events']=[json.loads(x) for x in client_log().splitlines() if x.startswith('{')]
        stop=next(x for x in report['client_events'] if x.get('event')=='relay_stopped')
        if not (report['client_tun_removed_after_stop'] and report['after_stop']['resource_unreachable_after_stop'] and stop['counters']['sent'] and stop['counters']['received'] and stop['counters']['icmp_errors_received']): raise RuntimeError('shutdown or remote ICMP control failed')
        report['status']='pass'
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,StopIteration,KeyError,IndexError) as exc:
        report['status']='fail'; report['reason']=str(exc)
        if created:
            for role in ('server','resource','trap','client'):
                try: report[role+'_log']=cmd(comp+['logs','--no-color','--no-log-prefix',role])[-6000:]
                except Exception: pass
            try: report['client_peer_log']=cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])[-6000:]
            except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=40)
            atomic_ids=cmd(['docker','ps','-aq','--filter','name=^/'+project+'-atomic$',
                            '--filter','label=org.codex.rogue-nat='+project]).splitlines()
            for container in atomic_ids: cmd(['docker','rm','-f',container])
            remaining={kind:cmd(['docker',kind,'ls','-q','--filter','label=com.docker.compose.project='+project]) for kind in ('container','network','volume')}
            atomic_remaining=cmd(['docker','ps','-aq','--filter','name=^/'+project+'-atomic$'])
            report['cleanup_ok']=not any(remaining.values()) and not atomic_remaining
            if not report['cleanup_ok']: report['remaining_resources']=remaining; report['status']='fail'
        except Exception as exc:
            report['cleanup_ok']=False; report['cleanup_error']=str(exc); report['status']='fail'
        shutil.rmtree(root,ignore_errors=True); report['temporary_directory_removed']=not root.exists()
        if not report['temporary_directory_removed']: report['status']='fail'
        save()
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--image',required=True); parser.add_argument('--prefix',default='10.251'); parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--fault-after-start',action='store_true',help='inject failure for cleanup test; expected exit status 1')
    parser.add_argument('--suite',action='store_true',help='run seeded HTTP workload sessions in one warm tunnel')
    parser.add_argument('--tcp-nodelay',choices=('default','off','on'),default='default',help='set and verify TCP_NODELAY on both outer TLS sockets')
    parser.add_argument('--seed',type=int,default=20261114); parser.add_argument('--per-cell',type=int,default=1)
    try:
        result=run(parser.parse_args()); print(json.dumps(result,indent=2,ensure_ascii=False)); sys.exit(0 if result['status']=='pass' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('nat_poc: '+str(exc),file=sys.stderr); sys.exit(1)
