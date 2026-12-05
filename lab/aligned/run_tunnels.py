#!/usr/bin/env python3
"""Paired cold/warm Rogue and AWG measurements in disposable projects."""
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

HERE=Path(__file__).resolve().parent; LAB=HERE.parent
sys.path.insert(0,str(LAB))
from aligned import capture
from awg_lab import keys,prepare
from awg_lab.run import ensure_image,ensure_subnets,ensure_project_unused,local_docker,tun_probe
from dpi_tcp_poc.run import compose_doc as rogue_compose
from dpi_udp_awg.run import build_spec
from nat_poc.run import RECORD_CONFIG
from packet_dataset import scenarios
from packet_dataset.run_controls import atomic
from tun_poc.run import certs,cmd,wait_for
from xray_compare.run import execute
import workload_contract

LOADS=tuple(scenarios.LOADS)


def workload(comp,group,load,project,prefix):
    spec=scenarios.LOADS[load]
    if group=='rogue':
        script="import sys,json,workload_contract as c,workload; c.LOADS[sys.argv[1]]=json.loads(sys.argv[3]); print(json.dumps(workload.session(sys.argv[1],1,sys.argv[2],sys.argv[4])))"
        command=['python','-c',script,load,project,json.dumps(spec),prefix+'.1.20']
    else:
        script="import sys,json; sys.path.insert(0,'/lab/awg_lab'); import roles; roles.workload_contract.LOADS[sys.argv[1]]=json.loads(sys.argv[3]); print(json.dumps(roles.workload_session({'load':sys.argv[1],'repetition':1},sys.argv[2])))"
        command=['python','-c',script,load,project,json.dumps(spec)]
    row=json.loads(cmd(comp+['exec','-T','app',*command],timeout=90).splitlines()[-1])
    expected=len(workload_contract.BODIES[spec['path']])*spec['requests']
    if row.get('outcome')!='success' or row.get('useful_down')!=expected: raise RuntimeError('tunnel application response failed')
    return row


def one_case(args,item,path,*,rogue_cert_dir=None,rogue_topology=rogue_compose,rogue_readback=None):
    group,load=item['group'],item['load']; project='rogue-align-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-align-',dir=str(Path('/tmp').resolve()))); os.chmod(root,0o700)
    result={**item,'project':project,'status':'incomplete','cleanup_ok':None,
            'temporary_directory':str(root),'cases':[]}
    def save(): atomic(path,result)
    save(); comp=[]; created=False
    try:
        if group=='rogue':
            keys_dir=rogue_cert_dir
            if keys_dir is None:
                keys_dir=root/'certs'
                certs(keys_dir)
            spec=rogue_topology(args.lab_image,keys_dir,args.prefix,'nonmatch')
            (root/'compose.json').write_text(json.dumps(spec))
            comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]
            created=True; cmd(comp+['up','-d','--no-build','--pull','never','app','resource','server','observer'],timeout=60)
            def logs(service): return cmd(comp+['logs','--no-color','--no-log-prefix',service])
            for service in ('server','observer'): wait_for(lambda service=service:'"event": "listening"' in logs(service),seconds=20)
            wait_for(lambda:'"event": "resource_started"' in logs('resource'),seconds=20)
            cmd(comp+['run','--rm','--no-deps','app_setup'],timeout=30)
            check="import socket,sys;s=socket.socket();s.settimeout(2);sys.exit(1 if s.connect_ex((sys.argv[1],11000))==0 else 0)"
            cmd(comp+['exec','-T','app','python','-c',check,args.prefix+'.3.3'],timeout=8)
            positive="import socket,sys;s=socket.create_connection((sys.argv[1],11000),timeout=2);s.close()"
            cmd(comp+['exec','-T','server','python','-c',positive,args.prefix+'.3.3'],timeout=8)
            result['isolation_checks']={'app_direct_resource':'unreachable','server_direct_resource':'reachable'}; save()
            local,remote,port,protocol=args.prefix+'.2.3',args.prefix+'.2.2',4433,'tcp'
            peers=('client',)
        else:
            material_dir=keys.generate(root/'keys')
            material={n:material_dir/n for n in ('client.key','client.pub','server.key','server.pub')}
            base=prepare.prepare(root/'lab',args.prefix,args.awg_image,args.lab_image,material,'uapi','baseline',args.seed,'junk3')
            build_spec(base,'pass')
            comp=['docker','compose','-p',project,'-f',str(base/'compose.json')]
            created=True; cmd(comp+['up','-d','--no-build','--pull','never','observer','control','app'],timeout=60)
            def logs(service): return cmd(comp+['logs','--no-color','--no-log-prefix',service])
            wait_for(lambda:'"event": "listening"' in logs('observer'),seconds=20)
            check="import socket,sys;s=socket.socket();s.settimeout(2);sys.exit(1 if s.connect_ex((sys.argv[1],11000))==0 else 0)"
            cmd(comp+['exec','-T','app','python','-c',check,args.prefix+'.144.3'],timeout=8)
            result['isolation_checks']={'app_direct_resource':'unreachable'}; save()
            local,remote,port,protocol=args.prefix+'.142.3',args.prefix+'.142.2',51820,'udp'
            peers=('awg_client','awg_server')
        # The sensor starts before the outer transport/peers exist, so a cold
        # observation cannot silently omit a startup handshake.
        for phase in ('cold','warm'):
            entry={'group':group,'load':load,'phase':phase,'status':'incomplete'}
            result['cases'].append(entry); save()
            sensor=capture.start(execute,comp,root,os.environ.copy(),project,args.lab_image,'observer',local,remote,port,protocol)
            try:
                if phase=='cold':
                    if group=='rogue':
                        cmd(comp+['up','-d','--no-build','--pull','never','client'],timeout=60)
                        def peerlog(): return cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])
                        wait_for(lambda:'"event": "authenticated"' in peerlog(),seconds=25)
                    else:
                        cmd(comp+['up','-d','--no-build','--pull','never','awg_client','awg_server'],timeout=60)
                        for peer in peers:
                            wait_for(lambda peer=peer:'"status": "profile_verified"' in logs(peer) and '"status": "listening"' in logs(peer),seconds=25)
                        positive="import socket,sys;s=socket.create_connection((sys.argv[1],11000),timeout=4);s.close()"
                        cmd(comp+['exec','-T','awg_server','python','-c',positive,args.prefix+'.144.3'],timeout=8)
                        result['isolation_checks']['server_direct_resource']='reachable'
                    result['peer_ids']={p:cmd(comp+['ps','-q',p]) for p in peers}; save()
                else:
                    current={p:cmd(comp+['ps','-q',p]) for p in peers}
                    if current!=result['peer_ids']: raise RuntimeError('peer changed between cold and warm phases')
                entry['application']=workload(comp,group,load,project,args.prefix)
            finally:
                time.sleep(.5); entry['capture_raw']=capture.stop(execute,sensor); save()
            raw=entry['capture_raw']
            entry['capture']=capture.segment(raw,raw['capture_origin_ns'],protocol,phase)
            entry['prewarm_verified']=phase=='warm'
            entry['state_evidence']='same peer container after successful cold workload' if phase=='warm' else 'observer ready before outer peer startup'
            valid=(raw.get('quality')=='no_known_capture_loss' and entry['capture']['phase_check']=='valid')
            entry['status']='observed' if valid else 'inconclusive'; save()
            if not valid: raise RuntimeError('tunnel phase capture incomplete or inconsistent')
        if group=='rogue' and rogue_readback is not None:
            result['peer_readback']=rogue_readback(comp)
        if group=='awg':
            cmd(comp+['stop','--timeout','3','observer'],timeout=12)
            events=[json.loads(s) for s in logs('observer').splitlines() if s.startswith('{')]
            summaries=[x for x in events if x.get('event')=='stopped']
            if len(summaries)!=1: raise RuntimeError('AWG observer summary unavailable')
            stats=summaries[0]['directions']
            seen={d:sum(f['totals'][d]['packets'] for e in result['cases'] for f in e['capture_raw']['flows'])
                  for d in ('client_to_server','server_to_client')}
            actual={'client_to_server':stats['client_to_server']['received'],'server_to_client':stats['server_to_client']['forwarded']}
            result['observer_crosscheck']={'capture':seen,'observer':actual,'status':'match' if seen==actual else 'mismatch'}
            if seen!=actual: raise RuntimeError('AWG packet counts differ from observer')
        result['status']='pass'
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        result['status']='fail'; result['reason']=str(exc)
        if created:
            result['diagnostics']={}
            for service in ('observer','server' if group=='rogue' else 'awg_client','app'):
                try: result['diagnostics'][service]=cmd(comp+['logs','--no-color','--no-log-prefix',service])[-2000:]
                except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=45)
            remaining={k:cmd(['docker',k,'ls','-q','--filter','label=com.docker.compose.project='+project]) for k in ('container','network','volume')}
            result['cleanup_ok']=not any(remaining.values())
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
            result['cleanup_ok']=False; result['cleanup_error']=str(exc)
        if result['cleanup_ok']: shutil.rmtree(root); result.pop('temporary_directory',None)
        else: result['status']='fail'
        save()
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prefix',required=True); p.add_argument('--lab-image',required=True); p.add_argument('--awg-image',required=True)
    p.add_argument('--seed',type=int,default=20261115); p.add_argument('--repeats',type=int,default=2); p.add_argument('--output-dir',type=Path,required=True)
    p.add_argument('--group',choices=('rogue','awg','both'),default='both')
    p.add_argument('--loads',nargs='+',choices=LOADS,default=list(LOADS))
    args=p.parse_args()
    if args.output_dir.exists() or not args.output_dir.parent.is_dir() or not 1<=args.repeats<=10: raise ValueError('invalid output or repeats')
    local_docker(); ensure_image(args.lab_image); ensure_image(args.awg_image); ensure_subnets(args.prefix)
    if ipaddress.ip_network(args.prefix+'.0.0/16').overlaps(ipaddress.ip_network('10.253.240.0/30')):
        raise ValueError('prefix overlaps the fixed tunnel subnet')
    probes={'without_device':tun_probe(args.awg_image,False,False),'without_net_admin':tun_probe(args.awg_image,True,False),
            'with_net_admin':tun_probe(args.awg_image,True,True)}
    if (probes['without_device'].get('created') is not False or probes['without_device'].get('errno')!=2 or
            probes['without_net_admin'].get('created') is not False or probes['without_net_admin'].get('errno') not in (1,13) or
            probes['with_net_admin'].get('created') is not True): raise RuntimeError('TUN controls failed')
    args.output_dir.mkdir(mode=0o700)
    paths=[HERE/'run_tunnels.py',HERE/'capture.py',HERE/'observer.py',LAB/'packet_capture.py',LAB/'packet_dataset'/'scenarios.py',
           LAB/'dpi_tcp_poc'/'run.py',LAB/'dpi_udp_awg'/'run.py',LAB/'awg_lab'/'roles.py',LAB/'nat_poc'/'workload.py']
    groups=('rogue','awg') if args.group=='both' else (args.group,)
    if len(args.loads)!=len(set(args.loads)): raise ValueError('duplicate load')
    plan=[{'group':g,'load':load,'repetition':i} for i in range(1,args.repeats+1) for g in groups for load in args.loads]
    random.Random(args.seed).shuffle(plan)
    report={'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'plan':plan,'cases':[],
            'images':{'lab':args.lab_image,'awg':args.awg_image},'seed':args.seed,'tun_probes':probes,
            'scenario_sha256':scenarios.SHA256,'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
            'limits':['paired phases share a tunnel; each workload uses a separate temporary project',
                      'AWG handshake is inferred from observer-before-peer-start and not decoded',
                      'both phases have verified application responses; no real-network claim',
                      'host/IPv6 isolation and physical packet boundaries are not established']}
    if 'rogue' in groups:
        report['tls_record_config_sha256']=hashlib.sha256(RECORD_CONFIG.read_bytes()).hexdigest()
    manifest=args.output_dir/'manifest.json'; atomic(manifest,report)
    for i,item in enumerate(plan,1):
        name=f'{i:02d}-{item["group"]}-{item["load"]}-{item["repetition"]}.json'
        report['current']={**item,'report':name}; atomic(manifest,report)
        child=one_case(args,item,args.output_dir/name)
        report['cases'].append({**item,'report':name,'status':child['status'],'cleanup_ok':child['cleanup_ok']})
        report.pop('current'); atomic(manifest,report)
        if not child['cleanup_ok']: break
    report['status']='pass' if len(report['cases'])==len(plan) and all(x['status']=='pass' for x in report['cases']) else 'partial'
    atomic(manifest,report); print(json.dumps({'status':report['status'],'cases':report['cases']}))
    return 0 if report['status']=='pass' else 1


if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('aligned_tunnels: '+str(exc),file=sys.stderr); sys.exit(1)
