#!/usr/bin/env python3
"""Paired HTTP/3 cold/warm controls on isolated Docker networks."""
import argparse
import datetime
import hashlib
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
from aligned.process import HeldProcess
from awg_lab.run import ensure_image,ensure_subnets,ensure_project_unused,local_docker
from packet_dataset import scenarios
from packet_dataset.run_controls import atomic,compose_doc
from tun_poc.run import certs,cmd,wait_for
from xray_compare.run import execute
import workload_contract

LOADS=tuple(scenarios.LOADS)


def one_case(args,repetition,path):
    project='rogue-http3-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-http3-',dir='/private/tmp')); os.chmod(root,0o700)
    result={'status':'incomplete','project':project,'repetition':repetition,'temporary_directory':str(root),
            'cleanup_ok':None,'cases':[]}
    def save(): atomic(path,result)
    save(); comp=[]; created=False
    try:
        certs(root/'certs')
        spec=compose_doc(args.prefix,args.lab_image,args.quic_image,root,'quic')
        for role in ('client','server'):
            spec['services'][role]['volumes'].append(str(HERE/'http3.py')+':/work/http3.py:ro')
        spec['services']['server']['command']=['/work/http3.py','server']
        (root/'compose.json').write_text(json.dumps(spec))
        comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]
        created=True; cmd(comp+['up','-d','--no-build','--pull','never'],timeout=60)
        def logs(service): return cmd(comp+['logs','--no-color','--no-log-prefix',service])
        wait_for(lambda:'"event": "listening"' in logs('observer'),seconds=20)
        wait_for(lambda:'"event": "http3_ready"' in logs('server'),seconds=20)
        plan=[{'group':'http3','load':load,'phase':phase} for load in args.loads for phase in ('cold','warm')]
        random.Random(args.seed+repetition).shuffle(plan); result['plan']=plan; save()
        for item in plan:
            row={**item,'status':'incomplete'}; result['cases'].append(row); save()
            sensor=capture.start(execute,comp,root,os.environ.copy(),project,args.lab_image,'observer',
                                 args.prefix+'.142.3',args.prefix+'.142.2',51820,'udp')
            held=None
            try:
                command=comp+['exec','-T','client','python','-u','/work/http3.py','client',item['phase'],item['load'],
                              json.dumps(scenarios.LOADS[item['load']])]
                held=HeldProcess(command,cwd=root,env=os.environ.copy())
                if item['phase']=='warm':
                    held.event('prewarm_ready'); row['phase_start_checkpoint_ns']=capture.checkpoint(execute,sensor,1)
                    held.send('begin')
                row['application']=held.event('workload_complete')
                row['phase_end_checkpoint_ns']=capture.checkpoint(execute,sensor,2 if item['phase']=='warm' else 1)
                held.finish(); held=None
            finally:
                if held is not None: held.close()
                time.sleep(.5); row['capture_raw']=capture.stop(execute,sensor); save()
            app=row['application']; raw=row['capture_raw']
            start=row.get('phase_start_checkpoint_ns',int(app['start_ns']))
            row['capture']=capture.segment(raw,start,'udp',item['phase'],row['phase_end_checkpoint_ns'])
            expected=len(workload_contract.BODIES[scenarios.LOADS[item['load']]['path']])*scenarios.LOADS[item['load']]['requests']
            valid=(app.get('outcome')=='success' and app.get('verified_bytes')==expected and
                   app.get('application_protocol')=='HTTP/3' and app.get('negotiated',{}).get('alpn')=='h3' and
                   app.get('prewarm_verified')==(item['phase']=='warm') and
                   app.get('connection_reused')==(item['phase']=='warm') and
                   raw.get('quality')=='no_known_capture_loss' and row['capture']['phase_check']=='valid')
            row['status']='observed' if valid else 'inconclusive'; save()
            if not valid: raise RuntimeError('HTTP/3 capture or workload incomplete')
        cmd(comp+['stop','--timeout','3','observer'],timeout=12)
        events=[json.loads(s) for s in logs('observer').splitlines() if s.startswith('{')]
        summaries=[x for x in events if x.get('event')=='stopped']
        if len(summaries)!=1: raise RuntimeError('UDP observer summary unavailable')
        stats=summaries[0]['directions']
        cap={d:sum(f['totals'][d]['packets'] for row in result['cases'] for f in row['capture_raw']['flows'])
             for d in ('client_to_server','server_to_client')}
        obs={'client_to_server':stats['client_to_server']['received'],'server_to_client':stats['server_to_client']['forwarded']}
        result['observer_crosscheck']={'capture':cap,'observer':obs,'status':'match' if cap==obs else 'mismatch'}
        if cap!=obs: raise RuntimeError('HTTP/3 packet counts differ from observer')
        result['status']='pass'
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        result['status']='fail'; result['reason']=str(exc)
        if created:
            result['diagnostics']={}
            for service in ('observer','server','client'):
                try: result['diagnostics'][service]=cmd(comp+['logs','--no-color','--no-log-prefix',service])[-2500:]
                except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=40)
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
    p.add_argument('--prefix',required=True); p.add_argument('--lab-image',required=True); p.add_argument('--quic-image',required=True)
    p.add_argument('--seed',type=int,default=20261115); p.add_argument('--repeats',type=int,default=2); p.add_argument('--output-dir',type=Path,required=True)
    p.add_argument('--loads',nargs='+',choices=LOADS,default=list(LOADS))
    args=p.parse_args()
    if args.output_dir.exists() or not args.output_dir.parent.is_dir() or not 1<=args.repeats<=10 or len(args.loads)!=len(set(args.loads)): raise ValueError('invalid output, loads or repeats')
    local_docker(); ensure_image(args.lab_image); ensure_image(args.quic_image); ensure_subnets(args.prefix)
    args.output_dir.mkdir(mode=0o700)
    paths=[HERE/'run_http3.py',HERE/'http3.py',HERE/'observer.py',HERE/'capture.py',HERE/'process.py',LAB/'packet_capture.py',
           LAB/'packet_dataset'/'run_controls.py',LAB/'packet_dataset'/'scenarios.py',LAB/'workload_contract.py']
    report={'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'seed':args.seed,'repeats':args.repeats,'loads':args.loads,'cases':[],
            'images':{'lab':args.lab_image,'quic':args.quic_image},'scenario_sha256':scenarios.SHA256,
            'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
            'limits':['HTTP/3 control uses aioquic, not a browser',
                      'warm means a verified prior request on the same QUIC connection',
                      'phase boundaries are sensor checkpoints after draining its socket queue',
                      'host and IPv6 isolation are not established']}
    manifest=args.output_dir/'manifest.json'; atomic(manifest,report)
    for i in range(1,args.repeats+1):
        name=f'{i:02d}-http3.json'; report['current']={'repetition':i,'report':name}; atomic(manifest,report)
        child=one_case(args,i,args.output_dir/name)
        report['cases'].append({'repetition':i,'report':name,'status':child['status'],'cleanup_ok':child['cleanup_ok']})
        report.pop('current'); atomic(manifest,report)
        if not child['cleanup_ok']: break
    report['status']='pass' if len(report['cases'])==args.repeats and all(x['status']=='pass' for x in report['cases']) else 'partial'
    atomic(manifest,report); print(json.dumps({'status':report['status'],'cases':report['cases']}))
    return 0 if report['status']=='pass' else 1


if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('aligned_http3: '+str(exc),file=sys.stderr); sys.exit(1)
