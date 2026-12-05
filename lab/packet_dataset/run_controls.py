#!/usr/bin/env python3
"""Record ordinary UDP and QUIC on disposable local networks."""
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

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
sys.path.insert(0,str(LAB))
from awg_lab.run import ensure_image,ensure_subnets,ensure_project_unused,local_docker
from tun_poc.run import certs,cmd,wait_for
from xray_compare.run import execute
from packet_dataset import capture
from packet_dataset import scenarios
import workload_contract


def compose_doc(prefix,lab_image,quic_image,root,kind):
    common={'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
            'security_opt':['no-new-privileges:true'],'pids_limit':64,'mem_limit':'256m',
            'environment':{'LAB_PREFIX':prefix,'AWG_LAB_PREFIX':prefix,'AWG_DPI_MODE':'pass'},
            'volumes':[str(HERE/'udp_control.py')+':/work/control.py:ro',
                       str(LAB/'workload_contract.py')+':/work/lab/workload_contract.py:ro',
                       str(HERE/'scenarios.py')+':/work/lab/dataset_scenarios.py:ro',
                       str(LAB/'dpi_udp_awg'/'observer.py')+':/work/observer.py:ro']}
    def role(image,command,network,ip,extra=()):
        return {**common,'image':image,'entrypoint':['python','-u'],'command':command,
                'networks':{network:{'ipv4_address':prefix+'.'+ip}},'volumes':common['volumes']+list(extra)}
    observer={**common,'image':lab_image,'entrypoint':['python','-u'],'command':['/work/observer.py'],
              'networks':{'front':{'ipv4_address':prefix+'.142.3'},'back':{'ipv4_address':prefix+'.143.2'}}}
    client=role(quic_image,['-c','import time;time.sleep(900)'],'front','142.2',
                [str(root/'certs'/'client')+':/certs:ro'])
    server=role(quic_image,['/work/control.py','server',kind],'back','143.3',
                [str(root/'certs'/'server')+':/certs:ro'])
    return {'services':{'client':client,'observer':observer,'server':server},
            'networks':{name:{'internal':True,'ipam':{'config':[{'subnet':prefix+'.'+octet+'.0/24'}]}}
                        for name,octet in (('front','142'),('back','143'))}}


def atomic(path,value):
    temp=path.with_name(path.name+'.'+secrets.token_hex(4)+'.tmp')
    try:
        fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as stream: json.dump(value,stream,ensure_ascii=False,indent=2)
        os.replace(temp,path)
    finally: temp.unlink(missing_ok=True)


def one_case(args,kind,repetition,path,seed):
    project='rogue-udpdata-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-udpdata-',dir='/private/tmp')); os.chmod(root,0o700)
    report={'kind':kind,'repetition':repetition,'seed':seed,'project':project,'status':'incomplete',
            'temporary_directory':str(root),'cleanup_ok':None,'cases':[]}
    def save(): atomic(path,report)
    save(); created=False; comp=[]
    try:
        certs(root/'certs')
        (root/'lab').mkdir(); shutil.copy2(LAB/'packet_capture.py',root/'lab'/'packet_capture.py')
        (root/'compose.json').write_text(json.dumps(compose_doc(args.prefix,args.lab_image,args.quic_image,root,kind)))
        comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]
        created=True; cmd(comp+['up','-d','--no-build','--pull','never'],timeout=60)
        def logs(service): return cmd(comp+['logs','--no-color','--no-log-prefix',service])
        wait_for(lambda:'"event": "listening"' in logs('observer'),seconds=20)
        wait_for(lambda:'"event": "control_ready"' in logs('server'),seconds=20)
        names=list(scenarios.LOADS); random.Random(seed).shuffle(names)
        report['plan']=names; report['scenario_spec']=scenarios.SPEC; report['scenario_sha256']=scenarios.SHA256; save()
        for load in names:
            row={'group':kind,'load':load,'status':'incomplete','measurement_mode':'new_session',
                 'application_protocol':'quic-stream-echo' if kind=='quic' else 'udp-stop-and-wait-echo'}
            report['cases'].append(row); save()
            sensor=capture.start(execute,comp,root,os.environ.copy(),project,args.lab_image,'observer',args.prefix+'.142.3',args.prefix+'.142.2',51820,'udp')
            try:
                output=cmd(comp+['exec','-T','client','python','/work/control.py','client',kind,load],timeout=100)
                row['application']=json.loads(output.splitlines()[-1])
            finally:
                time.sleep(.5)
                row['capture']=capture.stop(execute,sensor); save()
            cap=row['capture']; expected=len(workload_contract.BODIES['/large' if load=='large' else '/short'])*scenarios.LOADS[load]['requests']
            row['status']='observed' if row['application'].get('verified_bytes')==expected and cap.get('packets') and cap.get('quality')=='no_known_capture_loss' else 'inconclusive'
            save()
            if row['status']!='observed': raise RuntimeError('control workload or capture incomplete')
        cmd(comp+['stop','--timeout','3','observer'],timeout=12)
        records=[json.loads(x) for x in logs('observer').splitlines() if x.startswith('{')]
        summaries=[x for x in records if x.get('event')=='stopped']
        if len(summaries)!=1: raise RuntimeError('observer summary unavailable')
        report['observer']=summaries[0]
        captured={d:sum(f['totals'][d]['packets'] for row in report['cases'] for f in row['capture']['flows'])
                  for d in ('client_to_server','server_to_client')}
        observer={'client_to_server':summaries[0]['directions']['client_to_server']['received'],
                  'server_to_client':summaries[0]['directions']['server_to_client']['forwarded']}
        report['crosscheck']={'capture':captured,'observer':observer,
                              'status':'match' if captured==observer else 'mismatch',
                              'scope':'all sequential capture windows; observer runs between windows too'}
        if captured!=observer: raise RuntimeError('capture and observer packet counts differ')
        report['status']='pass'
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        report['status']='fail'; report['reason']=str(exc)
        if created:
            report['diagnostics']={}
            for role in ('observer','server','client'):
                try: report['diagnostics'][role]=cmd(comp+['logs','--no-color','--no-log-prefix',role])[-2000:]
                except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=40)
            remaining={k:cmd(['docker',k,'ls','-q','--filter','label=com.docker.compose.project='+project]) for k in ('container','network','volume')}
            report['cleanup_ok']=not any(remaining.values())
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
            report['cleanup_ok']=False; report['cleanup_error']=str(exc)
        if report['cleanup_ok']:
            shutil.rmtree(root); report.pop('temporary_directory',None)
        else: report['status']='fail'
        save()
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prefix',required=True); p.add_argument('--lab-image',required=True); p.add_argument('--quic-image',required=True)
    p.add_argument('--seed',type=int,default=20261115); p.add_argument('--repeats',type=int,default=2); p.add_argument('--output-dir',type=Path,required=True)
    args=p.parse_args()
    if args.output_dir.exists() or not args.output_dir.parent.is_dir() or not 1<=args.repeats<=10: raise ValueError('invalid output or repeats')
    local_docker(); ensure_image(args.lab_image); ensure_image(args.quic_image); ensure_subnets(args.prefix)
    runtime=json.loads(cmd(['docker','run','--rm','--pull','never','--network','none','--read-only','--cap-drop','ALL',
                            '--security-opt','no-new-privileges:true','--entrypoint','python',args.quic_image,'-c',
                            'import json,sys,aioquic; print(json.dumps({"python":sys.version.split()[0],"aioquic":aioquic.__version__}))'],timeout=25))
    args.output_dir.mkdir(mode=0o700)
    paths=[HERE/'run_controls.py',HERE/'udp_control.py',HERE/'capture.py',HERE/'scenarios.py',HERE/'quic-requirements-arm64.txt',
           LAB/'packet_capture.py',LAB/'workload_contract.py',LAB/'dpi_udp_awg'/'observer.py']
    plan=[{'kind':kind,'repetition':i} for i in range(1,args.repeats+1) for kind in ('udp','quic')]
    random.Random(args.seed).shuffle(plan)
    manifest={'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'seed':args.seed,'plan':plan,'cases':[],'images':{'lab':args.lab_image,'quic':args.quic_image},'quic_runtime':runtime,
              'docker_version':cmd(['docker','version','--format','{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}']),
              'workload_spec_sha256':workload_contract.SPEC_SHA256,
              'source_sha256':{str(x.relative_to(LAB)):hashlib.sha256(x.read_bytes()).hexdigest() for x in paths},
              'limitations':['isolated IPv4 only, not internet or HTTP/3',
                             'UDP echo and QUIC stream use distinct application framing',
                             'four sessions share one disposable project per protocol and repeat',
                             'userspace packet timestamps and active interface offloads affect measurements']}
    dest=args.output_dir/'manifest.json'; atomic(dest,manifest)
    for number,item in enumerate(plan,1):
        name=f'{number:02d}-{item["kind"]}-{item["repetition"]}.json'
        manifest['current']={**item,'report':name}; atomic(dest,manifest)
        report=one_case(args,item['kind'],item['repetition'],args.output_dir/name,args.seed+number)
        manifest['cases'].append({**item,'report':name,'status':report['status'],'cleanup_ok':report['cleanup_ok']})
        manifest.pop('current'); atomic(dest,manifest)
        if not report['cleanup_ok']: break
    manifest['status']='pass' if len(manifest['cases'])==len(plan) and all(x['status']=='pass' for x in manifest['cases']) else 'partial'
    atomic(dest,manifest)
    print(json.dumps({'status':manifest['status'],'cases':manifest['cases']},ensure_ascii=False))
    return 0 if manifest['status']=='pass' else 1


if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('packet_controls: '+str(exc),file=sys.stderr); sys.exit(1)
