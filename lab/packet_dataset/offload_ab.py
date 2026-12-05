#!/usr/bin/env python3
"""Measure the effect of offloads on packet capture in a disposable network."""
import argparse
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
from awg_lab.run import ensure_image,ensure_project_unused,ensure_subnets,local_docker
from tun_poc.run import cmd,wait_for
from xray_compare.run import execute
from packet_dataset import capture


def run(args):
    if args.output.exists() or not args.output.parent.is_dir() or not 1<=args.repeats<=5: raise ValueError('invalid output or repeats')
    local_docker(); ensure_image(args.image); ensure_subnets(args.prefix)
    project='rogue-offload-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-offload-',dir='/private/tmp')); os.chmod(root,0o700)
    (root/'lab').mkdir(); shutil.copy2(LAB/'packet_capture.py',root/'lab'/'packet_capture.py')
    paths=[HERE/'offload_ab.py',HERE/'offload_control.py',HERE/'offload_traffic.py',HERE/'capture.py',LAB/'packet_capture.py']
    report={'status':'incomplete','project':project,'temporary_directory':str(root),'cleanup_ok':None,'restore_ok':None,
            'image_id':args.image,'seed':args.seed,'repeats':args.repeats,'cases':[],
            'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}
    def save():
        tmp=args.output.with_name(args.output.name+'.'+secrets.token_hex(4)+'.tmp')
        try:
            fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,ensure_ascii=False,indent=2)
            os.replace(tmp,args.output)
        finally: tmp.unlink(missing_ok=True)
    save(); created=False; original=None; comp=[]; server_id=None
    try:
        common={'image':args.image,'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
                'security_opt':['no-new-privileges:true'],'pids_limit':32,'mem_limit':'128m',
                'environment':{'LAB_PREFIX':args.prefix},'entrypoint':['python','-u'],
                'volumes':[str(HERE/'offload_traffic.py')+':/work/traffic.py:ro']}
        spec={'services':{
              'observer':{**common,'command':['/work/traffic.py','server'],'networks':{'front':{'ipv4_address':args.prefix+'.142.3'}}},
              'client':{**common,'command':['-c','import time;time.sleep(300)'],'networks':{'front':{'ipv4_address':args.prefix+'.142.2'}}}},
              'networks':{'front':{'internal':True,'ipam':{'config':[{'subnet':args.prefix+'.142.0/24'}]}}}}
        (root/'compose.json').write_text(json.dumps(spec))
        comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]
        created=True; cmd(comp+['up','-d','--no-build','--pull','never'],timeout=60)
        wait_for(lambda:'"event": "offload_server_ready"' in cmd(comp+['logs','--no-color','--no-log-prefix','observer']),seconds=20)
        server_id=cmd(comp+['ps','-q','observer'])
        def control(mode, state=None):
            args2=['docker','run','--rm','--pull','never','--network','container:'+server_id,
                   '--label','com.docker.compose.project='+project,'--read-only','--cap-drop','ALL','--cap-add','NET_ADMIN',
                   '--security-opt','no-new-privileges:true','--entrypoint','python',
                   '--mount','type=bind,src='+str(HERE/'offload_control.py')+',dst=/work/offload_control.py,readonly',
                   '--mount','type=bind,src='+str(LAB/'packet_capture.py')+',dst=/work/packet_capture.py,readonly',
                   args.image,'/work/offload_control.py',args.prefix+'.142.3',mode]
            if state is not None: args2.append(json.dumps(state))
            return json.loads(cmd(args2,timeout=30))
        original=control('get')['state']; report['initial_offloads']=original; save()
        if any(v is None for v in original.values()) or not any(original.values()):
            report['status']='unsupported'; report['reason']='initial offload state unknown or already fully disabled'
        else:
            plan=[mode for _ in range(args.repeats) for mode in ('original','disabled')]
            random.Random(args.seed).shuffle(plan); report['plan']=plan; save()
            for mode in plan:
                target=original if mode=='original' else {k:False for k in original}
                changed=control('set',target)
                if not changed['matched']:
                    report['status']='unsupported'; report['reason']='offload toggling was not supported'; report['change_failure']=changed; break
                row={'mode':mode,'offload_change':changed,'status':'incomplete'}; report['cases'].append(row); save()
                sensor=capture.start(execute,comp,root,os.environ.copy(),project,args.image,'observer',args.prefix+'.142.3',args.prefix+'.142.2',19000,'tcp')
                try:
                    row['application']=json.loads(cmd(comp+['exec','-T','client','python','/work/traffic.py','client'],timeout=30))
                finally:
                    time.sleep(.5); row['capture']=capture.stop(execute,sensor); save()
                cap=row['capture']; sizes=[p['ip_bytes'] for p in cap['packets']]
                row['status']='observed' if row['application'].get('verified') and sizes and cap['quality']=='no_known_capture_loss' and cap['observed_interface_offloads']==target else 'inconclusive'
                row['summary']={'packets':len(sizes),'max_ip_bytes':max(sizes) if sizes else None,
                                'client_ip_bytes':sum(p['ip_bytes'] for p in cap['packets'] if p['direction']=='client_to_server'),
                                'server_ip_bytes':sum(p['ip_bytes'] for p in cap['packets'] if p['direction']=='server_to_client')}
                save()
                if row['status']!='observed': raise RuntimeError('offload trial incomplete')
            if len(report['cases'])==len(plan) and all(r['status']=='observed' for r in report['cases']): report['status']='pass'
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        report['status']='fail'; report['reason']=str(exc)
    finally:
        if original is not None and server_id:
            try:
                restored=control('set',original); report['restore']=restored; report['restore_ok']=restored['matched']
            except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as exc:
                report['restore_ok']=False; report['restore_error']=str(exc)
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=40)
            remaining={k:cmd(['docker',k,'ls','-q','--filter','label=com.docker.compose.project='+project]) for k in ('container','network','volume')}
            report['cleanup_ok']=not any(remaining.values())
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
            report['cleanup_ok']=False; report['cleanup_error']=str(exc)
        if report['cleanup_ok']:
            shutil.rmtree(root); report.pop('temporary_directory',None)
        else: report['status']='fail'
        if report['restore_ok'] is False: report['status']='fail'
        save()
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',required=True); p.add_argument('--prefix',required=True)
    p.add_argument('--seed',type=int,default=20261115); p.add_argument('--repeats',type=int,default=2)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args(); report=run(args)
    print(json.dumps({'status':report['status'],'cleanup_ok':report['cleanup_ok'],'restore_ok':report['restore_ok'],
                      'cases':[{'mode':x['mode'],'summary':x.get('summary')} for x in report['cases']]}))
    return 0 if report['status']=='pass' else 1


if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('offload_ab: '+str(exc),file=sys.stderr); sys.exit(1)
