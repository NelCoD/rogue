#!/usr/bin/env python3
"""Local AWG app-TCP smoke with an observed, pass/drop external UDP path."""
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

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from awg_lab import keys, prepare, roles
from awg_lab.run import ensure_image, ensure_project_unused, ensure_subnets, local_docker, tun_probe
from tun_poc.run import cmd, wait_for
import resource_metrics
import packet_capture_lab
from packet_dataset import capture as dataset_capture
from packet_dataset import scenarios as dataset_scenarios
from xray_compare.run import execute as dataset_execute
import workload_contract


def build_spec(base, mode, shared_policy=False, packet_capture=False, run_id='lab', image=None):
    path = base / 'compose.json'
    spec = json.loads(path.read_text())
    app = spec['services']['app']
    app['command'] = ['-c', 'import time; time.sleep(300)']
    observer = spec['services']['observer']
    observer['command'] = ['/lab/dpi_udp_awg/observer.py']
    observer['environment']['AWG_DPI_MODE'] = mode
    observer['volumes'].append({'type':'bind', 'source':str(HERE), 'target':'/lab/dpi_udp_awg',
                                'read_only':True, 'bind':{'create_host_path':False}})
    if packet_capture:
        prefix=app['environment']['AWG_LAB_PREFIX']
        spec['services']['packet_capture']=packet_capture_lab.service(image,run_id,prefix+'.142.3',prefix+'.142.2',51820,'udp')
    if shared_policy:
        observer['environment']['AWG_DPI_CONTROL']='1'
        bind={'type':'bind','source':str(HERE),'target':'/lab/dpi_udp_awg','read_only':True,
              'bind':{'create_host_path':False}}
        prefix=app['environment']['AWG_LAB_PREFIX']
        spec['services']['udp_control_server']={**app,'command':['/lab/dpi_udp_awg/udp_control.py','server'],
            'networks':{'back':{'ipv4_address':prefix+'.143.4'}},'volumes':[bind]}
        spec['services']['udp_control_client']={**app,'command':['-c','import time; time.sleep(300)'],
            'networks':{'front':{'ipv4_address':prefix+'.142.4'}},'volumes':[bind]}
    path.write_text(json.dumps(spec, indent=2))
    return spec


def check_counters(mode, record):
    if record.get('event') != 'stopped' or record.get('mode') != mode:
        return False
    directions = record.get('directions')
    if not isinstance(directions, dict) or set(directions)!={'client_to_server','server_to_client'}:
        return False
    for name in ('client_to_server', 'server_to_client'):
        counts = directions.get(name)
        if not isinstance(counts, dict) or any(type(counts.get(k)) is not int or counts[k] < 0
              for k in ('received','forwarded','dropped','send_errors','bytes')):
            return False
        if counts['received'] != counts['forwarded'] + counts['dropped'] + counts['send_errors'] or counts['send_errors']:
            return False
    if mode == 'pass':
        return all(directions[x]['forwarded'] > 0 and directions[x]['dropped'] == 0 for x in directions)
    return (directions['client_to_server']['dropped'] > 0
            and all(directions[x]['forwarded'] == 0 for x in directions))


def one_case(args, mode, output):
    project = 'rogue-awg-dpi-' + secrets.token_hex(8)
    ensure_project_unused(project)
    root = Path(tempfile.mkdtemp(prefix='rogue-awg-dpi-', dir='/private/tmp'))
    os.chmod(root, 0o700)
    result = {'mode':mode,'project':project,'status':'incomplete','stage':'prepare',
              'cleanup_ok':None,'temporary_directory':str(root)}
    def save():
        tmp=output.with_name(output.name+'.'+secrets.token_hex(4)+'.tmp')
        try:
            fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'w') as stream: json.dump(result,stream,indent=2,ensure_ascii=False)
            os.replace(tmp,output)
        finally: tmp.unlink(missing_ok=True)
    save(); comp=None; created=False; capture_started=False; capture_stopped=False
    def stop_capture():
        nonlocal capture_stopped
        result['packet_capture']=packet_capture_lab.stop(comp,cmd,project)
        capture_stopped=True
        result['packet_capture_status']='observed' if result['packet_capture']['packets'] and result['packet_capture']['quality']=='no_known_capture_loss' else 'inconclusive'
        save()
    try:
        probes={'without_device':tun_probe(args.awg_image,False,False),
                'without_net_admin':tun_probe(args.awg_image,True,False),
                'with_net_admin':tun_probe(args.awg_image,True,True)}
        result['tun_probes']=probes; save()
        if (probes['without_device'].get('created') is not False or probes['without_device'].get('errno')!=2 or
            probes['without_net_admin'].get('created') is not False or probes['without_net_admin'].get('errno') not in (1,13) or
            probes['with_net_admin'].get('created') is not True):
            raise RuntimeError('TUN positive/negative capability controls failed')
        keydir=keys.generate(root/'keys')
        material={name:keydir/name for name in ('client.key','client.pub','server.key','server.pub')}
        base=prepare.prepare(root/'lab',args.prefix,args.awg_image,args.lab_image,material,'uapi','baseline',args.seed,args.awg_profile)
        shared_policy=getattr(args,'shared_policy',False)
        build_spec(base,mode,shared_policy,getattr(args,'packet_capture',False),project,args.lab_image)
        comp=['docker','compose','-p',project,'-f',str(base/'compose.json')]
        result['stage']='starting_containers'; save(); created=True
        cmd(comp+['up','-d','--no-build','--pull','never'],timeout=60)
        def logs(role): return cmd(comp+['logs','--no-color','--no-log-prefix',role])
        wait_for(lambda:'"event": "listening"' in logs('observer'),seconds=25)
        if getattr(args,'packet_capture',False):
            capture_started=True
            packet_capture_lab.start(comp,cmd,wait_for)
        for role in ('awg_client','awg_server'):
            wait_for(lambda role=role:'"status": "profile_verified"' in logs(role) and '"status": "listening"' in logs(role),seconds=25)
        result['peer_profiles']={}
        for service in ('awg_client','awg_server'):
            rows=[json.loads(line) for line in logs(service).splitlines() if line.startswith('{')]
            verified=[row for row in rows if row.get('status')=='profile_verified']
            if len(verified)!=1: raise RuntimeError('ambiguous peer profile')
            expected_profile=args.awg_profile if service=='awg_client' else 'default'
            expected_junk={'jc':0,'jmin':0,'jmax':0}
            if service=='awg_client': expected_junk.update(roles.AWG_PROFILES[args.awg_profile])
            if (verified[0].get('profile')!=expected_profile or verified[0].get('junk')!=expected_junk
                    or verified[0].get('backend')!='uapi'):
                raise RuntimeError('AWG profile readback mismatch')
            result['peer_profiles'][service]=verified[0]
        direct="import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(1 if s.connect_ex((sys.argv[1],int(sys.argv[2])))==0 else 0)"
        for host,port in ((args.prefix+'.144.3','11000'),('10.253.240.1','12000')):
            cmd(comp+['exec','-T','app','python','-c',direct,host,port],timeout=8)
        result['app_direct_bypass']='unreachable'; save()
        positive="""import socket,sys
s=socket.create_connection((sys.argv[1],11000),timeout=4); s.settimeout(4)
s.sendall(b'GET /short HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n')
out=b''
while True:
 part=s.recv(4096)
 if not part: break
 out+=part
s.close()
assert out.startswith(b'HTTP/1.1 200') and out.endswith(b'Local control resource.\\n')
"""
        def control_ready():
            try:
                cmd(comp+['exec','-T','awg_server','python','-c',positive,args.prefix+'.144.3'],timeout=8)
                return True
            except (OSError,RuntimeError,subprocess.SubprocessError): return False
        wait_for(control_ready,seconds=20)
        result['resource_direct_positive']=True
        if shared_policy:
            wait_for(lambda:'"event": "udp_control_listening"' in logs('udp_control_server'),seconds=20)
            result['udp_control_direct_positive']=json.loads(cmd(comp+['exec','-T','udp_control_server','python','/lab/dpi_udp_awg/udp_control.py','direct'],timeout=10).splitlines()[-1])
            result['udp_control']=json.loads(cmd(comp+['exec','-T','udp_control_client','python','/lab/dpi_udp_awg/udp_control.py','client'],timeout=10).splitlines()[-1])
            if (result['udp_control_direct_positive'].get('outcome')!='success' or
                    result['udp_control'].get('outcome')!=('success' if mode=='pass' else 'error')):
                raise RuntimeError('ordinary UDP control failed')
        result['stage']='application_sessions'; result['sessions']=[]; save()
        probe="""import json,sys
sys.path.insert(0,'/lab/awg_lab')
import roles
if len(sys.argv)>4: roles.workload_contract.LOADS[sys.argv[3]]=json.loads(sys.argv[4])
print(json.dumps(roles.workload_session({'load':sys.argv[3],'repetition':int(sys.argv[1])},sys.argv[2])))
"""
        # The first application session initiates the AWG handshake. The
        # second is a separate warm session only if the first succeeded.
        if shared_policy: result['resource_metrics']={'sessions':[]}
        for repetition in (1,2):
            before=resource_metrics.snapshot(comp,('awg_client','awg_server')) if shared_policy else None
            load='large' if getattr(args,'bulk',False) and repetition==2 else 'short'
            row=json.loads(cmd(comp+['exec','-T','app','python','-c',probe,str(repetition),project,load],timeout=60).splitlines()[-1])
            row['state']='first_attempt' if repetition==1 else ('warm_after_success' if result['sessions'][0]['outcome']=='success' else 'after_failed_attempt')
            row['measurement_mode']={'first_attempt':'first_app_session_no_prewarm',
                                     'warm_after_success':'warm_tunnel_tcp_session',
                                     'after_failed_attempt':'app_session_after_failed_tunnel'}[row['state']]
            result['sessions'].append(row); save()
            if shared_policy:
                after=resource_metrics.snapshot(comp,('awg_client','awg_server'))
                result['resource_metrics']['sessions'].append({'before':before,'after':after,'delta':resource_metrics.delta(before,after)}); save()
        expected='success' if mode=='pass' else 'error'
        if any(row.get('outcome')!=expected for row in result['sessions']):
            raise RuntimeError('application result did not match pass/drop scenario')
        if shared_policy and any(x['delta']['status']!='ok' for x in result['resource_metrics']['sessions']):
            raise RuntimeError('resource metrics unavailable')
        if getattr(args,'packet_dataset',False) and mode=='pass':
            (root/'lab').mkdir(exist_ok=True); shutil.copy2(LAB/'packet_capture.py',root/'lab'/'packet_capture.py')
            plan=list(dataset_scenarios.LOADS); random.Random(args.seed).shuffle(plan)
            result['packet_dataset']={'status':'incomplete','plan':plan,'cases':[],
                                      'scenario_spec':dataset_scenarios.SPEC,'scenario_sha256':dataset_scenarios.SHA256}; save()
            for load in plan:
                entry={'group':'awg','load':load,'status':'incomplete','measurement_mode':'warm_tunnel_tcp_session'}
                result['packet_dataset']['cases'].append(entry); save()
                sensor=dataset_capture.start(dataset_execute,comp,root,os.environ.copy(),project,args.lab_image,'observer',args.prefix+'.142.3',args.prefix+'.142.2',51820,'udp')
                try:
                    extra=[json.dumps(dataset_scenarios.EXTRA[load])] if load in dataset_scenarios.EXTRA else []
                    output_text=cmd(comp+['exec','-T','app','python','-c',probe,'1',project,load,*extra],timeout=90)
                    entry['application']=json.loads(output_text.splitlines()[-1])
                finally:
                    time.sleep(.5); entry['capture']=dataset_capture.stop(dataset_execute,sensor); save()
                cap=entry['capture']
                entry['status']='observed' if entry['application'].get('outcome')=='success' and cap.get('packets') and cap.get('quality')=='no_known_capture_loss' else 'inconclusive'
                save()
                if entry['status']!='observed': raise RuntimeError('AWG dataset workload or capture incomplete')
            result['packet_dataset']['status']='pass'; save()
        if capture_started:
            stop_capture()
            if result['packet_capture_status']!='observed':
                raise RuntimeError('packet capture incomplete or empty')
        cmd(comp+['stop','--timeout','3','observer'],timeout=12)
        events=[json.loads(line) for line in logs('observer').splitlines() if line.startswith('{')]
        summaries=[item for item in events if item.get('event')=='stopped']
        if len(summaries)!=1 or not check_counters(mode,summaries[0]):
            raise RuntimeError('observer counters missing or inconsistent')
        if shared_policy and not check_counters(mode,{'event':'stopped','mode':mode,'directions':summaries[0].get('control_directions')}):
            raise RuntimeError('ordinary UDP observer counters missing or inconsistent')
        result['observer']=summaries[0]
        if capture_started:
            result['packet_capture_crosscheck']=packet_capture_lab.udp_crosscheck(result['packet_capture'],summaries[0])
            if result['packet_capture_crosscheck']['status']!='match':
                raise RuntimeError('UDP packet capture does not match proxy counters')
        result['status']='pass'; result['stage']='complete'
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        result['status']='fail'; result['reason']=str(exc)
        if created and comp:
            for role in ('app','observer','awg_client','awg_server','control'):
                try: result[role+'_log']=cmd(comp+['logs','--no-color','--no-log-prefix',role])[-4000:]
                except Exception: pass
    finally:
        if capture_started and not capture_stopped:
            try:
                stop_capture()
            except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
                result['packet_capture_status']='unavailable'; result['packet_capture_error']=str(exc)
                if result['status']=='pass': result['status']='inconclusive'
            save()
        try:
            if created and comp: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=40)
            remaining={kind:cmd(['docker',kind,'ls','-q','--filter','label=com.docker.compose.project='+project])
                       for kind in ('container','network','volume')}
            result['cleanup_ok']=not any(remaining.values())
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
            result['cleanup_ok']=False; result['cleanup_error']=str(exc)
        if result['cleanup_ok']:
            shutil.rmtree(root); result.pop('temporary_directory',None)
        else: result['status']='fail'
        save()
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab-image',required=True); parser.add_argument('--awg-image',required=True)
    parser.add_argument('--prefix',default='10.249'); parser.add_argument('--awg-profile',choices=('default','junk3'),default='junk3')
    parser.add_argument('--seed',type=int,default=20261115); parser.add_argument('--repeats',type=int,default=1)
    parser.add_argument('--output-dir',type=Path,required=True)
    parser.add_argument('--shared-policy',action='store_true')
    parser.add_argument('--bulk',action='store_true',help='use large HTTP for the second shared-policy session')
    parser.add_argument('--packet-capture',action='store_true',help='observe external UDP packets in the isolated observer namespace')
    parser.add_argument('--packet-dataset',action='store_true',help='record aligned workloads on the warm AWG tunnel in pass cases')
    args=parser.parse_args()
    if args.bulk and not args.shared_policy: raise ValueError('--bulk requires --shared-policy')
    if args.packet_dataset and (args.shared_policy or args.packet_capture): raise ValueError('--packet-dataset requires the ordinary pass/drop scenario')
    if args.output_dir.exists() or not args.output_dir.parent.is_dir(): raise ValueError('output-dir must be a new directory')
    if not 1<=args.repeats<=10: raise ValueError('repeats must be 1..10')
    local_docker(); ensure_image(args.lab_image); ensure_image(args.awg_image); ensure_subnets(args.prefix)
    out=args.output_dir.absolute(); out.mkdir(mode=0o700)
    source=[HERE/'run.py',HERE/'observer.py',HERE/'udp_control.py',LAB/'resource_metrics.py',LAB/'awg_lab'/'run.py',LAB/'awg_lab'/'prepare.py',
            LAB/'awg_lab'/'roles.py',LAB/'awg_lab'/'keys.py',LAB/'udp_impair.py',LAB/'workload_contract.py']
    if args.packet_capture or args.packet_dataset: source += [LAB/'packet_capture.py',LAB/'packet_capture_lab.py']
    if args.packet_dataset: source += [LAB/'packet_dataset'/'capture.py',LAB/'packet_dataset'/'scenarios.py',LAB/'xray_compare'/'run.py']
    rng=random.Random(args.seed); plan=[]
    for block in range(1,args.repeats+1):
        modes=['pass','drop']; rng.shuffle(modes)
        plan.extend({'block':block,'mode':mode} for mode in modes)
    report={'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'images':{'lab':args.lab_image,'awg':args.awg_image},'prefix':args.prefix,'seed':args.seed,
            'awg_profile':args.awg_profile,'shared_policy':args.shared_policy,'bulk':args.bulk,'packet_capture_enabled':args.packet_capture,
            'packet_dataset_enabled':args.packet_dataset,'plan':plan,'cases':[],
            'docker_version':cmd(['docker','version','--format','{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}']),
            'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in source},
            'limitations':['AWG outer UDP proxy; application workload TCP; packet capture is limited to the front interface' if args.packet_capture or args.packet_dataset else 'AWG outer UDP proxy; application workload TCP; no packet-level observations',
               'drop is unconditional UDP blackhole, not a DPI classifier or proof of censorship',
               'first app session is not prewarmed; only the second after success is classified as warm',
               'app uses fixed TCP adapters, unlike Rogue TUN; no UDP application comparison',
               'no IPv6, DNS, host isolation or real network proof']}
    manifest=out/'manifest.json'
    def save():
        path=out/'.manifest.tmp'; path.write_text(json.dumps(report,indent=2,ensure_ascii=False)); os.chmod(path,0o600); os.replace(path,manifest)
    save()
    for index,item in enumerate(plan,1):
        name=f'{index:02d}-{item["mode"]}-block{item["block"]}.json'
        report['current']={**item,'report':name}; save()
        case=one_case(args,item['mode'],out/name)
        report['cases'].append({**item,'report':name,'status':case['status'],'cleanup_ok':case['cleanup_ok']})
        report.pop('current'); save()
        if not case['cleanup_ok']: break
    report['status']='pass' if len(report['cases'])==len(plan) and all(x['status']=='pass' for x in report['cases']) else 'partial'
    save(); print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if report['status']=='pass' else 1


if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('dpi_udp_awg: '+str(exc),file=sys.stderr); sys.exit(1)
