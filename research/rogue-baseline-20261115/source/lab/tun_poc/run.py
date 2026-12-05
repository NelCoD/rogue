#!/usr/bin/env python3
"""Run a disposable, local Docker TUN-over-mTLS experiment."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
sys.path.insert(0,str(LAB))
from awg_lab.run import local_docker, ensure_image, ensure_project_unused
import workload_contract


def cmd(args,timeout=30):
    p=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode: raise RuntimeError('command failed: '+args[0]+' '+args[1]+' (exit '+str(p.returncode)+'): '+p.stderr[-1200:])
    return p.stdout.strip()


def certs(root):
    root.mkdir(mode=0o700)
    def openssl(args): cmd(['openssl',*args],timeout=20)
    for ca in ('ca','badca'):
        openssl(['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',str(root/(ca+'.key')),'-out',str(root/(ca+'.crt')),'-days','1','-subj','/CN=Rogue local test '+ca])
    for role in ('server','client','bad'):
        key=root/(role+'.key'); csr=root/(role+'.csr'); crt=root/(role+'.crt'); ext=root/(role+'.ext')
        openssl(['req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',str(key),'-out',str(csr),'-subj','/CN='+('rogue-server' if role=='server' else role)])
        ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+('serverAuth\nsubjectAltName=DNS:rogue-server\n' if role=='server' else 'clientAuth\n'))
        ca='badca' if role=='bad' else 'ca'
        openssl(['x509','-req','-in',str(csr),'-CA',str(root/(ca+'.crt')),'-CAkey',str(root/(ca+'.key')),'-set_serial',str({'server':1,'client':2,'bad':3}[role]),'-out',str(crt),'-days','1','-sha256','-extfile',str(ext)])
    for role,names in {'server':['ca.crt','server.crt','server.key'],'client':['ca.crt','client.crt','client.key','bad.crt','bad.key']}.items():
        dest=root/role; dest.mkdir(mode=0o700)
        for name in names: shutil.copyfile(root/name,dest/name)


def compose_doc(image,root):
    common={'image':image,'pull_policy':'never','read_only':True,'cap_drop':['ALL'],'cap_add':['NET_ADMIN'],
       'devices':['/dev/net/tun:/dev/net/tun:rw'],'security_opt':['no-new-privileges:true'],
       'pids_limit':64,'mem_limit':'256m','tmpfs':['/tmp:rw,noexec,nosuid,size=4m'],
       'networks':['underlay'],'working_dir':'/work'}
    files=[str(HERE)+':/work/poc:ro',str(LAB/'workload_contract.py')+':/work/workload_contract.py:ro']
    services={}
    for role in ('server','client'):
        entry={**common,'environment':{'PYTHONPATH':'/work:/work/poc'},
            'volumes':files+[str(root/role)+':/certs:ro']}
        entry['command']=['python','/work/poc/peer.py','server'] if role=='server' else ['sh','-c','python /work/poc/peer.py client > /tmp/peer.log 2>&1; sleep 300']
        services[role]=entry
    return {'services':services,'networks':{'underlay':{'internal':True}}}


def wait_for(predicate,seconds=15):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate(): return
        time.sleep(.15)
    raise RuntimeError('timed out waiting for expected state')


def run(image,output, fault_after_start=False):
    local_docker(); ensure_image(image)
    if output.exists() or not output.parent.is_dir(): raise ValueError('output must be a new file in an existing directory')
    project='rogue-tun-poc-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-tun-poc-')); os.chmod(root,0o700)
    report={'schema':1,'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'project':project,'temporary_directory':str(root),'image_id':image,'mtu':1400,'tls':'1.3 / OpenSSL / mutual certificate authentication',
      'fault_after_start':fault_after_start,
      'tunnel_state':'not established','workload_spec':workload_contract.SPEC,
      'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [HERE/'run.py',HERE/'peer.py',HERE/'control.py',HERE/'checks.py',LAB/'workload_contract.py']},
      'limitations':['local Docker Linux only; no Windows, internet or DPI test','TCP-over-TCP; no loss/reordering, DNS or IPv6 tests',
      'single tunnel and one sample per workload; not comparable to Xray or AWG','local image provenance and full host isolation not established']}
    fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2)
    def save():
        temp=output.with_name(output.name+'.'+secrets.token_hex(4)+'.tmp')
        try:
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2,ensure_ascii=False)
            os.replace(temp,output)
        finally: temp.unlink(missing_ok=True)
    comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]
    created=False
    try:
        report['docker_version']=cmd(['docker','version','--format','{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'])
        report['host_openssl']=cmd(['openssl','version'])
        certs(root/'certs'); (root/'compose.json').write_text(json.dumps(compose_doc(image,root/'certs')))
        created=True
        cmd(comp+['up','-d','--no-build','--pull','never','server'],timeout=60)
        def server_log(): return cmd(comp+['logs','--no-color','--no-log-prefix','server'])
        wait_for(lambda:'"event": "listening"' in server_log())
        if fault_after_start: raise RuntimeError('intentional failure after server start')
        wrong=cmd(comp+['run','--rm','--no-deps','client','python','/work/poc/checks.py','wrong_server'],timeout=20)
        report['server_identity']=json.loads(wrong.splitlines()[-1])
        bad=cmd(comp+['run','--rm','--no-deps','client','python','/work/poc/checks.py','bad_auth'],timeout=20)
        report['bad_auth']=json.loads(bad.splitlines()[-1])
        wait_for(lambda:'"event": "authentication_failed"' in server_log())
        cmd(comp+['up','-d','--no-build','--pull','never','client'],timeout=60)
        def client_log(): return cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])
        wait_for(lambda:'"event": "authenticated"' in client_log())
        report['tunnel_state']='one warm TLS tunnel for all workload rows'
        net_ids=cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+project]).splitlines()
        if len(net_ids)!=1: raise RuntimeError('unexpected network count')
        net=json.loads(cmd(['docker','network','inspect',net_ids[0]]))[0]
        report['network']={'internal':net.get('Internal'),'subnets':[x.get('Subnet') for x in net['IPAM']['Config']]}
        report['routes']={role:cmd(comp+['exec','-T',role,'ip','-4','route','show']) for role in ('client','server')}
        report['container_runtime']=cmd(comp+['exec','-T','server','python','-c','import platform,ssl; print(platform.python_version(),ssl.OPENSSL_VERSION)'])
        if net.get('Internal') is not True or any('default ' in routes for routes in report['routes'].values()):
            raise RuntimeError('internal network or default-route control failed')
        save()
        def check(role,name,timeout=45): return json.loads(cmd(comp+['exec','-T',role,'python','/work/poc/checks.py',name],timeout=timeout).splitlines()[-1])
        report['trap_before']=check('server','trap')
        report['positive']=check('client','positive',60)
        report['trap_after']=check('server','trap')
        report['tls_server_authenticated']='"event": "authenticated"' in server_log()
        cmd(comp+['stop','--timeout','2','server'],timeout=15)
        wait_for(lambda:'"event": "relay_stopped"' in client_log())
        report['after_stop']=check('client','stopped')
        report['client_tun_removed_after_stop']= 'rogue0' not in cmd(comp+['exec','-T','client','ip','-o','link','show'])
        logs=client_log()
        report['client_events']=[json.loads(line) for line in logs.splitlines() if line.startswith('{')]
        stopped=next(row for row in report['client_events'] if row.get('event')=='relay_stopped')
        if not (report['trap_before']['trap_positive'] and report['trap_after']['trap_positive'] and report['tls_server_authenticated'] and report['client_tun_removed_after_stop'] and report['after_stop']['after_stop_failed'] and stopped['counters']['sent']>0 and stopped['counters']['received']>0 and stopped['counters']['rejected_out']>0):
            raise RuntimeError('required control did not pass')
        report['status']='pass'
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,StopIteration) as exc:
        report['status']='fail'; report['reason']=str(exc)
        if created:
            try: report['server_log']=cmd(comp+['logs','--no-color','--no-log-prefix','server'])[-4000:]
            except Exception: pass
            try: report['client_log']=cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])[-4000:]
            except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=30)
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
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--image',required=True); parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--fault-after-start',action='store_true',help='inject a failure to exercise cleanup; exit status is intentionally nonzero')
    args=parser.parse_args()
    try:
        result=run(args.image,args.output,args.fault_after_start); print(json.dumps(result,indent=2,ensure_ascii=False)); sys.exit(0 if result['status']=='pass' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('tun_poc: '+str(exc),file=sys.stderr); sys.exit(1)
