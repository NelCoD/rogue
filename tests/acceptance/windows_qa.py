"""Use a clean Windows overlay and an isolated /24. No host interface changes."""
import argparse
import ipaddress
import json
import os
import re
from pathlib import Path
import secrets
import sys
import tempfile
import zipfile

from flows_qa import checked_gateway_events

from run import (CORE, ROOT, credentials, cmd, ensure_project_unused, ensure_subnets,
                 gateway_image, local_docker, sha, vps)

VM=Path(__file__).resolve().parent/'windows'
BETTY=ROOT/'client/betty'
WIN=BETTY/'service'
SUBNET=ipaddress.ip_network('10.245.3.0/24')
ECHO="""import socket,sys,threading
def echo(c,a):
    with c:
        c.settimeout(15)
        with c.makefile('rb') as data:
            for i in range(4):
                msg=data.read(65536)
                if len(msg)!=65536 or int.from_bytes(msg[:4],'big')!=i:
                    return
                c.sendall(socket.inet_aton(a[0])+msg)
        print('verified TCP',a[0],flush=True)
def udp():
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.bind(('',12000))
        while True:
            data,peer=s.recvfrom(2048)
            s.sendto(socket.inet_aton(peer[0])+data,peer)
            print('verified UDP',peer[0],flush=True)
threading.Thread(target=udp,daemon=True).start()
with socket.socket() as s:
    s.bind(('',int(sys.argv[1])))
    s.listen(4)
    while True:
        c,a=s.accept()
        threading.Thread(target=echo,args=(c,a),daemon=True).start()
"""


def match_sessions(summary, events, server):
    client, = summary['hashes']
    sessions = summary['sessions']
    ids = [s['session_id'] for s in sessions]
    started = [e for e in events if e['event']=='session_started']
    ended = [e['session_id'] for e in events if e['event']=='session_ended']
    udp = [e['session_id'] for e in events if e['event']=='udp_connected']
    if (not ids or len(set(ids))!=len(ids) or ids!=[e['session_id'] for e in started] or ids!=ended
            or not udp or udp!=summary['udp_sessions'] or not set(udp).issubset(ids)
            or any(s['build_sha256']!=client or s['peer_build_sha256']!=server for s in sessions)
            or any(e['build_sha256']!=server or e['peer_build_sha256']!=client for e in started)):
        raise ValueError('client and gateway session journals disagree')
    return dict(sessions=len(ids),udp=len(udp),builds_match=True)


def trial(args,work,report):
    sys.path.insert(0,str(BETTY))
    from build_windows import WINTUN_SHA
    driver=ROOT/'state/build-tools/wintun-0.14.1.zip'
    if sha(driver)!=WINTUN_SHA:
        raise ValueError('unexpected Wintun archive')
    machine=cmd(['docker','compose','-f',str(VM/'compose.yaml'),'ps','-aq','vm'])
    source,=json.loads(cmd(['docker','inspect',machine]))
    disk,=[m['Name'] for m in source['Mounts'] if m['Type']=='volume' and m['Destination']=='/disk']
    base=cmd(['docker','image','inspect','--format','{{.Id}}',args.gateway])
    native=gateway_image.identify(cmd,base)
    if not native:
        raise ValueError('expected local Go gateway')
    report.update(server=native['binary'],vm_image=source['Image'],driver_zip=WINTUN_SHA)
    pki=cmd(['docker','image','inspect','--format','{{.Id}}','rogue-win-pki:c64665a'])
    with credentials(work,ROOT/'server/provision.py',pki,cmd) as (deploy,peer,_):
        probe=work/'qa'
        probe.mkdir()
        for f in ('peer.key','peer.crt','ca.crt'):
            (probe/f).write_bytes((peer/f).read_bytes())
        profile=dict(endpoint='10.245.3.2',server_name='rogue-server',test_subnet='10.245.3.8/29',exit_location='Germany',
                     dns='10.245.3.10',ca='ca.crt',key='peer.key',certificate='peer.crt')
        (probe/'profile.json').write_text(json.dumps(profile))
        with zipfile.ZipFile(driver) as archive:
            (probe/'wintun.dll').write_bytes(archive.read('wintun/bin/amd64/wintun.dll'))
        exe=probe/'flow-test.exe'
        cmd(['go','test','-c','-trimpath','-mod=readonly','-buildvcs=false','-o',str(exe),'.'],
            env=dict(os.environ,GOOS='windows',GOARCH='amd64',CGO_ENABLED='0',GOWORK='off'),cwd=WIN,timeout=180)
        report.update(binary=sha(exe),sources={f.relative_to(ROOT).as_posix():sha(f) for f in
            [Path(__file__),VM/'flow_trial.py',VM/'guest.ps1',VM/'console.py',VM/'router.sh',
             VM/'machine.py',WIN/'adapter_windows.go',CORE/'flow.go',CORE/'netstack.go',CORE/'flow_tcp.go',WIN/'flow_qa_windows_test.go']})
        doc,_=vps.topology(base,base,deploy,peer,SUBNET)
        services=doc['services']
        del services['trap'],services['probe']
        services['gateway']['environment'].update(ROGUE_ALLOWED_NETWORK='10.245.3.8/29',
            ROGUE_BLOCKED_NETWORKS='10.245.3.4/32',ROGUE_BENCH='1')
        for name, address, port in [('resource','10.245.3.10',11000), ('second','10.245.3.11',11001)]:
            services[name]=dict(services['resource'],command=['-u','-c',ECHO,str(port)],volumes=[],
                                    networks={'underlay':{'ipv4_address':address}})
        doc['volumes']={'seed':{'external':True,'name':disk}}
        services['vm']=dict(image=source['Image'],pull_policy='never',entrypoint=['/bin/sh','/lab/router.sh'],
            environment={'ROGUE_DISPOSABLE_TRIAL':'1'},
            networks={'underlay':{'ipv4_address':'10.245.3.4'}},devices=['/dev/kvm','/dev/net/tun'],
            cap_add=['NET_ADMIN'],security_opt=['no-new-privileges:true'],
            sysctls={'net.ipv4.ip_forward':'1','net.ipv6.conf.all.disable_ipv6':'0','net.ipv6.conf.all.forwarding':'1'},
            tmpfs=['/media/lab:mode=0700,size=96m'],volumes=['seed:/disk:ro',str(VM)+':/lab:ro',
                str(probe)+':/probe:ro',str(ROOT/'state/windows-vm/windows11.iso')+':/input/windows11.iso:ro'])
        if args.observer:
            services['vm']['volumes'].append(str(args.observer.resolve(strict=True))+':/sensor.exe:ro')
            report['observer_sha256']=sha(args.observer)
        if args.betty:
            services['vm']['volumes'].append(str(args.betty.resolve(strict=True))+':/betty.msi:ro')
            report['msi_sha256']=sha(args.betty)
            report['sources'].update({f.relative_to(ROOT).as_posix():sha(f) for f in
                [WIN/'service_qa_windows_test.go', WIN/'service_windows.go', WIN/'main_windows.go',
                 WIN/'guard/guard.c', BETTY/'build_windows.py']})
        project=report['project']
        file=work/'compose.json'
        file.write_text(json.dumps(doc))
        compose=['docker','compose','-p',project,'-f',str(file)]
        try:
            cmd([*compose,'up','-d','--pull','never','--no-build'],timeout=120)
            network=cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+project])
            if cmd(['docker','network','inspect','--format','{{.Internal}}',network])!='true':
                raise ValueError('expected private network')
            gateway_image.verify(lambda *argv:cmd([*compose,'exec','-T','gateway',*argv]),native,None)
            print('Booting disposable Windows 11 with the clean disk mounted read-only',flush=True)
            try:
                output=cmd([*compose,'exec','-T','vm','python3','/lab/flow_trial.py'],timeout=720)
            except RuntimeError:
                print(cmd([*compose,'logs','--tail','12','vm','gateway']),flush=True)
                raise
            result,=[json.loads(line[12:]) for line in output.splitlines() if line.startswith('FLOW_RESULT ')]
            if args.observer:
                check=report['observer']=result['observer']
                if (check['errors'] or not any(w['sent'] and w['received'] and w['samples']
                        and w['rtt_ms'] is not None for w in check['windows'])):
                    raise ValueError('Observer integration failed: '+str(check))
                # The guest exchanges four 64 KiB messages over each of two TCP flows.
                for direction in ('sent', 'received'):
                    if sum(w[direction] for w in check['windows']) < 2 * 4 * 65536:
                        raise ValueError('Observer undercounted '+direction+': '+str(check))
                if any(w['missed'] or w['invalid'] for w in check['windows']):
                    raise ValueError('incomplete Observer capture: '+str(check))
            if args.betty and (result.get('msi_sha256','').lower() != report['msi_sha256']
                               or 'service crash released WFP' not in result['test']['output']):
                raise ValueError('Betty MSI acceptance failed: '+result['test']['output'][-900:])
            logs=[cmd([*compose,'logs','--no-log-prefix',role]) for role in ('resource','second')]
            log=''.join(logs)
            status=cmd([*compose,'logs','--no-log-prefix','gateway'])
            report.update(guest=result,targets=[s.count('verified TCP 10.245.3.2') for s in logs],tcp=log.count('verified TCP 10.245.3.2'),udp=log.count('verified UDP 10.245.3.2'),
                          paired='paired' in status)
            if (result['test']['code']!=0 or '--- PASS: TestFlowWintunQA' not in result['test']['output']
                    or result['sha256'].lower()!=report['binary'] or not result['secure_boot']
                    or report['targets']!=[1,1] or report['tcp']!=2 or report['udp']!=5 or not report['paired']):
                raise ValueError('Wintun acceptance failed: '+result['test']['output'][-900:])
            if args.betty:
                # Match the session exported before the independent crash/recovery test.
                (session,build,peer),=re.findall(r'BETTY_SESSION ([a-f0-9]{32}) ([a-f0-9]{64}) ([a-f0-9]{64})',result['test']['output'])
                summary=dict(hashes=[build],udp_sessions=[session],
                             sessions=[dict(session_id=session,build_sha256=build,peer_build_sha256=peer)])
                raw=cmd([*compose,'exec','-T','gateway','cat','/var/log/rogue/gateway.jsonl'])
                events=[e for e in checked_gateway_events(raw) if e.get('session_id')==session]
                report['journal_match']=match_sessions(summary,events,native['binary'])
        finally:
            cmd([*compose,'down','--timeout','1'],timeout=90)
            for kind in ('container','network','volume'):
                if cmd(['docker',kind,'ls','-aq' if kind=='container' else '-q',
                        '--filter','label=com.docker.compose.project='+project]):
                    raise RuntimeError('retained '+kind)
            report['cleanup']=True


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--gateway',required=True)
    p.add_argument('--betty',type=Path,help='exercise the Betty MSI and its Windows service')
    p.add_argument('--observer',type=Path,help='also verify the optional guest sensor test executable')
    p.add_argument('--output',required=True,type=Path)
    args=p.parse_args()
    if sys.platform!='win32':
        p.error('requires a local Windows host')
    local_docker()
    ensure_subnets('10.245')
    report=dict(project='betty-flow-qa-'+secrets.token_hex(6),status='incomplete')
    ensure_project_unused(report['project'])
    with args.output.open('x',encoding='utf-8') as fp:
        try:
            with tempfile.TemporaryDirectory(prefix='flow-qa-') as tmp:
                trial(args,Path(tmp),report)
            report['status']='pass'
            print('PASS',report['guest']['build'])
        finally:
            json.dump(report,fp,indent=2)
            fp.write('\n')
