"""Use a clean Windows overlay and an isolated /24. No host interface changes."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import zipfile

from flows_qa import checked_gateway_events

from run import (WIN, ROOT, credentials, cmd, ensure_project_unused, ensure_subnets,
                 gateway_image, local_docker, sha, vps)

VM=WIN/'acceptance/vm'
SUBNET=ipaddress.ip_network('10.246.3.0/24')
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
    sys.path.insert(0,str(WIN))
    from build import WINTUN_SHA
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
        profile=dict(endpoint='10.246.3.2',server_name='rogue-server',test_subnet='10.246.3.8/29',
                     dns='10.246.3.10',ca='ca.crt',key='peer.key',certificate='peer.crt')
        if args.archive:
            profile['separate_udp']=False
            (probe/'foreign-ca.crt').write_bytes((peer/'foreign-ca.crt').read_bytes())
            (probe/'wrong-name.json').write_text(json.dumps(dict(profile,server_name='wrong.invalid')))
            (probe/'foreign-ca.json').write_text(json.dumps(dict(profile,ca='foreign-ca.crt')))
        (probe/'profile.json').write_text(json.dumps(profile))
        with zipfile.ZipFile(driver) as archive:
            (probe/'wintun.dll').write_bytes(archive.read('wintun/bin/amd64/wintun.dll'))
        exe=probe/'flow-test.exe'
        cmd(['go','test','-c','-trimpath','-mod=readonly','-buildvcs=false','-o',str(exe),'.'],
            env=dict(os.environ,GOOS='windows',GOARCH='amd64',CGO_ENABLED='0',GOWORK='off'),cwd=WIN,timeout=180)
        report.update(binary=sha(exe),sources={f.relative_to(ROOT).as_posix():sha(f) for f in
            [Path(__file__),VM/'flow_trial.py',VM/'guest.ps1',VM/'candidate_trial.py',VM/'router.sh',
             VM/'machine.py',WIN/'adapter_windows.go',WIN/'flow.go',WIN/'netstack.go',WIN/'flow_tcp.go',WIN/'flow_qa_windows_test.go']})
        doc,_=vps.topology(base,base,deploy,peer,SUBNET)
        services=doc['services']
        del services['trap'],services['probe']
        services['gateway']['environment'].update(ROGUE_ALLOWED_NETWORK='10.246.3.8/29',
            ROGUE_BLOCKED_NETWORKS='10.246.3.4/32',ROGUE_BENCH='1')
        if args.archive:
            # Use the VM suite's DNS and echo service on this disposable network.
            lab=json.loads(cmd(['docker','compose','-f',str(VM/'compose.yaml'),'config','--format','json']))
            resource=lab['services']['resource']
            resource['networks']=services['resource']['networks']
            resource['entrypoint']=[arg.replace('10.77.0.10',profile['dns']) for arg in resource['entrypoint']]
            services['resource']=resource
        else:
            for name, address, port in [('resource','10.246.3.10',11000), ('second','10.246.3.11',11001)]:
                services[name]=dict(services['resource'],command=['-u','-c',ECHO,str(port)],volumes=[],
                                    networks={'underlay':{'ipv4_address':address}})
        doc['volumes']={'seed':{'external':True,'name':disk}}
        services['vm']=dict(image=source['Image'],pull_policy='never',entrypoint=['/bin/sh','/lab/router.sh'],
            environment={'ROGUE_DISPOSABLE_TRIAL':'1','ROGUE_LIVE_ENDPOINT':'10.246.3.2','ROGUE_LIVE_PORT':'4433'},
            networks={'underlay':{'ipv4_address':'10.246.3.4'}},devices=['/dev/kvm','/dev/net/tun'],
            cap_add=['NET_ADMIN'],security_opt=['no-new-privileges:true'],
            sysctls={'net.ipv4.ip_forward':'1','net.ipv6.conf.all.disable_ipv6':'0','net.ipv6.conf.all.forwarding':'1'},
            tmpfs=['/media/lab:mode=0700,size=96m'],volumes=['seed:/disk:ro',str(VM)+':/lab:ro',
                str(probe)+':/probe:ro',str(ROOT/'state/windows-vm/windows11.iso')+':/input/windows11.iso:ro'])
        project=report['project']
        if args.archive:
            results=work/'results'
            results.mkdir()
            services['vm']['volumes'].extend([str(args.archive.resolve(strict=True))+':/candidate.zip:ro',
                str(ROOT/'lab/vps_server/fixture.py')+':/direct-echo.py:ro',str(results)+':/results'])
            report['sources'].update({f.relative_to(ROOT).as_posix():sha(f) for f in
                [VM/'app-qa.cs', VM/'direct_trial.py', WIN/'main_windows.go', WIN/'profile.go', WIN/'gui/RogueWindow.cs']})
            report['zip_sha256']=sha(args.archive)
            if args.installer:
                report['installer_sha256']=sha(args.installer)
                services['vm']['volumes'].append(str(args.installer.resolve(strict=True))+':/setup.exe:ro')
            evidence=results/'report.json'
            if args.check_journal:
                report['sources'].update({f.relative_to(ROOT).as_posix():sha(f) for f in
                    [Path(__file__).with_name('flows_qa.py'),WIN/'diagnostics_windows.go',WIN/'metrics.go',WIN/'split.go',WIN/'bridge_windows.go',
                     WIN/'direct_windows.go',WIN/'echo_windows.go',WIN/'state_windows.go']})
            evidence.write_text(json.dumps(dict(target='flows',test_binary=report['binary'],zip_sha256=report['zip_sha256'],
                                                installer_sha256=report.get('installer_sha256'),
                                                check_journal=args.check_journal)))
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
            if args.archive:
                try:
                    print(cmd([*compose,'exec','-T','vm','python3','/lab/candidate_trial.py'],timeout=1200))
                finally:
                    report['guest']=json.loads(evidence.read_text())
                log=cmd([*compose,'logs','--no-log-prefix','gateway'])
                report['paired_sessions']=log.splitlines().count('paired')
                if report['guest'].get('outcome')!='passed' or not report['paired_sessions']:
                    raise ValueError('incomplete application verification')
                if args.check_journal:
                    summary=report['guest']['client_journal']
                    def gateway_events():
                        raw=cmd([*compose,'exec','-T','gateway','cat','/var/log/rogue/gateway.jsonl'])
                        return checked_gateway_events(raw)
                    vps.wait_for(lambda: sum(e['event']=='session_ended' for e in gateway_events())>=len(summary['sessions']))
                    events=gateway_events()
                    report['journal_match']=match_sessions(summary,events,native['binary'])
                    mode=cmd([*compose,'exec','-T','gateway','stat','-c','%a','/var/log/rogue/gateway.jsonl'])
                    if mode != '600':
                        raise ValueError('unexpected gateway journal permissions')
                    report['gateway_journal']=dict(rows=len(events),mode=mode,
                        bytes=int(cmd([*compose,'exec','-T','gateway','stat','-c','%s','/var/log/rogue/gateway.jsonl'])))
                    del summary['sessions'],summary['udp_sessions']
                return
            try:
                output=cmd([*compose,'exec','-T','vm','python3','/lab/flow_trial.py'],timeout=720)
            except RuntimeError:
                print(cmd([*compose,'logs','--tail','12','vm','gateway']),flush=True)
                raise
            result,=[json.loads(line[12:]) for line in output.splitlines() if line.startswith('FLOW_RESULT ')]
            logs=[cmd([*compose,'logs','--no-log-prefix',role]) for role in ('resource','second')]
            log=''.join(logs)
            status=cmd([*compose,'logs','--no-log-prefix','gateway'])
            report.update(guest=result,targets=[s.count('verified TCP 10.246.3.2') for s in logs],tcp=log.count('verified TCP 10.246.3.2'),udp=log.count('verified UDP 10.246.3.2'),
                          paired='paired' in status)
            if (result['test']['code']!=0 or '--- PASS: TestFlowWintunQA' not in result['test']['output']
                    or result['sha256'].lower()!=report['binary'] or not result['secure_boot']
                    or report['targets']!=[1,1] or report['tcp']!=2 or report['udp']!=5 or not report['paired']):
                raise ValueError('Wintun acceptance failed: '+result['test']['output'][-900:])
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
    p.add_argument('--archive',type=Path,help='install this Windows ZIP and exercise the GUI and CLI')
    p.add_argument('--installer',type=Path,help='install this setup EXE and verify against --archive')
    p.add_argument('--check-journal',action='store_true',help='verify Windows JSONL events and counters after disconnect')
    p.add_argument('--output',required=True,type=Path)
    args=p.parse_args()
    if args.installer and not args.archive:
        p.error('--installer requires --archive')
    if args.check_journal and not args.archive:
        p.error('--check-journal requires --archive')
    if sys.platform!='win32':
        p.error('requires a local Windows host')
    local_docker()
    ensure_subnets('10.246')
    report=dict(project='rogue-flow-qa-'+secrets.token_hex(6),status='incomplete')
    ensure_project_unused(report['project'])
    with args.output.open('x',encoding='utf-8') as fp:
        try:
            with tempfile.TemporaryDirectory(prefix='flow-qa-') as tmp:
                trial(args,Path(tmp),report)
            report['status']='pass'
            print('PASS',report['guest']['windows_build' if args.archive else 'build'])
        finally:
            json.dump(report,fp,indent=2)
            fp.write('\n')
