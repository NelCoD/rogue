"""Paired real client workloads on internal Docker networks. Offline replay by default."""
import argparse
import base64
from collections import Counter
from copy import deepcopy
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import time

import run
from run import ROOT, HERE, CORE, BENCH, LINK, cmd, sha
from aligned import capture
from app_fixture import WHEELS, SIZE, item
from report_store import read_report
from signatures import inspect
from traffic_detection import endpoints
from workload import LEFT, CLIENT, RESOURCE

PLAN = {'curl-8':8,'curl-64':64,'curl-110':110,'pip':0}
ROLES = ('direct','tun')
IMAGES = dict(gateway='rogue-gateway-dev:observer-20261207',pki='rogue-win-pki:c64665a',
              curl='rogue-winvm-offline:local')
URL = 'https://rogue-server:4433/'
ROUNDS = 3
PAUSE = 30


def digests(parallel):
    if parallel:
        return {str(i):hashlib.sha256(item(i)).hexdigest() for i in range(1,parallel+1)}
    # Offline replay also works in a checkout without the ignored wheel cache.
    expected={}
    for line in (ROOT/'requirements.txt').read_text(encoding='utf-8').splitlines():
        package,sep,digest=line.partition(' --hash=sha256:')
        name=package.replace('==','-')+'-py3-none-any.whl'
        if name in WHEELS and sep and len(digest)==64:
            expected[name]=digest
    if set(expected)!=set(WHEELS):
        raise ValueError('missing pinned wheel hash')
    return expected


def attach(doc, root, deploy, images, parallel):
    nodes=doc['services']
    for role,host in [('direct',LEFT),('tun',RESOURCE)]:
        origin=deepcopy(nodes['resource'])
        del origin['networks']
        origin.update(network_mode='service:'+('server' if role=='direct' else 'resource'),
                      command=['/work/tun_compare/app_fixture.py',role,str(parallel)],pids_limit=180)
        origin['volumes'] += [str(deploy/'runtime'/f)+':/certs/'+f+':ro' for f in ('server.key','server.crt')]
        if not parallel:
            origin['volumes'] += [str(ROOT/'wheelhouse'/f)+':/wheels/'+f+':ro' for f in WHEELS]
        nodes['origin-'+role]=origin
        client=deepcopy(nodes['resource'])
        del client['networks']
        hosts=root/(role+'.hosts')
        hosts.write_bytes(f'127.0.0.1 localhost\n{host} rogue-server\n'.encode())
        client.update(network_mode='service:client',user='65534:65534',entrypoint=['sleep'],command=['600'],
                      volumes=[str(hosts)+':/etc/hosts:ro',str(deploy/'runtime/ca.crt')+':/ca.crt:ro'],
                      tmpfs=['/tmp:rw,nosuid,noexec,size=16m,mode=1777'],
                      environment={'HOME':'/tmp','PYTHONDONTWRITEBYTECODE':'1','NO_PROXY':'*'})
        if parallel:
            client['image']=images['curl']
            client['entrypoint']=['/usr/sbin/sleep']
        else:
            client['volumes'].append(str(ROOT/'requirements.txt')+':/requirements.txt:ro')
        nodes['app-'+role]=client


def application(execute,role,parallel):
    service='app-'+role
    if parallel:
        version=execute(service,'/usr/sbin/curl','--version').splitlines()[0]
    else:
        version=execute(service,'python3','-m','pip','--version').split(' from ')[0]
    expected=digests(parallel)
    batches=[]
    for i in range(1 if parallel else ROUNDS):
        if i:
            time.sleep(PAUSE)
        folder='/tmp' if parallel else f'/tmp/batch{i}'
        if parallel:
            response=execute(service,'/usr/sbin/curl','--disable','--fail','--silent','--show-error',
                '--cacert','/ca.crt','--noproxy','*','--http1.1','--parallel','--parallel-immediate',
                '--parallel-max',str(parallel),'--max-time','35','-o',folder+'/#1',
                '--write-out','%{response_code} %{size_download} %{num_connects} %{http_version}\n',
                URL+f'item/[1-{parallel}]')
            if response.splitlines()!=[f'200 {SIZE} 1 1.1']*parallel:
                raise ValueError('unexpected parallel HTTP responses')
        else:
            execute(service,'python3','-m','pip','--isolated','--disable-pip-version-check','--no-input',
                    '--no-cache-dir','--cert','/ca.crt','download','--no-index','--no-deps','--only-binary=:all:',
                    '--require-hashes','--retries','0','--find-links',URL,'-r','/requirements.txt','-d',folder)
        sums=execute(service,'sha256sum',*[folder+'/'+f for f in expected])
        actual={Path(line.split()[1]).name:line.split()[0] for line in sums.splitlines()}
        if actual!=expected:
            raise ValueError('downloaded file mismatch')
        batches.append(actual)
    return dict(version=version,batches=batches)


def project(case,root,deploy,peer,images,native):
    parallel=PLAN[case]
    run.ensure_subnets(run.PREFIX)
    ident='rogue-tun-app-'+secrets.token_hex(6)
    run.ensure_project_unused(ident)
    doc=run.topology('rogue_split',images,root,root,deploy,peer)
    attach(doc,root,deploy,images,parallel)
    for role in ('entry','exit'):
        doc['services'][role]['environment']['ROGUE_HTTP2_BENCH']='flows'
    doc['services']['entry']['environment']['ROGUE_FLOW_READ']='16384'
    doc['services']['exit']['environment']['ROGUE_QUEUE_MODE']='adaptive'
    file=root/'compose.json'
    file.write_text(json.dumps(doc))
    compose=['docker','compose','-p',ident,'-f',str(file)]
    ids={}
    def up(*services):
        cmd([*compose,'up','-d','--no-build','--pull','never','--no-deps',*services],timeout=80)
        for service in services:
            ids[service]=cmd([*compose,'ps','-q',service])
            if not ids[service]:
                raise ValueError('missing application service '+service)
    def execute(service,*args):
        return cmd(['docker','exec',ids[service],*args],timeout=55)
    def link(service,*args):
        return json.loads(execute(service,'python3',LINK,*args))
    def logs(service):
        return cmd(['docker','logs',ids[service]])
    block=dict(project=ident,https={},cleanup=False)
    try:
        up('client','server','router','resource')
        nets=cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+ident]).splitlines()
        if len(nets)!=2 or not all(n['Internal'] for n in json.loads(cmd(['docker','network','inspect',*nets]))):
            raise ValueError('not an isolated topology')
        block['network']={r:link(r,'setup',r,'rogue') for r in ('router','client','server')}
        for role in ROLES:
            origin='origin-'+role
            up(origin,'app-'+role)
            run.vps.wait_for(lambda:'application origin ready' in logs(origin))
            if role=='tun':
                up('exit')
                block['running_sha256']=run.gateway_image.verify(lambda *a:execute('exit',*a),native,sha(ROOT/'server/gateway.py'))
                run.vps.wait_for(lambda:'listening http2 flows' in logs('exit'))
            sensor=capture.start(cmd,compose,root,os.environ,ident,images['gateway'],'router',LEFT,CLIENT,4433,'tcp')
            try:
                if role=='tun':
                    up('entry')
                    block['route']=link('client','route','rogue')
                capture.checkpoint(cmd,sensor,1)
                app=application(execute,role,parallel)
            finally:
                data=capture.stop(cmd,sensor)
            raw=gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0)
            obs=dict(app=app,sha256=hashlib.sha256(raw).hexdigest(),metadata_gzip_base64=base64.b64encode(raw).decode(),
                     requests=[json.loads(s) for s in logs(origin).splitlines() if s.startswith('{')],
                     flows=inspect(data,ident,'scenario'))
            if role=='direct':
                block['https']['direct']=obs
                cmd(['docker','stop','-t','1',ids[origin],ids['app-direct']])
            else:
                block['observation']=obs
        cmd(['docker','kill','--signal','USR1',ids['exit']])
        run.vps.wait_for(lambda:'relay_stats ' in logs('exit'))
        stats,=[json.loads(s[12:]) for s in logs('exit').splitlines() if s.startswith('relay_stats ')]
        block['streams']={k:stats.get(k,0) for k in ('tcp_streams','parallel_streams')}
        cmd(['docker','stop','-t','1',ids['exit']])
        block['blocked_after_stop']=link('client','blocked')
        if 'resource ready' not in logs('resource') or cmd(['docker','inspect','-f','{{.State.Running}}',ids['resource']])!='true':
            raise ValueError('lost fixture')
    finally:
        cmd([*compose,'down','--remove-orphans','--timeout','1'],timeout=60)
        for kind in ('container','network','volume'):
            if cmd(['docker',kind,'ls','-aq' if kind=='container' else '-q',
                    '--filter','label=com.docker.compose.project='+ident]):
                raise ValueError('retained '+kind)
        block['cleanup']=True
    block['endpoint_detection']=endpoints.tun_block(block)
    return block


def validate(report):
    case=report['case']
    parallel=PLAN[case]
    b=report['project']
    if (report['schema']!='rogue-real-app-v1' or not b['cleanup'] or not b['blocked_after_stop']
            or not b['network']['client']['no_resource_route'] or b['route']['interface']!='vpntest0'
            or b['route']['mtu']!=1400 or b['running_sha256']!=report['gateway']['binary']
            or set(b['https'])!={'direct'} or b['endpoint_detection']!=endpoints.tun_block(b)):
        raise ValueError('invalid isolation, route, build or verdict')
    net=b['network']
    if any(not n['matched'] or n['udp_segmentation']['after'] or any(n['after'].values())
           for n in [net['client'],net['server'],*net['router']]):
        raise ValueError('unverified offloads')
    if b['https']['direct']['app']!=b['observation']['app']:
        raise ValueError('application or content differs across paths')
    expected=digests(parallel)
    for role,obs in [('direct',b['https']['direct']),('tun',b['observation'])]:
        data=endpoints.unpack(obs)
        rows=inspect(data,b['project'],'scenario')
        if (rows!=obs['flows'] or any('tcp_payload_bytes' not in p for p in data['packets'])
                or rows[0]['phase']!=('before_app' if role=='tun' else 'during_app')
                or obs['app']['batches']!=[expected]*(1 if parallel else ROUNDS)):
            raise ValueError('invalid capture or downloaded file hashes')
        requests=obs['requests']
        paths=Counter(r['path'] for r in requests)
        if any(r['route']!=role or r['bytes']<=0 for r in requests):
            raise ValueError('unexpected origin evidence')
        if parallel:
            if (paths!=Counter('/item/'+f for f in expected) or any(r['bytes']!=SIZE for r in requests)
                    or (role=='direct' and len(rows)!=parallel)):
                raise ValueError('incomplete simultaneous batch')
        elif (not paths['/'] or any(paths['/'+f]!=ROUNDS for f in expected)
              or set(paths)!={'/',*('/'+f for f in expected)} or data['capture_duration_ns']<2*PAUSE*10**9):
            raise ValueError('incomplete package downloads')
    if (b['streams']['tcp_streams']!=len(b['https']['direct']['flows']) or
            (parallel and b['streams']['parallel_streams']!=parallel-1)):
        raise ValueError('missing tunnel streams')
    return {key:dict(verdict=row['verdict'],flows=row['flows'],reason=row['reason'])
            for key,row in b['endpoint_detection'].items()}


def collect(folder,cases):
    run.local_docker()
    images={k:cmd(['docker','image','inspect','--format','{{.Id}}',tag]) for k,tag in IMAGES.items()}
    native=run.gateway_image.identify(cmd,images['gateway'])
    if not native:
        raise ValueError('verified Go gateway required')
    folder.mkdir(parents=True,exist_ok=False)
    paths=[HERE/name for name in ('real_apps.py','app_fixture.py','run.py','link.py','signatures.py')]
    paths+=[ROOT/'lab'/f for f in ('traffic_detection/endpoints.py','traffic_detection/classify.py',
            'traffic_detection/prefixes.py','traffic_detection/references.json','aligned/observer.py',
            'aligned/capture.py','packet_capture.py')]
    paths+=[ROOT/'requirements.txt',CORE/'flow.go',CORE/'flow_tcp.go',BENCH/'tun_bench_linux_test.go']
    sources={p.relative_to(ROOT).as_posix():sha(p) for p in paths}
    for case in cases:
        print('Measuring',case,flush=True)
        with tempfile.TemporaryDirectory(prefix='rogue-real-app-') as tmp:
            root=Path(tmp)
            arch=cmd(['docker','image','inspect','--format','{{.Architecture}}',images['gateway']])
            env=dict(os.environ,GOOS='linux',GOARCH=arch,CGO_ENABLED='0',GOWORK='off')
            cmd(['go','test','-c','-mod=readonly','-trimpath','-buildvcs=false','-o',str(root/'bench'),'.'],
                cwd=BENCH,env=env,timeout=120)
            with run.credentials(root,ROOT/'server/provision.py',images['pki'],cmd) as (deploy,peer,_):
                report=dict(schema='rogue-real-app-v1',case=case,images=images,gateway=native,
                            sources=sources,client_sha256=sha(root/'bench'),cert_sha256=sha(deploy/'runtime/server.crt'))
                report['project']=project(case,root,deploy,peer,images,native)
        if any(sha(ROOT/k)!=v for k,v in sources.items()):
            raise ValueError('changed test environment')
        result=validate(report)
        with (folder/(case+'.json')).open('x',encoding='utf8') as f:
            json.dump(report,f,indent=2,allow_nan=False)
            f.write('\n')
        print(result,flush=True)


def replay(folder,cases):
    seen=set()
    builds=None
    summary={}
    for case in cases:
        r=read_report(folder/(case+'.json'))
        current=[r[k] for k in ('client_sha256','gateway','sources','images')]
        if r['case']!=case or (builds and builds!=current):
            raise ValueError('mismatched case or build')
        builds=current
        for value in (r['cert_sha256'],r['project']['project']):
            if value in seen:
                raise ValueError('reused certificate or project')
            seen.add(value)
        summary[case]=validate(r)
    return summary


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('--collect',action='store_true',help='run new paired Docker projects in a new directory')
    p.add_argument('--cases',choices=tuple(PLAN),nargs='+',default=tuple(PLAN))
    args=p.parse_args()
    if len(set(args.cases))!=len(args.cases):
        p.error('duplicate case')
    if args.collect:
        collect(args.folder,args.cases)
    print(json.dumps(replay(args.folder,args.cases),indent=2))
