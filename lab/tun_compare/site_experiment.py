"""Isolated site-side latency experiments. Use traffic_detection/run.py site for offline replay."""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile

import run
from run import ROOT, HERE, BENCH, LINK, cmd, sha
from aligned import capture
from traffic_detection import endpoints
from workload import CLIENT, LEFT, RESOURCE, SERVER, RIGHT

IMAGES = dict(gateway='rogue-gateway-dev:observer-20261207', pki='rogue-win-pki:c64665a',
              awg='rogue-awg-lab:3.1.20261116', xray='rogue-xray-lab:26.11.9')
MODES = ('direct', 'nat', 'rogue_split', 'vless_tls', 'awg')
PROFILES = dict(clean=(0,0,0), delay=(20,0,0), far=(50,0,0), jitter=(20,5,0),
                loss=(20,0,3), slow_app=(0,0,0))
PROBE = '/work/tun_compare/site_probe.py'
LINK_SITE = '/work/tun_compare/site_link.py'


def topology(mode, root, deploy, peer, images, browser):
    control = mode in ('direct','nat')
    doc = run.topology('rogue_split' if control else mode, images, root, root, deploy, peer)
    nodes = doc['services']
    if control:
        del nodes['entry'], nodes['exit']
    elif mode == 'rogue_split':
        for service in ('entry','exit'):
            nodes[service]['environment']['ROGUE_HTTP2_BENCH'] = 'flows'
        nodes['entry']['environment']['ROGUE_FLOW_READ'] = '16384'
        nodes['exit']['environment']['ROGUE_QUEUE_MODE'] = 'adaptive'
    nodes['client']['volumes'].append(str(deploy/'runtime/ca.crt')+':/ca.crt:ro')
    site = nodes['resource']
    site['command'] = [PROBE,'serve']
    site['cap_add'] = ['NET_RAW']
    if mode=='direct':
        del site['networks']
        site['network_mode'] = 'service:router'
        site['command'].append('direct')
    site['volumes'] += [str(deploy/'runtime'/f)+':/certs/'+f+':ro' for f in ('server.crt','server.key')]
    if browser:
        import browser_control
        browser_control.attach(doc, mode, images, root, deploy)
    return doc


def collect_one(mode, root, deploy, peer, images, native, browser, seed):
    run.ensure_subnets(run.PREFIX)
    ident = 'rogue-site-'+secrets.token_hex(6)
    run.ensure_project_unused(ident)
    doc = topology(mode, root, deploy, peer, images, browser)
    file = root/'compose.json'
    file.write_text(json.dumps(doc))
    compose = ['docker','compose','-p',ident,'-f',str(file)]
    control = mode in ('direct','nat')
    ids = {}

    def up(*roles):
        cmd([*compose,'up','-d','--no-build','--pull','never','--no-deps',*roles],timeout=90)
        for line in cmd(['docker','ps','--filter','label=com.docker.compose.project='+ident,
                         '--format','{{.ID}} {{.Label "com.docker.compose.service"}}']).splitlines():
            if len(line.split()) == 2:
                cid, role = line.split()
                ids[role] = cid
        if not set(roles) <= ids.keys():
            raise RuntimeError('missing service '+str(set(roles)-ids.keys()))

    def execute(role,*args, user=False,timeout=40):
        return cmd(['docker','exec',*(['--user','65534:65534'] if user else []),ids[role],*map(str,args)],timeout=timeout)

    def link(role,*args):
        return json.loads(execute(role,'python3',LINK,*args))

    def shape(params=None, index=0):
        result = {}
        for i, (direction, role) in enumerate((('down','router'),('up','client'))):
            args = (*params,seed+2*index+i) if params else ()
            result[direction] = json.loads(execute(role,'python3',LINK_SITE,'shape',role,*args))
        return result

    def logs(role):
        return cmd(['docker','logs',ids[role]])

    def events():
        return [json.loads(line) for line in logs('resource').splitlines() if line.startswith('{')]

    block = dict(project=ident,mode=mode,cleanup=False,profiles={})
    try:
        up('client','server','router','resource')
        nets = cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+ident]).splitlines()
        if len(nets)!=2 or not all(n['Internal'] for n in json.loads(cmd(['docker','network','inspect',*nets]))):
            raise ValueError('expected two internal networks')
        run.vps.wait_for(lambda: 'timing ready' in logs('resource'))
        block['network'] = {r:link(r,'setup',r,'rogue' if control else run.adapter(mode))
                            for r in ('router','client','server')}
        if control:
            execute('router','python3',LINK_SITE,'control',mode)
        else:
            up('exit')
            if mode=='rogue_split':
                block['running_sha256'] = run.gateway_image.verify(
                    lambda *a:execute('exit',*a),native,sha(ROOT/'server/gateway.py'))
                run.vps.wait_for(lambda: 'listening http2 flows' in logs('exit'))
        port, protocol = (51820,'udp') if mode=='awg' else (4433,'tcp')
        sensor = capture.start(cmd,compose,root,os.environ,ident,images['gateway'],'router',LEFT,CLIENT,port,protocol)
        try:
            if not control:
                up('entry')
                block['route'] = link('client','route',run.adapter(mode))
            for n, (name, params) in enumerate(PROFILES.items()):
                before = shape(params,n)
                try:
                    tokens = json.loads(execute('client','python3',PROBE,'control' if control else 'tun',
                                                name,user=True,timeout=70))
                except RuntimeError:
                    for role in ('client','router','resource'):
                        print(role,execute(role,'ip','route'),flush=True)
                    print(execute('router','nft','list','table','ip','bench'),logs('resource')[-600:],flush=True)
                    print(shape(),flush=True)
                    raise
                after = shape()
                sessions = [e for e in events() if e['kind']=='timing' and e['token'] in tokens]
                if [e['token'] for e in sessions]!=tokens or len(tokens)!=3:
                    raise ValueError('session mismatch')
                expected = {'direct':CLIENT,'nat':RIGHT}.get(mode,SERVER)
                if any(e['peer']!=expected for e in sessions):
                    raise ValueError('unexpected site source')
                block['profiles'][name] = dict(before=before,after=after,sessions=sessions,
                                               client_pause_ms=40 if name=='slow_app' else 0)
                print(mode,name, 'samples',sum(len(e['samples']) for e in sessions),flush=True)
        finally:
            data = capture.stop(cmd,sensor)
        raw = gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0)
        block['observation'] = dict(sha256=hashlib.sha256(raw).hexdigest(),
                                    metadata_gzip_base64=base64.b64encode(raw).decode())
        block['passive'] = endpoints.assess(data,LEFT)
        if browser:
            import browser_control
            shape(PROFILES['delay'])
            block['browser'] = browser_control.measure(mode,up,execute,logs,ids,events)
        if not control:
            cmd(['docker','stop','-t','1',ids['exit']])
            # Verify a real TLS challenge cannot succeed after the tunnel goes away.
            try:
                execute('client','python3',PROBE,'tun',user=True,timeout=15)
            except RuntimeError as err:
                if not any(s in str(err) for s in ('timed out','unreachable','reset','refused','EOF','Broken pipe')):
                    raise
                block['blocked_after_stop'] = True
            else:
                raise ValueError('site still reachable')
        if cmd(['docker','inspect','-f','{{.State.Running}}',ids['resource']])!='true':
            raise ValueError('lost fixture')
    finally:
        cmd([*compose,'down','--remove-orphans','--timeout','1'],timeout=70)
        for kind in ('container','network','volume'):
            if cmd(['docker',kind,'ls','-aq' if kind=='container' else '-q',
                    '--filter','label=com.docker.compose.project='+ident]):
                raise ValueError('retained '+kind)
        block['cleanup'] = True
    return block


def collect(folder,modes,browser,seed):
    run.local_docker()
    tags = dict(IMAGES)
    if browser:
        tags['browser'] = 'rogue-local-browser:rtt-20261207'
    images = {k:cmd(['docker','image','inspect','--format','{{.Id}}',v]) for k,v in tags.items()}
    native = run.gateway_image.identify(cmd,images['gateway'])
    if not native:
        raise ValueError('Go gateway required')
    folder.mkdir(parents=True,exist_ok=False)
    paths = [HERE/f for f in ('site_experiment.py','site_probe.py','site_link.py','run.py','link.py','workload.py')]
    paths += [ROOT/'lab'/f for f in ('aligned/capture.py','aligned/observer.py','packet_capture.py',
              'traffic_detection/endpoints.py','traffic_detection/classify.py','traffic_detection/references.json')]
    if browser:
        paths += [HERE/f for f in ('browser_control.py','browser_probe.py','Browser.Dockerfile')]
    sources = {p.relative_to(ROOT).as_posix():sha(p) for p in paths}
    with tempfile.TemporaryDirectory(prefix='rogue-site-build-') as tmp:
        arch = cmd(['docker','image','inspect','--format','{{.Architecture}}',images['gateway']])
        env = dict(os.environ,GOOS='linux',GOARCH=arch,CGO_ENABLED='0',GOWORK='off')
        bench = Path(tmp)/'bench'
        cmd(['go','test','-c','-mod=readonly','-trimpath','-buildvcs=false','-o',str(bench),'.'],
            cwd=BENCH,env=env,timeout=150)
        for mode in modes:
            print('Starting',mode,flush=True)
            with tempfile.TemporaryDirectory(prefix='rogue-site-') as tmpdir:
                root = Path(tmpdir)
                (root/'bench').write_bytes(bench.read_bytes())
                (root/'bench').chmod(0o755)
                with run.credentials(root,ROOT/'server/provision.py',images['pki'],cmd) as (deploy,peer,_):
                    report = dict(schema='rogue-site-v1',seed=seed,images=images,gateway=native,sources=sources,
                                  client_sha256=sha(bench),cert_sha256=sha(deploy/'runtime/server.crt'))
                    report['run'] = collect_one(mode,root,deploy,peer,images,native,browser,seed)
            if any(sha(ROOT/k)!=v for k,v in sources.items()):
                raise ValueError('source changed during experiment')
            with (folder/(mode+'.json')).open('x',encoding='utf8') as out:
                json.dump(report,out,indent=2,allow_nan=False)
                out.write('\n')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--modes',nargs='+',choices=MODES,default=MODES)
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--seed',type=int,default=73200)
    args = parser.parse_args()
    if len(set(args.modes))!=len(args.modes) or not 0<args.seed<2**31-12:
        parser.error('duplicate mode or invalid seed')
    collect(args.folder,args.modes,args.browser,args.seed)
