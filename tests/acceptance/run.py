"""Go gateway and client acceptance with a bidirectional Linux netem router."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
from statistics import median
import sys
import tempfile

from link import LEFT, RIGHT
from workload import CLIENT, SERVER, RESOURCE, HZ, NS, SIZE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CORE = ROOT/'client/core'
BENCH = CORE/'bench'
sys.path.insert(0, str(ROOT/'tests'))
from vps_server.run import ensure_subnets, ensure_project_unused, local_docker
from vps_server.desktop_fixture import credentials
from vps_server import run as vps
import gateway_image

PROFILES = {'clean': (0,0), 'delay': (20,0), 'loss': (20,1)}
PREFIX = '10.246'
LINK = '/work/acceptance/link.py'
LOAD = '/work/acceptance/workload.py'
cmd = vps.command


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def topology(images, root, deploy, peer):
    def node(networks=None, image='gateway', admin=True):
        service = dict(image=images[image], pull_policy='never', read_only=True, cap_drop=['ALL'],
                       security_opt=['no-new-privileges:true'], pids_limit=128,
                       environment={'PYTHONDONTWRITEBYTECODE':'1','PYTHONPATH':'/work:/work/vps_server'},
                       entrypoint=['python3','-u'],command=['-c','import signal; signal.pause()'],
                       volumes=[str(ROOT/'tests')+':/work:ro'])
        if networks:
            service['networks'] = {n:{'ipv4_address':ip} for n,ip in networks.items()}
        if admin:
            service['cap_add'] = ['NET_ADMIN']
        return service

    nodes = {'client':node({'front': CLIENT}), 'server':node({'back': SERVER}),
             'router':node({'front':LEFT,'back':RIGHT}), 'resource':node({'back':RESOURCE},admin=False)}
    for role in ('server','router'):
        nodes[role]['sysctls'] = {'net.ipv4.ip_forward':'1'}
    nodes['server']['command'] = [LOAD,'calibrator']
    nodes['resource']['command'] = [LOAD,'serve']
    production,_ = vps.topology(images['gateway'],images['gateway'],deploy,peer,ipaddress.IPv4Network(PREFIX+'.3.0/24'))
    exit_node = production['services']['gateway']
    del exit_node['networks'], exit_node['sysctls']
    exit_node['environment']['ROGUE_ALLOWED_NETWORK'] = RESOURCE+'/32'
    nodes['exit'] = exit_node
    (peer/'traffic.json').write_text(json.dumps(dict(endpoint=LEFT, server_name='rogue-server',
        test_subnet=RESOURCE+'/32',dns=RESOURCE,certificate='peer.crt',key='peer.key',ca='ca.crt')))
    nodes['entry'] = node()
    nodes['entry']['environment']['ROGUE_SPLIT_BENCH'] = '1'
    exit_node['environment']['ROGUE_ALLOW_SEPARATE_UDP'] = '1'
    nodes['entry']['command'] = [LINK,'rogue']
    nodes['entry']['volumes'].append(str(peer)+':/peer:ro')
    for key,role in [('entry','client'),('exit','server')]:
        s = nodes[key]
        s['network_mode'] = 'service:'+role
        s['environment']['ROGUE_BENCH'] = '1'
        s['volumes'].append(str(root/'bench')+':/bench:ro')
        if key=='entry':
            s['devices'] = ['/dev/net/tun:/dev/net/tun:rw']
    return {'services':nodes, 'networks':{n:{'internal':True,
            'driver_opts':{'com.docker.network.bridge.inhibit_ipv4':'true'},
            'ipam':{'config':[{'subnet':f'{PREFIX}.{octet}.0/24'}]}} for n,octet in [('front',1),('back',3)]}}


def check_shape(stats, profile, seed):
    delay,loss = PROFILES[profile]
    if stats['oversize']:
        raise ValueError('oversized packets at netem input')
    for i,direction in enumerate(('down','up')):
        q = stats[direction]
        opt = q['options']
        if (q['kind']!='netem' or not q['root'] or opt['limit']!=8192 or
                opt.get('delay',{}).get('delay',0)!=delay/1000 or
                opt.get('loss-random',{}).get('loss',0)!=loss/100 or
                (loss and opt.get('seed')!=seed+i)):
            raise ValueError('wrong network profile: '+str(opt))


def metrics(row, seconds):
    app = row['app']
    extra = {}
    if 'upload' in app:
        ack = app['upload']
        counts = ack['bytes_by_second']
        if (len(counts)!=seconds or any(type(n)!=int or n<0 or n%SIZE for n in counts)
                or ack['start_ns']!=app['start_ns'] or ack['verified_blocks']!=app['upload_sent_blocks']
                or not 0<sum(counts)<=ack['verified_blocks']*SIZE
                or not 0<ack['max_block_gap_ns']<=seconds*NS
                or len(app['tcp_samples'])!=seconds or any(s['at_ns']//NS!=i
                     for i,s in enumerate(app['tcp_samples']))):
            raise ValueError('incomplete or unverified upload')
        extra = dict(upload_mbps=sum(counts)*8/seconds/1e6,upload_bytes=sum(counts),
                     upload_block_gap_ms=ack['max_block_gap_ns']/1e6)
    if (app['seconds']!=seconds or len(app['tcp_bytes_by_second'])!=seconds
            or any(type(n)!=int or n<0 for n in app['tcp_bytes_by_second'])
            or not sum(app['tcp_bytes_by_second']) or app['nat_source']!=SERVER or app['tcp_first_verified_ns']<=0):
        raise ValueError('invalid TCP measurement')
    rtts = app['udp_rtt_ns']
    offsets = app['udp_send_offset_ns']
    if (len(rtts)!=seconds*HZ or len(offsets)!=len(rtts) or offsets!=sorted(offsets)
            or any(t is not None and (type(t)!=int or t<=0) for t in rtts)
            or any(type(t)!=int or t<i*NS//HZ or t>=seconds*NS for i,t in enumerate(offsets))):
        raise ValueError('UDP probe schedule incomplete')
    good = sorted(t for t in rtts if t is not None and t<=NS)
    total = sum(app['tcp_bytes_by_second'])
    dropped = 0
    packets = 0
    for side in ('start','end'):
        check_shape(row[side],row['profile'],row['seed'])
    for d in ('down','up'):
        start,end = row['start'][d],row['end'][d]
        if (start['handle']!=end['handle'] or end['packets']<=start['packets'] or
                end['drops']<start['drops'] or end['bytes']<=start['bytes']):
            raise ValueError('router counter discontinuity')
        dropped += end['drops']-start['drops']
        packets += end['packets']-start['packets']
    if (row['profile']!='loss' and dropped) or (row['profile']=='loss' and seconds>=20 and not dropped):
        raise ValueError('unexpected qdisc drops')
    def idle(name):
        data = [t for t in row[name] if t is not None]
        if len(row[name])!=7 or len(data)<4 or any(type(n)!=int or n<=0 for n in data):
            raise ValueError('insufficient idle replies')
        return median(data)/1e6
    calibration = idle('outer_ns')
    if abs(calibration-2*PROFILES[row['profile']][0])>8:
        raise ValueError('outer calibration inconsistent with configured delay')
    cpu = {k:row['cpu_end'][k]-row['cpu_start'][k] for k in ('entry','exit')}
    if min(cpu.values())<=0:
        raise ValueError('invalid peer CPU counters')
    return {**extra,'tcp_mbps':total*8/seconds/1e6, 'verified_bytes':total, 'max_tcp_gap_ms':app['max_read_gap_ns']/1e6,
            'tcp_first_ms':app['tcp_first_verified_ns']/1e6, 'outer_rtt_ms':calibration,
            'idle_udp_ms':idle('idle_ns'), 'loaded_udp_p50_ms':median(good)/1e6 if good else None,
            'loaded_udp_p95_ms':good[(95*len(good)-1)//100]/1e6 if good else None,
            'udp_missed_1s':len(rtts)-len(good), 'udp_sent':len(rtts),
            'max_send_lag_ms':max(t-i*NS//HZ for i,t in enumerate(offsets))/1e6,
            'peer_cpu_us':cpu, 'cpu_ms_mib':sum(cpu.values())/1000/(total/2**20),
            'qdisc_drops':dropped, 'qdisc_drop_pct':100*dropped/(packets+dropped)}


def measure(root, deploy, peer, report):
    ensure_subnets(PREFIX)
    ident = 'rogue-speed-' + secrets.token_hex(6)
    ensure_project_unused(ident)
    native = report['gateway']
    doc = topology(report['images'], root, deploy, peer)
    for role in ('entry', 'exit'):
        doc['services'][role]['environment']['ROGUE_HTTP2_BENCH'] = 'flows'
    doc['services']['entry']['environment']['ROGUE_FLOW_READ'] = '16384'
    file = root/'compose.json'
    file.write_text(json.dumps(doc))
    compose = ['docker','compose','-p',ident,'-f',str(file)]
    block = dict(profile=report['profile'], seed=report['seed'], project=ident,
                 utc=datetime.now(timezone.utc).isoformat())
    report['trial'] = block
    ids = {}
    def up(*roles):
        cmd([*compose,'up','-d','--no-build','--pull','never','--no-deps',*roles],timeout=80)
        for line in cmd(['docker','ps','--filter','label=com.docker.compose.project='+ident,
                         '--format','{{.ID}} {{.Label "com.docker.compose.service"}}']).splitlines():
            if len(line.split()) == 1:
                continue
            cid,role = line.split()
            ids[role] = cid
        if not set(roles)<=ids.keys():
            raise RuntimeError('service unavailable: '+str(set(roles)-ids.keys()))
    def execute(role,*args,user=False,timeout=25):
        return cmd(['docker','exec',*(['--user','65534:65534'] if user else []),ids[role],*args],timeout=timeout)
    def link(role,*args):
        return json.loads(execute(role,'python3',LINK,*map(str,args)))
    def app(*args, timeout=25):
        return json.loads(execute('client','python3',LOAD,*map(str,args),user=True,timeout=timeout))
    def cpu():
        return {role:int(next(l for l in execute(role,'/bench','-test.run=^TestLabCPU$','-test.v').splitlines()
                              if l.startswith('usage_usec ')).split()[1]) for role in ('entry','exit')}
    try:
        up('client','server','router','resource')
        nets = cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+ident]).splitlines()
        if len(nets)!=2 or not all(n['Internal'] for n in json.loads(cmd(['docker','network','inspect',*nets]))):
            raise ValueError('expected two internal networks')
        block['network'] = {r:link(r,'setup',r,'rogue') for r in ('router','client','server')}

        profile, seed = block['profile'], block['seed']
        check_shape(link('router','shape',*PROFILES[profile],seed),profile,seed)
        up('exit')
        gateway_image.verify(lambda *args: execute('exit', *args), native, None)
        vps.wait_for(lambda: 'listening http2 flows' in cmd(['docker','logs',ids['exit']]))
        up('entry')
        block['route'] = link('client','route','rogue')
        block['outer_ns'] = app('calibrate')
        block['idle_ns'] = app('warm')
        logs = cmd(['docker','logs',ids['entry']])
        if ('dual relay ready' not in logs or 'flow read cap 16384 bytes' not in logs
                or 'paired' not in cmd(['docker','logs',ids['exit']])):
            raise RuntimeError('dual relay or read size not confirmed')
        block['start'] = link('router','stats')
        block['cpu_start'] = cpu()
        block['app'] = app('duplex', report['seconds'], timeout=report['seconds']+110)
        block['cpu_end'] = cpu()
        block['end'] = link('router','stats')
        block['metrics'] = metrics(block, report['seconds'])
        cmd(['docker','stop','-t','1',ids['exit']])
        block['blocked_after_stop'] = link('client','blocked')
        if not block['blocked_after_stop']:
            raise ValueError('traffic continued after exit stopped')
        if 'resource ready' not in cmd(['docker','logs',ids['resource']]) or cmd(
                ['docker','inspect','-f','{{.State.Running}}',ids['resource']])!='true':
            raise ValueError('resource failed')
    finally:
        cmd([*compose,'down','--remove-orphans','--timeout','1'],timeout=60)
        for kind in ('container','network','volume'):
            if cmd(['docker',kind,'ls','-aq' if kind=='container' else '-q',
                    '--filter','label=com.docker.compose.project='+ident]):
                raise RuntimeError('retained '+kind)
        block['cleanup'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--network', choices=PROFILES, required=True)
    parser.add_argument('--gateway', required=True)
    parser.add_argument('--seconds', default=60, type=int)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not 5 <= args.seconds <= 600:
        parser.error('expected 5 to 600 seconds')
    local_docker()
    images = {k: cmd(['docker', 'image', 'inspect', '--format', '{{.Id}}', name])
              for k, name in [('gateway', args.gateway), ('pki', 'rogue-win-pki:c64665a')]}
    native = gateway_image.identify(cmd, images['gateway'])
    if not native:
        raise ValueError('verified Go gateway required')
    report = dict(images=images, gateway=native, seconds=args.seconds, profile=args.network,
                  status='incomplete', seed=20261206 + list(PROFILES).index(args.network)*2)
    with args.output.open('x', encoding='utf-8') as out:
        try:
            with tempfile.TemporaryDirectory(prefix='rogue-speed-') as tmp:
                root = Path(tmp)
                env = dict(os.environ, GOOS='linux', GOARCH='amd64', CGO_ENABLED='0', GOWORK='off')
                cmd(['go','test','-c','-mod=readonly','-trimpath','-buildvcs=false','-o',str(root/'bench'),'.'],
                    cwd=BENCH,env=env,timeout=180)
                report['client'] = sha(root/'bench')
                with credentials(root,ROOT/'server/provision.py',images['pki'],cmd) as (deploy,peer,_):
                    measure(root, deploy, peer, report)
                report['status'] = 'pass'
                print(json.dumps(report['trial']['metrics'], indent=2))
        finally:
            json.dump(report, out, indent=2)


if __name__ == '__main__':
    main()
