"""Local TUN comparison with a shared, bidirectional Linux netem router."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import random
import secrets
from statistics import median
import sys
import tempfile
import uuid

from report_store import read_report
from link import LEFT, RIGHT, IFACES, TUN
from workload import CLIENT, SERVER, RESOURCE, HZ, NS, SIZE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CORE = ROOT/'client/core'
BENCH = CORE/'bench'
sys.path.insert(0, str(ROOT/'lab'))
from awg_lab import keys
from awg_lab.run import ensure_subnets, ensure_project_unused, local_docker
from vps_server.desktop_fixture import credentials
from vps_server import run as vps
import gateway_image
from xray_tun_poc.run import configs
from xray_compare import profiles as streams
# Imported lab runners add their own helper paths, including another audit.py.
sys.path.insert(0, str(HERE))

PROFILES = {'clean': (0,0), 'delay': (20,0), 'loss': (20,1)}
PREFIX = '10.246'
LINK = '/work/tun_compare/link.py'
LOAD = '/work/tun_compare/workload.py'
cmd = vps.command
XRAY = tuple(streams.XRAY.values())
GROUPS = {'legacy': tuple(IFACES), 'peers': ('awg', *XRAY), 'xray': XRAY,
          'ab': ('rogue', 'rogue_split'), 'full': ('rogue','rogue_split','awg',*XRAY)}


def adapter(name):
    if name in XRAY:
        return 'xray'
    if name == 'rogue_split':
        return 'rogue'
    if name not in IFACES:
        raise ValueError('unexpected transport')
    return name


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def plan(seed, only=None, group='legacy', network=None):
    # A fresh network namespace and transport connection per cell. Rotate
    # order so no variant is always first and no previous cwnd is reused.
    transports = [only] if only else list(GROUPS[group])
    profiles = list(PROFILES)
    rng = random.Random(seed)
    rng.shuffle(transports)
    rng.shuffle(profiles)
    return [[name, [profile]] for i, profile in enumerate(profiles)
            if not network or network == profile
            for name in transports[i % len(transports):]+transports[:i % len(transports)]]


def topology(name, images, work, root, deploy, peer):
    def node(networks=None, image='gateway', admin=True):
        service = dict(image=images[image], pull_policy='never', read_only=True, cap_drop=['ALL'],
                       security_opt=['no-new-privileges:true'], pids_limit=128,
                       environment={'PYTHONDONTWRITEBYTECODE':'1','PYTHONPATH':'/work:/work/vps_server'},
                       entrypoint=['python3','-u'],command=['-c','import signal; signal.pause()'],
                       volumes=[str(ROOT/'lab')+':/work:ro'])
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
    if adapter(name) == 'rogue':
        production,_ = vps.topology(images['gateway'],images['gateway'],deploy,peer,ipaddress.IPv4Network(PREFIX+'.3.0/24'))
        exit_node = production['services']['gateway']
        del exit_node['networks'], exit_node['sysctls']
        exit_node['environment']['ROGUE_ALLOWED_NETWORK'] = RESOURCE+'/32'
        nodes['exit'] = exit_node
        (peer/'traffic.json').write_text(json.dumps(dict(endpoint=LEFT, server_name='rogue-server',
            test_subnet=RESOURCE+'/32',dns=RESOURCE,certificate='peer.crt',key='peer.key',ca='ca.crt')))
        nodes['entry'] = node()
        if name == 'rogue_split':
            nodes['entry']['environment']['ROGUE_SPLIT_BENCH'] = '1'
        exit_node['environment']['ROGUE_ALLOW_SEPARATE_UDP'] = '1'
        nodes['entry']['command'] = [LINK,'rogue']
        nodes['entry']['volumes'].append(str(peer)+':/peer:ro')
    elif adapter(name) == 'xray':
        server, client = configs(PREFIX,str(uuid.uuid4()))
        if name in XRAY:
            streams.configure(server, client, PREFIX, streams.GROUPS[name], cmd, images['xray'])
        if name.endswith('_reality'):
            # REALITY's TLS target is on server loopback. It cannot be reached
            # from the front network, nor can it generate internet traffic.
            inbound = server['inbounds'][0]['streamSettings']['realitySettings']
            inbound['target'] = '127.0.0.1:10443'
            target = node(admin=False)
            target['network_mode'] = 'service:server'
            target['command'] = ['/work/tun_compare/target.py']
            for cert in ('server.crt','server.key'):
                target['volumes'].append(str(deploy/'runtime'/cert)+':/certs/'+cert+':ro')
            nodes['target'] = target
        client['outbounds'][0]['settings']['vnext'][0]['address'] = LEFT
        for key, config in (('entry',client),('exit',server)):
            config['log'] = {'loglevel':'warning'}
            path = work/(key+'.json')
            path.write_text(json.dumps(config))
            service = node(image='xray',admin=key=='entry')
            del service['entrypoint']
            service.update(user='0',command=['run','-config','/config.json'],volumes=[str(path)+':/config.json:ro'])
            for f in (['server.crt','server.key'] if key=='exit' else ['ca.crt']):
                service['volumes'].append(str(deploy/'runtime'/f)+':/certs/'+f+':ro')
            nodes[key] = service
    else:
        material = keys.generate(work/'keys')
        for key, role, other in [('entry','client','server'),('exit','server','client')]:
            service = node(image='awg')
            service['tmpfs'] = ['/run/amneziawg:rw,noexec,nosuid,size=1m,mode=0700']
            service['command'] = [LINK,'awg',role]
            service['volumes'] += [str(material/(role+'.key'))+':/private:ro',
                                   str(material/(other+'.pub'))+':/peer.pub:ro']
            nodes[key] = service
    for key,role in [('entry','client'),('exit','server')]:
        s = nodes[key]
        s['network_mode'] = 'service:'+role
        s['environment']['ROGUE_BENCH'] = '1'
        s['volumes'].append(str(root/'bench')+':/bench:ro')
        if key=='entry' or name=='awg':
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


def check_relay(report, block):
    native = report['go_gateway']
    stats = block['relay_stats']
    mode = report.get('http2')
    if 'flow_read' in report and mode=='flows':
        if (report['flow_read'] not in (0,16384,32768,65536)
                or block.get('read_cap_verified')!=report['flow_read']):
            raise ValueError('unverified HTTP/2 read cap')
    if mode:
        extra = bool(report.get('duplex') or report.get('activity') or report.get('scenario')=='sync')
        expected = int(bool(report['observe']))+1+int(extra)
        if (mode not in ('ip','streams','flows') or not block['http2_verified']
                or stats['tcp_streams'] != (0 if mode=='ip' else expected)
                or stats.get('parallel_streams',0) != int(mode=='flows' and extra)):
            raise ValueError('HTTP/2 mode or admitted TCP stream count mismatch')
    if (native['mode'] not in ('stock','bounded','adaptive')
            or stats.get('mode',native['mode'])!=native['mode']
            or (native['mode']=='adaptive' and (stats.get('mode')!='adaptive' or stats['feedback_samples']<=0
                or not 8192<=stats['lowat_bytes']<=stats['max_lowat_bytes']<=262144
                or type(stats['expired_batches'])!=int or stats['expired_batches']<0))
            or not native['sources'] or any(report['sources'][k] != sha for k,sha in native['sources'].items())
            or block['running_sha256'] != native['binary'] or len(native['binary']) != 64
            or stats['bounded'] is not (native['mode']=='bounded')
            or stats['paired'] is not (block['transport']=='rogue_split')
            or any(type(stats[k]) != int or stats[k]<0 for k in ('main_segments','main_retrans','main_notsent_bytes'))
            or not stats['main_segments'] or not stats['max_write_us'][int(mode in ('streams','flows') and stats['paired'])]
            or any(len(stats[k])!=2 or any(type(v)!=int or v<0 for v in stats[k])
                   for k in ('max_write_us','dropped_batches'))
            or (stats['paired'] and block['queue_full']['exit'] !=
                [i for i,n in enumerate(stats['dropped_batches']) if n])):
        raise ValueError('Go gateway or relay counters inconsistent')


def project(name, profiles, root, work, deploy, peer, report, save):
    ensure_subnets(PREFIX)
    ident = 'rogue-tun-perf-'+secrets.token_hex(6)
    ensure_project_unused(ident)
    doc = topology(name,report['images'],work,root,deploy,peer)
    if report.get('scenario'):
        import scenarios
        scenarios.attach(doc,root,deploy,peer)
    if report.get('activity'):
        import activity
        doc['services']['resource']['command']=[activity.SCRIPT,'serve']
    native = report.get('go_gateway') if adapter(name)=='rogue' else None
    if native:
        if report.get('lab_udp'):
            doc['services']['exit']['volumes'].append(str(root/'rogue-go')+':/usr/local/bin/rogue-go:ro')
        doc['services']['exit']['environment']['ROGUE_QUEUE_MODE'] = native['mode']
        if report.get('http2')=='flows':
            doc['services']['entry']['environment']['ROGUE_FLOW_READ']=str(report['flow_read'])
        if report.get('http2'):
            for role in ('entry','exit'):
                doc['services'][role]['environment']['ROGUE_HTTP2_BENCH'] = report['http2']
    if report.get('https_mtu'):
        import https_control
        https_control.attach(doc,root,deploy,peer if report.get('matched_https') else None)
    file = work/'compose.json'
    file.write_text(json.dumps(doc))
    compose = ['docker','compose','-p',ident,'-f',str(file)]
    block = {'project':ident,'transport':name,'cleanup':False,'sessions':[]}
    report['projects'].append(block)
    save()
    ids = {}
    def up(*roles):
        cmd([*compose,'up','-d','--no-build','--pull','never','--no-deps',*roles],timeout=80)
        for line in cmd(['docker','ps','--filter','label=com.docker.compose.project='+ident,
                         '--format','{{.ID}} {{.Label "com.docker.compose.service"}}']).splitlines():
            # The temporary packet observer carries the project label for
            # cleanup but has no Compose service label.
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
        block['network'] = {r:link(r,'setup',r,adapter(name)) for r in ('router','client','server')}
        if report.get('shape_before'):
            profile, = profiles
            seed = report['seed']+list(PROFILES).index(profile)*2
            block['before_handshake'] = link('router','shape',*PROFILES[profile],seed)
            check_shape(block['before_handshake'],profile,seed)
        if report.get('https_mtu'):
            block['outer_mtu'] = https_control.path_mtu(execute,block['network'],report['https_mtu'])
            block['https'] = https_control.capture_pairs(cmd,compose,work,ident,report['images']['gateway'],
                                                         execute,up,ids,vps.wait_for,bool(report.get('matched_https')))
        if report.get('scenario'):
            up('direct','direct-client','events')
            for service in ('direct','events'):
                vps.wait_for(lambda: 'scenario ready' in cmd(['docker','logs',ids[service]]))
            block['https'] = {m:scenarios.record(cmd,compose,work,ident,report,execute,m)
                              for m in scenarios.modes(report['scenario'])}
            cmd(['docker','stop','-t','1',ids['direct'],ids['direct-client']])
        if 'target' in doc['services']:
            up('target')
            vps.wait_for(lambda: 'target ready' in cmd(['docker','logs',ids['target']]))
        up('exit')
        if adapter(name)=='rogue':
            block['running_sha256'] = gateway_image.verify(
                lambda *args: execute('exit', *args), native, report['sources']['server/gateway.py'])
            vps.wait_for(lambda: 'listening' in cmd(['docker','logs',ids['exit']]))
        def start_client():
            up('entry')
            block['route'] = link('client','route',adapter(name))
        if report.get('scenario'):
            block['observation']=scenarios.record(cmd,compose,work,ident,report,execute,'tun',start_client)
        elif report.get('activity'):
            block['observation']=activity.observe(cmd,compose,work,ident,report['images']['gateway'],
                                                    name,report['http2'],start_client,execute)
        elif report.get('observe'):
            from signatures import observe
            block['observation'] = observe(cmd,compose,work,ident,report['images']['gateway'],
                                           name,start_client,app,report.get('udp_probes','fixed'))
        else:
            start_client()
        if report.get('observe'):
            from traffic_detection.endpoints import tun_block
            block['endpoint_detection'] = tun_block(block,rules=report['endpoint_rules'])
        for profile in profiles:
            seed = report['seed']+list(PROFILES).index(profile)*2
            row = {'profile':profile,'seed':seed,'utc':datetime.now(timezone.utc).isoformat()}
            block['sessions'].append(row)
            if not report.get('shape_before'):
                check_shape(link('router','shape',*PROFILES[profile],seed),profile,seed)
            row['outer_ns'] = app('calibrate')
            row['idle_ns'] = app('warm')
            if sum(t is not None for t in row['idle_ns'])<4:
                raise ValueError('UDP preflight failed for '+name)
            if name=='rogue_split':
                block['paired'] = ('dual relay ready' in cmd(['docker','logs',ids['entry']])
                                   and 'paired' in cmd(['docker','logs',ids['exit']]))
                if not block['paired']:
                    raise RuntimeError('second lane not confirmed')
                if report.get('lab_udp'):
                    import resume_overlay
                    marker = (resume_overlay.MARKER if report['lab_udp']['version']==resume_overlay.VERSION
                              else 'lab udp batch pad15')
                    block['lab_udp_verified'] = [role for role in ('entry','exit')
                                                 if marker in cmd(['docker','logs',ids[role]]).splitlines()]
            if 'target' in ids:
                block['target_contacted'] = 'target contacted' in cmd(['docker','logs',ids['target']])
                if not block['target_contacted']:
                    raise ValueError('REALITY target did not receive a connection')
            row['start'] = link('router','stats')
            row['cpu_start'] = cpu()
            row['app'] = app('duplex' if report.get('duplex') else 'measure',report['seconds'],
                             timeout=report['seconds']+110)
            row['cpu_end'] = cpu()
            row['end'] = link('router','stats')
            if native:
                if report.get('http2')=='flows':
                    if 'flow read cap '+str(report['flow_read'])+' bytes' not in cmd(['docker','logs',ids['entry']]):
                        raise ValueError('client did not confirm flow read limit')
                    block['read_cap_verified']=report['flow_read']
                if report.get('http2'):
                    block['http2_verified'] = ('HTTP/2 relay ready' in cmd(['docker','logs',ids['entry']])
                        and 'listening http2 '+report['http2'] in cmd(['docker','logs',ids['exit']]))
                cmd(['docker','kill','--signal','USR1',ids['exit']])
                def snapshot():
                    return [json.loads(line[12:]) for line in cmd(['docker','logs',ids['exit']]).splitlines()
                            if line.startswith('relay_stats ')]
                vps.wait_for(lambda: bool(snapshot()))
                block['relay_stats'], = snapshot()
            if name=='rogue_split':
                block['queue_full'] = {role:[i for i in (0,1) if 'channel_queue_full '+str(i) in logs]
                                       for role in ('entry','exit') for logs in [cmd(['docker','logs',ids[role]])]}
            row['metrics'] = metrics(row,report['seconds'])
            save()
            print(name, profile, json.dumps(row['metrics']), flush=True)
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
        save()


def validate(report):
    if report.get('activity') and (not report.get('observe') or report.get('duplex')
            or report.get('https_mtu') or report['group']!='ab' or report.get('http2') not in ('streams','flows')
            or report['network_profile']!='clean' or report['seconds']!=2):
        raise ValueError('invalid activity plan')
    if report.get('matched_https') and (not report.get('https_mtu')
            or report['matched_https']['compiler']!=report['go']
            or len(report['matched_https']['binary'])!=64
            or report['matched_https']['binary']==report['webprobe_sha256']):
        raise ValueError('inconsistent matched control build')
    if report.get('https_mtu') and (report['https_mtu'] not in (1280,1420,1500) or not report['observe']
            or report['group']!='ab' or report['network_profile']!='clean' or report['only'] not in (None,'rogue_split')
            or len(report['webprobe_sha256'])!=64 or len(report['certificate_sha256'])!=64):
        raise ValueError('unexpected HTTPS control plan')
    legacy = report['schema']=='rogue-tun-comparison-v1'
    group, network = ('legacy',None) if legacy else (report['group'],report['network_profile'])
    if ((not legacy and report['schema']!='rogue-tun-comparison-v2') or not 2<=report['seconds']<=300
            or group not in GROUPS or network not in (None,*PROFILES)
            or report['only'] not in (None,*GROUPS[group])
            or report['plan']!=plan(report['seed'],report['only'],group,network)):
        raise ValueError('unexpected benchmark plan')
    if len(report['projects'])!=len(report['plan']) or len({b['project'] for b in report['projects']})!=len(report['plan']):
        raise ValueError('incomplete or duplicate projects')
    for block, (name, order) in zip(report['projects'],report['plan']):
        import udp_overlay
        udp_overlay.verify(report, block)
        if 'lab/traffic_detection/endpoints.py' in report.get('sources', {}) or 'endpoint_detection' in block:
            from traffic_detection.endpoints import tun_block
            if block.get('endpoint_detection') != tun_block(block,rules=report.get('endpoint_rules','v1')):
                raise ValueError('changed endpoint assessment')
        if report.get('https_mtu'):
            import https_control
            if block['outer_mtu'] != [report['https_mtu']]*4:
                raise ValueError('wrong MTU in HTTPS controls')
            matched = report.get('matched_https') or {}
            https_control.verify(block['https'],block['project'],bool(matched),matched.get('parallel',False))
        if report.get('go_gateway') and adapter(name)=='rogue':
            check_relay(report,block)
        if report.get('scenario'):
            import scenarios
            scenarios.verify(report,block)
        elif report.get('activity'):
            import activity
            activity.verify(block['observation'],block['project'],name,report['http2'])
        elif report.get('observe'):
            from signatures import verify
            verify(block['observation'], block['project'], name, report.get('udp_probes','fixed'))
        if name=='rogue_split' and set(block['queue_full'])!={'entry','exit'}:
            raise ValueError('missing queue check')
        net = block['network']
        if len(net['router'])!=2 or any(
                not m['matched'] or m['udp_segmentation']['after'] is not False
                or m['after']!={'gro':False,'gso':False,'tso':False}
                for m in [*net['router'],net['client'],net['server']]):
            raise ValueError('offload settings not verified')
        route = block['route']['route'].split()
        iface = IFACES[adapter(name)]
        if (block['transport']!=name or not block['cleanup'] or not block['blocked_after_stop']
                or (name=='rogue_split' and not block.get('paired'))
                or (name.endswith('_reality') and not block.get('target_contacted'))
                or not block['network']['client']['no_resource_route'] or block['route']['interface']!=iface
                or route[0]!=RESOURCE or route[route.index('dev')+1]!=iface or route[route.index('src')+1]!=TUN
                or block['route']['mtu']!=1400 or [r['profile'] for r in block['sessions']]!=order):
            raise ValueError('failed isolation, routing, schedule or cleanup')
        for r in block['sessions']:
            if bool(report.get('shape_before')) != ('before_handshake' in block):
                raise ValueError('missing handshake profile')
            if report.get('shape_before'):
                pre = block['before_handshake']
                check_shape(pre,r['profile'],r['seed'])
                for side in ('down','up'):
                    if (pre[side]['handle']!=r['start'][side]['handle']
                            or pre[side]['packets']>=r['start'][side]['packets']):
                        raise ValueError('handshake path not exercised')
            if bool(report.get('duplex')) != ('upload' in r['app']):
                raise ValueError('traffic direction mismatch')
            if (r['seed']!=report['seed']+list(PROFILES).index(r['profile'])*2
                    or r['metrics'] != metrics(r,report['seconds'])):
                raise ValueError('changed measurements')


def shape_before_handshake(network, override):
    # A late change after the TLS handshake primes TCP with a near-zero RTT.
    # Keep clean single-profile observations unchanged for historical replay.
    return network!='clean' if override is None else override


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path)
    p.add_argument('--replay',type=Path)
    p.add_argument('--seconds',type=int,default=60)
    p.add_argument('--duplex',action='store_true',help='simultaneous verified download and upload')
    order = p.add_mutually_exclusive_group()
    order.add_argument('--shape-before',dest='shape_before',action='store_true',
                       help='apply netem before transport startup (default when testing delay or loss)')
    order.add_argument('--shape-after',dest='shape_before',action='store_false',
                       help='reproduce the old late profile change for diagnosis')
    p.set_defaults(shape_before=None)
    p.add_argument('--http2',choices=('flows',),help='Go HTTP/2 flows')
    p.add_argument('--flow-read',type=int,choices=(16384,), help='flow request read cap in bytes')
    p.add_argument('--seed',type=int,default=20261206)
    p.add_argument('--only',choices=(*GROUPS['full'],'xray'))
    p.add_argument('--group',choices=GROUPS,default='ab')
    p.add_argument('--network',choices=PROFILES)
    p.add_argument('--observe',action='store_true',help='separate short capture before the timed workload')
    import scenarios
    p.add_argument('--scenario',choices=scenarios.PROFILES,help='paired direct HTTP/2 and TUN application captures')
    experimental = p.add_mutually_exclusive_group()
    experimental.add_argument('--lab-udp-pad',action='store_true',help='temporary UDP batch framing on both Linux test peers')
    experimental.add_argument('--lab-udp-resume',action='store_true',help='lab-only TLS resumption for the UDP lane')
    p.add_argument('--udp-probes',choices=('fixed','varied'),default='fixed',help='short observation workload only')
    p.add_argument('--activity',action='store_true',help='observe two long-lived sockets with three 20 s application phases')
    p.add_argument('--matched-https',action='store_true',help='also test HTTP/2 with the client toolchain, including parallel mTLS')
    p.add_argument('--https-mtu',type=int,choices=(1280,1420,1500),
                   help='add paired HTTPS controls and set outer MTU for clean A/B observations')
    p.add_argument('--gateway',default='rogue-gateway-dev:go-lab')
    p.add_argument('--queue-mode',choices=('stock','bounded','adaptive'),help='Go gateway only, defaults to adaptive')
    p.add_argument('--xray',default='rogue-xray-lab:26.11.9')
    p.add_argument('--awg',default='rogue-awg-lab:3.1.20261116')
    p.add_argument('--pki',default='rogue-win-pki:c64665a')
    args = p.parse_args()
    if args.flow_read is not None and args.http2!='flows':
        p.error('--flow-read requires --http2 flows')
    if args.http2=='flows' and args.flow_read is None:
        args.flow_read=16384
    args.shape_before = shape_before_handshake(args.network,args.shape_before)
    if args.replay:
        report = read_report(args.replay)
        if report['status']!='pass':
            raise ValueError('failed run')
        validate(report)
        for b in report['projects']:
            for r in b['sessions']:
                print(b['transport'],r['profile'],json.dumps(r['metrics']))
        return
    if not args.output or not 2<=args.seconds<=300 or not 1<=args.seed<2**31:
        p.error('supply a new output and 2..300 seconds per profile, positive seed')
    if (args.output.parent / 'reports.zip').exists():
        p.error('archived run directory, choose a new output directory')
    if args.only=='xray':
        args.group='legacy'
    # Old reports remain replayable. New Rogue projects always use the
    # verified Go image, one TCP architecture and a separate UDP connection.
    if args.group == 'ab' and not args.only:
        args.only = 'rogue_split'
    if args.only == 'rogue' or (not args.only and 'rogue' in GROUPS[args.group]):
        p.error('use --group ab --only rogue_split or cycle.py full')
    if args.only == 'rogue_split':
        args.http2, args.flow_read = 'flows', 16384
    altered = args.lab_udp_pad or args.lab_udp_resume
    if args.scenario:
        if (args.only!='rogue_split' or args.network!='clean' or args.seconds!=2 or args.https_mtu or
                args.duplex or args.activity or altered or args.udp_probes!='fixed'):
            p.error('--scenario requires clean rogue_split, two seconds and no other workload or overlay')
        args.observe=True
    if altered and args.only != 'rogue_split':
        p.error('UDP experiments require the isolated rogue_split benchmark')
    if args.udp_probes != 'fixed' and (not args.observe or args.activity or args.only != 'rogue_split'):
        p.error('--udp-probes varied requires a short rogue_split observation')
    if args.activity:
        if (args.group!='ab' or args.http2!='flows' or args.network!='clean'
                or args.https_mtu or args.duplex or args.seconds!=2):
            p.error('--activity requires ab, clean, HTTP/2 flows, 2 seconds and no other workload')
        args.observe=True
    if args.only and args.only not in GROUPS[args.group]:
        p.error('--only transport is outside the selected group')
    if args.https_mtu and (not args.observe or args.group!='ab' or args.network!='clean' or args.only!='rogue_split'):
        p.error('--https-mtu requires --group ab --network clean --observe')
    if args.matched_https and not args.https_mtu:
        p.error('--matched-https requires --https-mtu')
    local_docker()
    images = {k:cmd(['docker','image','inspect','--format','{{.Id}}',getattr(args,k)])
              for k in ('gateway','pki','awg','xray')}
    native = gateway_image.identify(cmd,images['gateway'])
    if args.queue_mode and not native:
        p.error('--queue-mode requires a verified Go gateway')
    if args.http2 and (not native or args.group not in ('ab','full')):
        p.error('--http2 requires a verified Go gateway and a group with Rogue')
    paths = [Path(__file__), HERE/'workload.py', HERE/'link.py', HERE/'segmentation.py', CORE/'protocol.go', BENCH/'tun_bench_linux_test.go',
             BENCH/'gateway_linux_test.go',ROOT/'server/gateway.py',ROOT/'lab/xray_tun_poc/run.py',
             ROOT/'lab/vps_server/fixture.py', ROOT/'lab/packet_dataset/offload_control.py',
             ROOT/'lab/packet_capture.py', ROOT/'lab/vps_server/run.py', ROOT/'server/compose.yaml',
             ROOT/'lab/vps_server/desktop_fixture.py', CORE/'profile.go', ROOT/'lab/awg_lab/keys.py']
    paths.extend([HERE/'target.py', ROOT/'lab/xray_compare/profiles.py'])
    paths.append(CORE/'split.go')
    paths.extend([BENCH/'stream_linux_test.go', CORE/'flow.go', CORE/'flow_tcp.go', CORE/'netstack.go', CORE/'flow_test.go'])
    if args.observe:
        paths.extend([HERE/'signatures.py', ROOT/'lab/aligned/observer.py', ROOT/'lab/aligned/capture.py',
                      ROOT/'lab/traffic_detection/endpoints.py', ROOT/'lab/traffic_detection/prefixes.py',
                      ROOT/'lab/traffic_detection/runtime.py',
                      ROOT/'lab/traffic_detection/classify.py', ROOT/'lab/traffic_detection/references.json'])
    if args.https_mtu:
        paths.extend([HERE/'https_control.py',HERE/'web_fixture.py',HERE/'httpsprobe/main.go'])
    if args.matched_https:
        paths.append(HERE/'httpsprobe/matched/main.go')
    if altered:
        import udp_overlay
        paths.extend([HERE/'udp_overlay.py',HERE/'resume_overlay.py' if args.lab_udp_resume else udp_overlay.CODEC])
    if args.activity:
        paths.append(HERE/'activity.py')
    if args.scenario:
        paths.extend([HERE/'scenarios.py',HERE/'httpsprobe/scenario/main.go'])
    report = {'schema':'rogue-tun-comparison-v2','status':'incomplete','images':images,
              'seed':args.seed,'seconds':args.seconds,'duplex':args.duplex,'http2':args.http2,
              'shape_before':args.shape_before,'activity':args.activity,'flow_read':args.flow_read,'projects':[],
              'group':args.group,'network_profile':args.network,'observe':args.observe,
              'only':args.only,'plan':plan(args.seed,args.only,args.group,args.network),
              'docker':cmd(['docker','info','--format','{{.ServerVersion}} {{.KernelVersion}} {{.Architecture}}']),
              'sources':{f.relative_to(ROOT).as_posix():sha(f) for f in paths}}
    if native:
        report['go_gateway'] = dict(native,mode=args.queue_mode or 'adaptive')
        report['sources'].update(native['sources'])
        report['sources']['lab/gateway_image.py'] = sha(ROOT/'lab/gateway_image.py')
    if args.observe:
        report['endpoint_rules']='v2'
    if args.udp_probes != 'fixed':
        report['udp_probes'] = args.udp_probes
    args.output.open('x').close()
    def save():
        tmp = args.output.with_suffix('.'+secrets.token_hex(5)+'.tmp')
        tmp.write_text(json.dumps(report,indent=2)+'\n')
        os.replace(tmp,args.output)
    try:
        with tempfile.TemporaryDirectory(prefix='rogue-tun-perf-') as tmp:
            root = Path(tmp)
            arch = cmd(['docker','image','inspect','--format','{{.Architecture}}',images['gateway']])
            env = dict(os.environ,GOOS='linux',GOARCH=arch,CGO_ENABLED='0',GOWORK='off')
            overlay = [udp_overlay.build(cmd,root,CORE,env,report,args.lab_udp_resume)] if altered else []
            cmd(['go','test','-c',*overlay,'-mod=readonly','-trimpath','-buildvcs=false','-o',str(root/'bench'),'.'],
                cwd=BENCH,env=env,timeout=120)
            report['go'] = cmd(['go','version'],cwd=BENCH,env=env)
            report['binary_sha256'] = sha(root/'bench')
            if args.scenario:
                cmd(['go','build','-trimpath','-buildvcs=false','-o',str(root/'scenario'),
                     str(HERE/'httpsprobe/scenario/main.go')],env=env,cwd=BENCH,timeout=180)
                report.update(scenario=args.scenario,scenario_binary=sha(root/'scenario'))
            if args.https_mtu:
                cmd(['go','build','-trimpath','-buildvcs=false','-o',str(root/'webprobe'),
                     str(HERE/'httpsprobe/main.go')],env=env,timeout=180)
                report.update(https_mtu=args.https_mtu,webprobe_sha256=sha(root/'webprobe'))
                report['webprobe_compiler'] = cmd(['go','version'],env=env)
            if args.matched_https:
                cmd(['go','build','-trimpath','-buildvcs=false','-o',str(root/'matched'),
                     str(HERE/'httpsprobe/matched/main.go')],env=env,cwd=BENCH,timeout=180)
                report['matched_https'] = dict(parallel='primed',compiler=cmd(['go','version'],env=env,cwd=BENCH),
                                               binary=sha(root/'matched'))
            with credentials(root,ROOT/'server/provision.py',images['pki'],cmd) as (deploy,peer,_):
                if args.https_mtu or args.scenario:
                    report['certificate_sha256'] = sha(deploy/'runtime/server.crt')
                for name, order in report['plan']:
                    work = root/(name+'-'+order[0])
                    work.mkdir()
                    project(name,order,root,work,deploy,peer,report,save)
        validate(report)
        report['status'] = 'pass'
    finally:
        save()


if __name__=='__main__':
    main()
