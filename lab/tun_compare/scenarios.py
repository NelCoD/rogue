"""Verified application schedules shared by an isolated TUN and a direct mTLS service."""
import base64
from copy import deepcopy
import gzip
import hashlib
import json
import os
import random

from signatures import inspect
from workload import CLIENT, LEFT
from traffic_detection.endpoints import unpack

PROFILES = ('rpc','voice','game','browse','video','idle','sync')


def schedule(name, seed):
    """Each step specifies channel, pause after previous reply (ms), up and down bytes."""
    rng = random.Random(seed)
    if name not in PROFILES:
        raise ValueError('unknown application profile')
    events = [[0, rng.randint(5, 25), 64, 96] for _ in range(5)]
    def add(lane, pause, up, down):
        events.append([lane, pause, up, down])
    add(0, 0, 128, 24576)
    if name == 'browse':
        for _ in range(3):
            add(0, rng.randint(500,1000), 356, 8192)
            for _ in range(4):
                add(0, rng.randint(5,55), 160, rng.choice((256,2048,16384)))
    elif name == 'video':
        for _ in range(6):
            add(0, rng.randint(300,550), 64, 32768)
            add(0, 5, 64, 32768)
            add(1, 20, 56, 136)
    elif name == 'idle':
        add(1, 10, 48, 56)
        add(0, 15000, 64, 12288)
        add(1, 1000, 48, 56)
    elif name == 'sync':
        for _ in range(8):
            add(2, 10, 16384, 64)
            add(1, rng.randint(10,80), rng.randint(30,80), rng.randint(70,200))
            add(0, 10, 128, 8192)
    else:
        for i in range(12 if name=='rpc' else 48):
            if name=='rpc':
                add(1, rng.randint(15,40), 96, 100)
            elif name=='voice':
                n=rng.choice((60,80,120,160))
                add(1, rng.randint(16,24), n, n+rng.choice((-8,0,8)))
            else:
                add(1, rng.randint(10,35), rng.randint(32,80), rng.randint(145,430))
            if i%8==7:
                add(0, 0, 128, 4096)
    add(0, 15, 96, 8192)
    return events


def modes(name):
    return ('full',) if name=='browse' else ('full','resume')


def attach(doc, root, deploy, peer):
    nodes = doc['services']
    binary = str(root/'scenario')+':/scenario:ro'
    nodes['client']['volumes'].append(binary)
    for role, base, action in [('direct','server','web'), ('events','resource','resource'),
                               ('direct-client','client',None)]:
        node = deepcopy(nodes['resource'])
        del node['networks']
        node.update(network_mode='service:'+base, volumes=[binary])
        if action:
            node.update(entrypoint=['/scenario'], command=[action])
        else:
            node.update(command=['-c','import signal; signal.pause()'])
        if role!='events':
            node['volumes'].append(str(deploy/'runtime/ca.crt')+':/certs/ca.crt:ro')
            directory,who = (peer,'peer') if role=='direct-client' else (deploy/'runtime','server')
            for suffix in ('.crt','.key'):
                file=who+suffix
                node['volumes'].append(str(directory/file)+':/certs/'+file+':ro')
        nodes[role]=node


def record(cmd, compose, work, project, report, execute, mode, start_client=None):
    from aligned import capture
    steps = schedule(report['scenario'],report['seed'])
    sensor = capture.start(cmd,compose,work,os.environ,project,report['images']['gateway'],
                           'router',LEFT,CLIENT,4433,'tcp')
    try:
        if start_client:
            start_client()
        capture.checkpoint(cmd,sensor,1)
        app = json.loads(execute('client' if mode=='tun' else 'direct-client',
                                 '/scenario',mode,json.dumps(steps,separators=(',',':')),user=True,timeout=80))
    finally:
        cap = capture.stop(cmd,sensor)
    raw = gzip.compress(json.dumps(cap,separators=(',',':')).encode(),mtime=0)
    return dict(app=app,sha256=hashlib.sha256(raw).hexdigest(),
                metadata_gzip_base64=base64.b64encode(raw).decode(),flows=inspect(cap,project,'scenario'))


def verify(report, block):
    name=report['scenario']
    if (report['only']!='rogue_split' or report['http2']!='flows' or not report['observe']
            or report['duplex'] or report['activity'] or report['network_profile']!='clean'
            or report['seconds']!=2 or report.get('https_mtu') or report.get('lab_udp')
            or report.get('udp_probes') or len(report['scenario_binary'])!=64
            or len(report['certificate_sha256'])!=64 or set(block['https'])!=set(modes(name))):
        raise ValueError('unexpected scenario plan')
    steps = schedule(name,report['seed'])
    digest=hashlib.sha256(json.dumps(steps,separators=(',',':')).encode()).hexdigest()
    count=len({s[0] for s in steps})
    totals=[sum(s[k] for s in steps) for k in (2,3)]
    for mode,obs in [('tun',block['observation']),*block['https'].items()]:
        cap=unpack(obs)
        rows=inspect(cap,block['project'],'scenario')
        app=obs['app']
        times=app['completed_us']
        if (app['mode']!=mode or app['schedule']!=digest or app['channels']!=count or app['bytes']!=totals
                or len(times)!=len(steps) or len(rows)!=count or rows!=obs['flows']
                or any('tcp_payload_bytes' not in p for p in cap['packets'])
                or [r['phase'] for r in rows]!=['before_app' if mode=='tun' else 'during_app']+['during_app']*(count-1)):
            raise ValueError('inconsistent application evidence or flow chronology')
        boundary=cap['checkpoints'][0]['time_ns']-cap['capture_origin_ns']
        if not 0<=boundary<cap['capture_duration_ns'] or times[-1]*1000>cap['capture_duration_ns']-boundary:
            raise ValueError('application outside sensor window')
        for prev,now,step in zip([0]+times[:-1],times,steps,strict=True):
            if type(now) is not int or not step[1]*1000-1<=now-prev<=step[1]*1000+5000000:
                raise ValueError('unexpected application timing')
