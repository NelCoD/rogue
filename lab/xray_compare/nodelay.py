"""Controlled 2x2 experiment on the two TLS sockets of the lab SOCKS path."""
import gzip
import hashlib
import json
from pathlib import Path
import random
import time

from aligned import capture
from xray_compare import profiles


# Installed only as the command of the two disposable diagnostic containers.
# Apply the option after the handshake, before forwarding application data.
# SIOCOUTQNSD counts bytes not yet sent, unlike the full retransmit queue.
TRACE = r'''import fcntl, json, lab, socket, ssl, struct, sys, time
role, settings, tickets = sys.argv[1:4]
if role == 'exit' and tickets == 'off':
    make_context = lab.server_context
    def without_tickets(*args, **kwargs):
        ctx = make_context(*args, **kwargs)
        ctx.num_tickets = 0
        return ctx
    lab.server_context = without_tickets
choices = iter(enumerate(settings))
original = lab.pump
def sample(s):
    tcp = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 32)
    unsent = struct.unpack('I', fcntl.ioctl(s, 0x894B, bytes(4)))[0]
    return dict(unsent=unsent, unacked=struct.unpack_from('I',tcp,24)[0])
def instrument(a,b,*args,**kwargs):
    s = b if role == 'client' else a
    assert isinstance(s, ssl.SSLSocket)
    index, enabled = next(choices)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, int(enabled))
    send = s.sendall
    def first(data):
        s.sendall = send
        before = sample(s)
        start = time.monotonic_ns()
        send(data)
        end = time.monotonic_ns()
        after = sample(s)
        print(json.dumps(dict(index=index,role=role,before=before,after=after,
              enabled=s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY),
              tickets=s.context.num_tickets if role == 'exit' else None,
              start_ns=start,end_ns=end,size=len(data))),flush=True)
    s.sendall = first
    return original(a,b,*args,**kwargs)
lab.pump = instrument
lab.main()'''


def plan(seed, n):
    rng = random.Random(seed)
    cases = [(load, i+1) for i in range(n) for load in ('sequential', 'long')]
    rng.shuffle(cases)
    rows = []
    for load, repetition in cases:
        variants = [(0,0), (0,1), (1,0), (1,1)]
        rng.shuffle(variants)
        rows.extend(dict(load=load, repetition=repetition, client=c, exit=e) for c,e in variants)
    return rows


def command(role, cases, no_tickets=False):
    return json.dumps(['python', '-u', '-c', TRACE, role, ''.join(str(c[role]) for c in cases),
                       'off' if no_tickets else 'default'])


def verify_traces(rows, role, records):
    if len(records) != len(rows):
        raise RuntimeError('missing first-write observations')
    for i, (row, trace) in enumerate(zip(rows, records, strict=True)):
        if (trace['index'] != i or trace['role'] != role or trace['enabled'] != row[role]
                or not row['start_ns'] <= trace['start_ns'] <= trace['end_ns'] <= row['end_ns']):
            raise RuntimeError('unexpected first-write setting or clock')
        row.setdefault('writes', {})[role] = trace


def measure(execute, compose, base, env, report, save, probe, output, cases):
    report.update(schema='rogue-nodelay-ab-v1', plan=cases, groups=['rogue'],
                  loads=['sequential','long'], measurement_mode='first_tls_write_2x2',
                  diagnostic_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    archive = output.with_suffix('.packets.json.gz')
    if archive.exists():
        raise ValueError('capture already exists')
    (base/'state/client/config.json').write_text(json.dumps({'transport':'baseline'}))
    prefix = report['prefix']
    sensor = capture.start(execute, compose, base, env, report['project'],
                           report['lab_image_id'], 'exit', prefix+'.144.3', prefix+'.144.2', 10000, 'tcp')
    rows = report['sessions']
    try:
        for case in cases:
            row = json.loads(execute(compose+['exec','-T','app','python','-c',probe,'matrix',
                                             case['load'],'3'],cwd=base,env=env,timeout=35))
            if row['load'] != case['load'] or not profiles.verified(row):
                raise RuntimeError('failed SOCKS workload')
            row.pop('_port',None)
            rows.append(dict(row, **{k:v for k,v in case.items() if k != 'load'}))
            save()
        time.sleep(.4)
    finally:
        data = capture.stop(execute, sensor)
    for role in ('client', 'exit'):
        cid = execute(compose+['ps','-q',role],cwd=base,env=env)
        traces = [json.loads(line) for line in execute(['docker','logs',cid]).splitlines()
                  if line.startswith('{')]
        verify_traces(rows,role,traces)
    tickets = {row['writes']['exit']['tickets'] for row in rows}
    if len(tickets) != 1 or (0 in tickets) != report['no_tickets']:
        raise RuntimeError('unexpected TLS ticket configuration')
    report['num_tickets'] = tickets.pop()
    packed = gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0)
    with archive.open('xb') as stream:
        stream.write(packed)
    report['capture'] = {'file':archive.name,'sha256':hashlib.sha256(packed).hexdigest(),
                         'scope':'relay to exit, both directions'}
    save()
    profiles.attach_flows(rows,data)
    save()
