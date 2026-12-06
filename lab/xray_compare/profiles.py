"""Independent, local-only VLESS branches for the paired SOCKS comparison."""
from contextlib import ExitStack
import gzip
import hashlib
import json
from pathlib import Path
import random
import re
import secrets
import time

import workload_contract as contract
from aligned import capture


# A slot reserves addresses n, n+1 and n+2 on the existing internal networks.
XRAY = {4: 'vless_tls', 8: 'vless_reality', 12: 'xhttp_tls', 16: 'xhttp_reality'}
GROUPS = {'rogue': 3, **{name: slot for slot, name in XRAY.items()}}
XHTTP = tuple(name for name in GROUPS if name.startswith('xhttp_'))
REUSE_SCHEMA = 'rogue-xray-reuse-v1'


def slots(matrix):
    return tuple(XRAY) if matrix else (4,)


def suffix(slot):
    return '' if slot == 4 else '-' + str(slot)


def keypair(execute, image):
    # Keep private material out of argv, reports and errors.
    output = execute(['docker', 'run', '--rm', '--pull', 'never', '--network', 'none',
                      '--cap-drop', 'ALL', '--read-only', image, 'x25519'])
    fields = dict(line.split(': ', 1) for line in output.splitlines() if ': ' in line)
    pair = fields.get('PrivateKey', ''), fields.get('Password (PublicKey)', '')
    if not all(re.fullmatch(r'[A-Za-z0-9_-]{43}', text) for text in pair):
        raise RuntimeError('unexpected Xray X25519 output')
    return pair


def configure(server, client, prefix, slot, execute, image, *, reuse=False):
    """Modify only the outer stream and the fixed observer address."""
    name = XRAY[slot]
    inbound = server['inbounds'][0]['streamSettings']
    outbound = client['outbounds'][0]['streamSettings']
    client['outbounds'][0]['settings']['vnext'][0]['address'] = f'{prefix}.142.{slot}'
    if name.endswith('_reality'):
        private, public = keypair(execute, image)
        short_id = secrets.token_hex(8)
        for side in (inbound, outbound):
            del side['tlsSettings']
            side['security'] = 'reality'
        # The existing HTTPS control is the only target, inside exitnet.
        inbound['realitySettings'] = {'target': prefix + '.144.4:10443',
                                       'serverNames': ['localhost'], 'privateKey': private,
                                       'shortIds': [short_id]}
        outbound['realitySettings'] = {'serverName': 'localhost', 'fingerprint': 'chrome',
                                        'password': public, 'shortId': short_id}
    if name.startswith('xhttp_'):
        for side in (inbound, outbound):
            side['network'] = 'xhttp'
            side['xhttpSettings'] = {'mode': 'stream-one', 'path': '/lab', 'host': 'localhost'}
        # The measured workload is sequential. Reuse is verified independently by TCP capture.
        outbound['xhttpSettings']['xmux'] = (
            {'maxConnections': 1, 'cMaxReuseTimes': 256, 'hMaxRequestTimes': 256, 'hMaxReusableSecs': 600}
            if reuse else {'cMaxReuseTimes': 1, 'hMaxRequestTimes': 1})
        if name == 'xhttp_tls':
            for side in (inbound, outbound):
                side['tlsSettings']['alpn'] = ['h2']


def plan(seed, per_cell):
    rng = random.Random(seed)
    result = []
    for case in contract.build_plan(seed, per_cell):
        groups = list(GROUPS)
        rng.shuffle(groups)
        result.extend(dict(case, group=group) for group in groups)
    return result


def expected_bytes(load):
    spec = contract.LOADS[load]
    n = spec['requests']
    up = sum(len(contract.REQUEST_TEMPLATE.format(path=spec['path'],
             connection='close' if i == n-1 else 'keep-alive').encode('ascii')) for i in range(n))
    return up, n * len(contract.BODIES[spec['path']])


def verified(row):
    spec = contract.LOADS[row['load']]
    return (row['outcome'] == 'success' and len(row['attempts']) == spec['requests']
            and all(a['outcome'] == 'success' for a in row['attempts'])
            and (row['useful_up'], row['useful_down']) == expected_bytes(row['load'])
            and all(isinstance(row.get(k), (int, float)) and row[k] > 0
                    for k in ('first_verified_ms', 'session_duration_ms')))


def observe(base, sessions):
    # XHTTP connections may stay open after the app has read its last byte.
    # Match by the *start* of the outer connection on the same Linux clock.
    deadline = time.monotonic() + 8
    while True:
        logs = {}
        for group, slot in GROUPS.items():
            directory = 'dpi' if group == 'rogue' else 'dpi-xray' + suffix(slot)
            path = base/'state'/directory/'events-5.jsonl'
            logs[group] = [json.loads(line) for line in path.read_text().splitlines()
                           if line.strip()] if path.exists() else []
        for row in sessions:
            events = [e for e in logs[row['group']] if e['listen_port'] == 8000
                      and row['_began'] <= e['time'] <= row['_ended']]
            row['outer_connections'] = len(events)
            row['observer'] = events[0] if len(events) == 1 else None
        if all(r['outer_connections'] for r in sessions) or time.monotonic() >= deadline:
            break
        time.sleep(.15)
    for row in sessions:
        event = row['observer'] or {}
        row['fresh_transport'] = (event.get('action') == 'pass' and event.get('sni_present') is True
                                  and event.get('first_record_bytes', 0) > 0)
        row['complete_counters'] = event.get('rules', {}).get('up_ge_4096') is not None


def attach_flows(sessions, data):
    """Join only unique new TCP flows on the app/sensor Linux monotonic clock."""
    if data['quality'] != 'no_known_capture_loss' or not data['drain_complete']:
        raise RuntimeError('incomplete matrix capture')
    origin = data['capture_origin_ns']
    packets = {flow['flow_id']: [] for flow in data['flows']}
    for packet in data['packets']:
        packets[packet['flow_id']].append(packet)
    decisions = {f['flow_id']: f['verdict'] for f in data['vpn_detection']['flows']}
    claimed = set()
    for row in sessions:
        syn = [p for p in data['packets'] if p['direction'] == 'client_to_server'
               and p['tcp_flags']['syn'] and not p['tcp_flags']['ack']
               and row['start_ns'] <= origin+p['capture_elapsed_ns'] <= row['end_ns']]
        if len(syn) != 1 or syn[0]['flow_id'] in claimed:
            raise RuntimeError('missing or ambiguous fresh TCP flow')
        fid = syn[0]['flow_id']
        flow = packets[fid]
        if flow[0] != syn[0] or not any(p['direction'] == 'server_to_client' for p in flow):
            raise RuntimeError('incomplete flow or client port reused')
        claimed.add(fid)
        row['wire'] = {'flow_id': fid, 'ip_bytes': sum(p['ip_bytes'] for p in flow),
                       'packets': len(flow), 'verdict': decisions[fid],
                       'teardown_seen': any(p['tcp_flags']['fin'] or p['tcp_flags']['rst'] for p in flow)}
    # A delayed FIN from a preflight is possible but no other new flow is allowed.
    if any(p['tcp_flags']['syn'] and not p['tcp_flags']['ack']
           and p['flow_id'] not in claimed for p in data['packets']):
        raise RuntimeError('unattributed new TCP connection')


def attach_reused(primer, rows, data):
    """One outer flow including the primer. Do not count its handshake for every row."""
    if len(data['flows']) != 1 or not rows:
        raise RuntimeError('expected one shared connection per XHTTP branch')
    attach_flows([primer], data)
    fid = primer['wire']['flow_id']
    origin = data['capture_origin_ns']
    packets = data['packets']
    if any(p['flow_id'] != fid or ((p['tcp_flags']['fin'] or p['tcp_flags']['rst'])
           and origin+p['capture_elapsed_ns'] < rows[-1]['end_ns']) for p in packets):
        raise RuntimeError('shared XHTTP flow ended early')
    previous = primer['end_ns']
    for row in rows:
        start, end = row['start_ns'], row['end_ns']
        window = [p for p in packets if start <= origin+p['capture_elapsed_ns'] <= end]
        # Require segments larger than a bare ACK on this Linux IPv4 path in both directions.
        directions = {p['direction'] for p in window if p['ip_bytes'] > 60}
        if (not previous <= start < end or directions != {'client_to_server','server_to_client'}
                or any(p['tcp_flags']['syn'] for p in window)):
            raise RuntimeError('missing bidirectional XHTTP reuse or new handshake')
        row['wire'] = {'flow_id':fid, 'window_ip_bytes':sum(p['ip_bytes'] for p in window),
                       'window_packets':len(window)}
        previous = end


def measure(execute, compose, base, env, report, save, probe, capture_output=None, *, reuse=False):
    """Time the same lab.request path, excluding writes to the client config."""
    report.update(schema='rogue-xray-matrix-v1', groups=list(GROUPS),
                  profiles_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  plan=plan(report['seed'], report['per_cell']),
                  measurement_mode='new_socks_and_outer_tcp_per_session',
                  rogue='lab SOCKS5 over mTLS 1.3, baseline, no TUN',
                  xhttp='stream-one, one use per outer connection',
                  reality='local HTTPS control on exitnet, chrome fingerprint, no Vision')
    if reuse:
        if not capture_output:
            raise ValueError('reuse requires packet evidence')
        report.update(schema=REUSE_SCHEMA, primers={}, measurement_mode='new_socks_primed_xhttp',
                      xhttp='stream-one, one shared connection per branch, 60 s relay idle timeout')
    if report['app_sha256'] != hashlib.sha256((base/'lab/lab.py').read_bytes()).hexdigest():
        raise RuntimeError('app image differs from the working tree')
    (base/'state/client/config.json').write_text(json.dumps({'transport': 'baseline'}))
    # Preflight exercised only Xray. Prime every process with the same short
    # request, then wait out the observer idle timeout before starting sensors.
    report['warmup'] = {}
    for group, slot in GROUPS.items():
        row = json.loads(execute(compose+['exec','-T','app','python','-c',probe,'matrix',
                                         'short',str(slot)], cwd=base, env=env, timeout=35))
        report['warmup'][group] = verified(row)
        if not report['warmup'][group]:
            raise RuntimeError('failed preflight request for '+group)
    save()
    clients = ['xray_client'+suffix(GROUPS[group]) for group in XHTTP]
    if reuse:
        # Close the preflight pool before the sensor starts. The recorded primer
        # below is the only request allowed to open a new XHTTP transport.
        execute(compose+['stop','-t','2',*clients],cwd=base,env=env)
    time.sleep(7)
    captures = {}
    with ExitStack() as stack:
        if capture_output:
            output = capture_output.with_suffix('.packets.json.gz')
            if output.exists():
                raise ValueError('capture file already exists')
            prefix = report['prefix']
            def finish(group, sensor):
                captures[group] = capture.stop(execute, sensor)
            for group, slot in GROUPS.items():
                service = 'dpi' if group == 'rogue' else 'dpi_xray' + suffix(slot)
                remote = 2 if group == 'rogue' else slot+1
                sensor = capture.start(execute, compose, base, env, report['project'],
                                       report['lab_image_id'], service, f'{prefix}.142.{slot}',
                                       f'{prefix}.142.{remote}', 8000, 'tcp')
                stack.callback(finish, group, sensor)
        if reuse:
            execute(compose+['start',*clients],cwd=base,env=env)
            time.sleep(1)
            for group in XHTTP:
                primer = json.loads(execute(compose+['exec','-T','app','python','-c',probe,'matrix',
                                            'short',str(GROUPS[group])],cwd=base,env=env,timeout=35))
                if not verified(primer):
                    raise RuntimeError('failed XHTTP primer')
                primer.pop('_port',None)
                report['primers'][group] = dict(primer,group=group)
            save()
        run_plan(execute, compose, base, env, report, save, probe)
        if reuse:
            execute(compose+['stop','-t','2',*clients],cwd=base,env=env)
        cold = [r for r in report['sessions'] if r['group'] not in report.get('primers',{})]
        cold.extend(report.get('primers',{}).values())
        observe(base,cold)
        save()
        if not all(r['fresh_transport'] for r in cold):
            raise RuntimeError('missing unique fresh outer connection')
        if capture_output:
            time.sleep(.4)
    if capture_output:
        payload = gzip.compress(json.dumps(captures, separators=(',', ':')).encode(), mtime=0)
        with output.open('xb') as stream:
            stream.write(payload)
        report['capture'] = {'file': output.name, 'sha256': hashlib.sha256(payload).hexdigest(),
                             'scope': 'outer IPv4 at client-facing observer, including teardown',
                             'sources': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in
                                         (capture.LAB/'packet_capture.py',capture.HERE/'observer.py',
                                          capture.LAB/'traffic_detection/classify.py')}}
        for group, data in captures.items():
            rows = [r for r in report['sessions'] if r['group'] == group]
            if reuse and group in XHTTP:
                attach_reused(report['primers'][group], rows, data)
            else:
                attach_flows(rows, data)
        save()


def run_plan(execute, compose, base, env, report, save, probe):
    save()
    for case in report['plan']:
        row = json.loads(execute(compose+['exec','-T','app','python','-c',probe,'matrix',
                                        case['load'],str(GROUPS[case['group']])],
                                 cwd=base, env=env, timeout=35))
        if row['load'] != case['load']:
            raise RuntimeError('wrong HTTP workload')
        row.pop('_port', None)
        row.update(case)
        row['verified'] = verified(row)
        if row['group'] in report.get('primers',{}):
            row.update(outer_connections=0, fresh_transport=False)
        report['sessions'].append(row)
        save()
    if not all(r['verified'] for r in report['sessions']):
        raise RuntimeError('missing verified HTTP response')
