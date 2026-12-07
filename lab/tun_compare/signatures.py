"""Short TCP-first / UDP-second observation on the same isolated TUN path."""
import base64
import gzip
import hashlib
import json
import os
import secrets
import socket

from workload import CLIENT, LEFT, SERVER, RESOURCE, TCP, block, exact, SIZE, VARIED_PROBES


def short_download():
    # A fresh application socket. Limit the advertised receive window so the
    # sender cannot fill the metadata collector with speculative TCP data.
    with socket.socket() as conn:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        conn.settimeout(8)
        conn.connect((RESOURCE, TCP))
        nonce = secrets.token_bytes(16)
        conn.sendall(nonce)
        if exact(conn, 20) != socket.inet_aton(SERVER) + nonce:
            raise ValueError('unexpected TCP exit')
        body = hashlib.shake_256(nonce).digest(SIZE-8)
        for i in range(4):
            if exact(conn, SIZE) != block(body, i):
                raise ValueError('incorrect block')
    return 4 * SIZE


def inspect(data, project, name):
    from traffic_detection import prefixes, runtime
    if (not data['run_id'].startswith(project + '-aligned-')
            or data['quality'] != 'no_known_capture_loss' or data['kernel']['drops'] != 0
            or not data['drain_complete'] or data['unparseable'] or data['excluded_by_limits']
            or len(data['checkpoints']) != 1 or not data['checkpoints'][0]['drain_complete']):
        raise ValueError('incomplete observation')
    original = data['vpn_detection']
    if runtime.annotate(data)['vpn_detection'] != original:
        raise ValueError('detector verdict drift')
    before_udp = data['checkpoints'][0]['time_ns'] - data['capture_origin_ns']
    starts = prefixes.starts(data)
    rows = []
    for flow in original['flows']:
        fid = flow['flow_id']
        packets = [p for p in data['packets'] if p['flow_id'] == fid]
        if not packets or len({p['direction'] for p in packets}) != 2:
            raise ValueError('missing bidirectional evidence')
        if name != 'awg':
            flags = packets[0]['tcp_flags']
            if not flags['syn'] or flags['ack'] or packets[0]['direction'] != 'client_to_server':
                raise ValueError('capture started too late')
        rows.append({'flow': fid, 'phase': 'tcp' if packets[0]['capture_elapsed_ns'] < before_udp else 'udp',
                     'prefix': list(starts[fid]) if starts[fid] is not None else None,
                     'packets': len(packets), 'verdict': flow['verdict'], 'reason': flow['reason']})
    if name=='scenario' and rows:
        return [dict(r,phase='before_app' if r['phase']=='tcp' else 'during_app') for r in rows]
    if not rows or rows[0]['phase'] != 'tcp':
        raise ValueError('no initial traffic')
    if name in ('rogue', 'rogue_split'):
        expected = ['tcp', 'udp'] if name == 'rogue_split' else ['tcp']
        if [r['phase'] for r in rows] != expected:
            raise ValueError('unexpected number or timing of Rogue connections')
    return rows


def verify(observation, project, name, probes='fixed'):
    if (probes not in ('fixed','varied') or
            observation.get('udp_sizes') != (list(VARIED_PROBES) if probes=='varied' else None)):
        raise ValueError('unexpected UDP observation workload')
    archive = base64.b64decode(observation['metadata_gzip_base64'], validate=True)
    if (hashlib.sha256(archive).hexdigest() != observation['sha256']
            or observation['verified_bytes'] != 4 * SIZE or observation['udp_replies'] != 7):
        raise ValueError('invalid observation workload or hash')
    if inspect(json.loads(gzip.decompress(archive)), project, name) != observation['flows']:
        raise ValueError('flow evidence changed')


def observe(cmd, compose, work, project, image, name, start_client, app, probes='fixed'):
    from aligned import capture
    port, protocol = (51820, 'udp') if name == 'awg' else (4433, 'tcp')
    sensor = capture.start(cmd, compose, work, os.environ, project, image, 'router', LEFT, CLIENT, port, protocol)
    try:
        start_client()
        count = int(cmd([*compose, 'exec', '-T', '--user', '65534:65534', 'client',
                         'python3', '/work/tun_compare/signatures.py'], timeout=20))
        capture.checkpoint(cmd, sensor, 1)
        replies = sum(t is not None for t in app('varied' if probes=='varied' else 'warm'))
    finally:
        data = capture.stop(cmd, sensor)
    archive = gzip.compress(json.dumps(data, separators=(',', ':')).encode(), mtime=0)
    result = {'metadata_gzip_base64': base64.b64encode(archive).decode(),
              'sha256': hashlib.sha256(archive).hexdigest(), 'verified_bytes': count, 'udp_replies': replies,
              'flows': inspect(data, project, name)}
    if probes == 'varied':
        result['udp_sizes'] = list(VARIED_PROBES)
    verify(result, project, name, probes)
    return result


if __name__ == '__main__':
    print(short_download())
