"""Exercise real TCP tuples, FIN, resets, admission and DNS on an internal bridge."""
import argparse
import io
import json
import os
import re
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading


def serve(trap):
    from fixture import exact

    def handle(conn, peer):
        with conn:
            if trap:
                print('forbidden TCP', flush=True)
                return
            conn.settimeout(15)
            ip, port = conn.getsockname()
            if peer[0] != '93.184.216.194':
                raise ValueError('unexpected egress')
            if port == 53:
                query = exact(conn, 30)
                if conn.recv(1) or query[14:] != b'\x05rogue\x04test\0\0\1\0\1':
                    raise ValueError('expected DNS query followed by FIN')
                answer = query[2:4] + bytes.fromhex('81800001000100000000') + query[14:]
                answer += bytes.fromhex('c00c000100010000001e0004') + socket.inet_aton('93.184.216.202')
                conn.sendall(struct.pack('!H', len(answer)) + answer)
                return
            try:
                while op := conn.recv(1):
                    if op == b'R':
                        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                        return
                    if op == b'F':
                        conn.sendall(b'FIN')
                        conn.shutdown(socket.SHUT_WR)
                        if exact(conn, 9) == b'after-fin':
                            print('verified after FIN', flush=True)
                        return
                    if op != b'E':
                        raise ValueError('invalid echo')
                    conn.sendall(socket.inet_aton(ip) + struct.pack('!H', port) + exact(conn, 32))
            except ConnectionResetError:
                print('client reset', flush=True)

    def listener(port):
        with socket.socket() as sock:
            sock.bind(('', port))
            sock.listen(160)
            while True:
                conn, peer = sock.accept()
                threading.Thread(target=handle, args=(conn, peer), daemon=True).start()

    for port in (11000, 11001, 53):
        threading.Thread(target=listener, args=(port,), daemon=True).start()
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind(('', 12000))
        print('ready', flush=True)
        while True:
            data, peer = sock.recvfrom(2048)
            if trap:
                print('forbidden UDP', flush=True)
            sock.sendto(socket.inet_aton(peer[0]) + data, peer)


def probe():
    from fixture import CLIENT, ip, test_tun
    if subprocess.check_output(['ip', '-4', 'route', 'show', 'default']).strip():
        raise RuntimeError('unexpected default route')
    with test_tun('93.184.216.202', '93.184.216.203') as fd:
        if fd != 3:
            raise RuntimeError('unexpected TUN descriptor')
        ip('route', 'add', '93.184.216.201/32', 'dev', 'vpntest0', 'src', CLIENT)
        subprocess.run(['/bench', '-test.run=^TestStreamLoop$', '-test.v', '-test.timeout=55s'],
                       env=dict(os.environ, ROGUE_LOOP_TUN='1'), pass_fds=(fd,), check=True)


def checked_gateway_events(raw):
    # Validate inside the lab before any gateway records go into evidence.
    if re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|rogue-server|rogue\.test|wrong\.invalid|'
                 r'Authorization|Bearer |PRIVATE KEY|BEGIN CERTIFICATE|peer\.key|/etc/rogue/', raw, re.I):
        raise ValueError('private data in gateway journal')
    events = [json.loads(line) for line in raw.splitlines()]
    for event in events:
        if (event.get('v') != 1 or event.get('component') != 'gateway' or not event.get('event')
                or event.get('level') not in ('INFO', 'WARN', 'ERROR') or event.get('lost')
                or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', event.get('ts', ''))):
            raise ValueError('invalid or lost gateway events')
    return events


def verify_storage(compose, project, report):
    from run import cmd, vps

    directory = '/var/log/rogue'
    path = directory + '/gateway.jsonl'
    gateway = [*compose, 'exec', '-T', 'gateway']

    def container():
        cid = cmd([*compose, 'ps', '-q', 'gateway'])
        vps.wait_for(lambda: cmd(['docker', 'inspect', '--format', '{{.State.Health.Status}}', cid]) == 'healthy',
                     seconds=45)
        data = json.loads(cmd(['docker', 'inspect', cid]))[0]
        mount, = (m for m in data['Mounts'] if m['Destination'] == directory)
        if (not data['HostConfig']['ReadonlyRootfs'] or mount['Type'] != 'volume'
                or not mount['RW'] or mount['Name'] != project + '_gateway-logs'):
            raise ValueError('unexpected journal mount')
        if cmd([*gateway, 'stat', '-c', '%a:%u', directory, path]).splitlines() != ['700:0', '600:0']:
            raise ValueError('unexpected journal ownership or permissions')
        return cid

    def read():
        return subprocess.check_output([*gateway, 'cat', path], timeout=20)

    cid = container()
    previous = read()
    checks = []
    for name, action in [
            ('restart', ['restart', 'gateway']),
            ('recreate', ['up', '-d', '--no-build', '--pull', 'never', '--force-recreate', '--no-deps', 'gateway']),
            ('down_up', ['up', '-d', '--no-build', '--pull', 'never', 'gateway'])]:
        if name == 'down_up':
            cmd([*compose, 'down'], timeout=90)
        cmd([*compose, *action], timeout=90)
        vps.wait_for(lambda: bool(cmd([*compose, 'ps', '-q', '--status', 'running', 'gateway'])))
        current = container()
        if (cid == current) != (name == 'restart'):
            raise ValueError('unexpected container identity after ' + name)
        vps.wait_for(lambda: read().count(b'"event":"server_started"') >= len(checks)+2)
        data = read()
        events = checked_gateway_events(data.decode())
        if (not data.startswith(previous) or [e['event'] for e in events[-2:]] != ['server_stopped', 'server_started']
                or events[-1]['build_sha256'] != report['server']):
            raise ValueError('journal changed or missing shutdown events after ' + name)
        checks.append(dict(operation=name, retained_bytes=len(previous), events=len(events), healthy=True))
        cid, previous = current, data

    # Seed one archive, a decoy and a symlink in this disposable volume.
    cmd([*gateway, 'cp', path, directory+'/gateway.1.jsonl'])
    cmd([*gateway, 'touch', directory+'/unrelated.jsonl'])
    cmd([*gateway, 'ln', '-s', 'unrelated.jsonl', directory+'/gateway.2.jsonl'])
    raw = subprocess.check_output([*gateway, 'export-logs'], timeout=30)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        if archive.getnames() != ['gateway.1.jsonl', 'gateway.jsonl']:
            raise ValueError('unexpected export contents')
        for item in archive.getmembers():
            if not item.isfile() or item.mode != 0o600 or archive.extractfile(item).read() != previous:
                raise ValueError('export did not preserve private journal contents')
        report['storage'] = dict(checks=checks, directory_mode='0700', file_mode='0600',
                                 export=archive.getnames(), read_only_root=True)


def run(args, root, report):
    from run import BENCH, ROOT, cmd, credentials, ensure_project_unused, gateway_image, local_docker, sha, vps
    local_docker()
    project = 'rogue-flows-'+secrets.token_hex(6)
    ensure_project_unused(project)
    image = cmd(['docker', 'image', 'inspect', '--format', '{{.Id}}', args.gateway])
    env = dict(os.environ, GOOS='linux', GOARCH='amd64', CGO_ENABLED='0', GOWORK='off')
    probe_image = image
    if args.vps_probe_image:
        probe_image = cmd(['docker', 'image', 'inspect', '--format', '{{.Id}}', args.vps_probe_image])
        binary = root/'expected-gateway'
        cmd(['go', 'build', '-trimpath', '-mod=readonly', '-buildvcs=false', '-o', str(binary), '.'],
            env=env, cwd=ROOT/'server/go', timeout=180)
        native = {'binary': sha(binary)}
        report['vps_image'] = image
    else:
        native = gateway_image.identify(cmd, image)
    if not native:
        raise ValueError('expected a verified Go gateway')
    exe = root/'bench'
    cmd(['go', 'test', '-c', '-trimpath', '-mod=readonly', '-buildvcs=false', '-o', str(exe), '.'],
        env=env, cwd=BENCH, timeout=180)
    report.update(project=project, server=native['binary'], client=sha(exe), fixture=sha(Path(__file__)))
    with credentials(root, ROOT/'server/provision.py', 'rogue-win-pki:c64665a', cmd) as (deploy, peer, _):
        doc, addr = vps.topology(image, probe_image, deploy, peer, vps.PUBLIC_FIXTURE,
                                 journal_project=project if args.vps_probe_image else None)
        (peer/'traffic.json').write_text(json.dumps(dict(endpoint=addr['gateway'], server_name='rogue-server',
            test_subnet=addr['resource']+'/32', dns=addr['resource'], ca='ca.crt', key='peer.key', certificate='peer.crt')))
        services = doc['services']
        services['second'] = dict(services['resource'], networks={'underlay': {'ipv4_address':'93.184.216.201'}})
        for name in ('resource', 'second', 'trap', 'probe'):
            node = services[name]
            node['volumes'] = [*node['volumes'], str(Path(__file__).resolve())+':/flows.py:ro']
            if name != 'probe':
                node.update(command=['/flows.py', name], cap_add=['NET_BIND_SERVICE'])
        services['probe']['volumes'].append(str(exe)+':/bench:ro')
        file = root/'compose.json'
        file.write_text(json.dumps(doc))
        compose = ['docker', 'compose', '-p', project, '-f', str(file)]

        def logs(role):
            return cmd([*compose, 'logs', '--no-log-prefix', role])

        try:
            cmd([*compose, 'up', '-d', '--pull', 'never', '--no-build'], timeout=90)
            network = cmd(['docker', 'network', 'ls', '-q', '--filter', 'label=com.docker.compose.project='+project])
            if cmd(['docker','network','inspect','--format','{{.Internal}}',network]) != 'true':
                raise RuntimeError('unexpected external network')
            gateway_image.verify(lambda *argv: cmd([*compose,'exec','-T','gateway',*argv]), native, None)
            vps.wait_for(lambda: 'listening http2 flows' in logs('gateway'))
            for name in ('resource','second','trap'):
                vps.wait_for(lambda: 'ready' in logs(name))
            result = cmd([*compose, 'exec', '-T', 'probe', 'python3', '/flows.py', 'probe'], timeout=65)
            print(result)
            report.update(test=result, gateway=logs('gateway'), trap=logs('trap'),
                          first=logs('resource'), second=logs('second'))
            if ('--- PASS: TestStreamLoop' not in result or 'paired' not in report['gateway']
                    or 'verified after FIN' not in report['first'] or 'client reset' not in report['second']
                    or report['trap'].strip() != 'ready'):
                raise ValueError('missing flow evidence or forbidden contact')

            def journal():
                return cmd([*compose, 'exec', '-T', 'gateway', 'cat', '/var/log/rogue/gateway.jsonl'])

            vps.wait_for(lambda: '"event":"session_ended"' in journal())
            events = checked_gateway_events(journal())
            if [e['event'] for e in events if e['level']=='INFO'] != [
                    'server_started', 'session_started', 'udp_connected', 'session_ended']:
                raise ValueError('unexpected INFO traffic during short session')
            start, = (e for e in events if e['event'] == 'server_started')
            session, = (e for e in events if e['event'] == 'session_started')
            udp, = (e for e in events if e['event'] == 'udp_connected')
            end, = (e for e in events if e['event'] == 'session_ended')
            totals = end['totals']
            if (start['build_sha256'] != native['binary'] or not session['session_id']
                    or session['session_id'] != udp['session_id'] or session['session_id'] != end['session_id']
                    or start['flow_limit'] != 256 or start['request_limit'] != start['flow_limit'] + 2
                    or totals['tcp_peak'] != start['flow_limit'] or totals['parallel_streams'] < start['flow_limit'] - 1
                    or not totals['received_bytes'] or not totals['sent_bytes']
                    or end['stats']['interval_ms'] != end['duration_ms']
                    or end['stats']['process_peak_rss_kib'] < end['stats']['rss_kib']
                    or any(not end['stats'][lane]['samples'] for lane in ('main', 'parallel', 'udp'))):
                raise ValueError('incomplete gateway session statistics')
            report['gateway_events'] = events
            if args.vps_probe_image:
                verify_storage(compose, project, report)
        finally:
            cleanup = ['--volumes'] if args.vps_probe_image else []
            cmd([*compose, 'down', '--timeout', '5', *cleanup], timeout=90)
            for kind in ('container','network','volume'):
                if cmd(['docker', kind, 'ls', '-aq' if kind=='container' else '-q',
                        '--filter','label=com.docker.compose.project='+project]):
                    raise RuntimeError('retained '+kind)
            report['cleanup'] = True


if __name__ == '__main__':
    if sys.argv[1:] in (['resource'], ['second'], ['trap']):
        serve(sys.argv[1] == 'trap')
    elif sys.argv[1:] == ['probe']:
        probe()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--gateway', required=True)
        parser.add_argument('--vps-probe-image', help='test the VPS image and volume using this separate Python fixture')
        parser.add_argument('--output', required=True, type=Path)
        args = parser.parse_args()
        report = {'status':'incomplete'}
        with args.output.open('x', encoding='utf-8') as out:
            try:
                with tempfile.TemporaryDirectory(prefix='rogue-flows-') as tmp:
                    run(args, Path(tmp), report)
                report['status'] = 'pass'
            finally:
                json.dump(report, out, indent=2)
                out.write('\n')
