"""Exercise the two measured NAT client relays against one shipped VPS image."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import sys
import tempfile
import threading

IMAGE = 'sha256:1cfb4f23f3ff664bf7bae3ce92509e4420bd6b28b78f3ad483962669506846fb'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe(arm, target, trap):
    import fixture
    # Both versions use the identical TUN support module and nftables helpers.
    sys.path[:0] = ['/' + arm, '/shared']
    import peer
    # The disposable VPS topology routes from its enrolled TUN address to the
    # echo service. Keep the actual peer validation/pumping code in both arms.
    peer.APP, peer.RESOURCE = fixture.CLIENT, target
    result = {'peer_sha256': digest(Path(peer.__file__)), 'phases': {}}
    ctx = peer.base.context('client')
    with socket.create_connection((os.environ['SERVER'], 4433), timeout=5) as raw:
        result['tcp_nodelay'] = peer.configure_transport(raw)
        with ctx.wrap_socket(raw, server_hostname='rogue-server') as tls, fixture.test_tun(target, trap) as fd:
            if peer.base.read_exact(tls, len(fixture.READY)) != fixture.READY or tls.version() != 'TLSv1.3':
                raise RuntimeError('unsuccessful authenticated readiness')
            result.update(tls=tls.version(), session_reused=tls.session_reused,
                          server_der_sha256=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest())
            tls.settimeout(None)
            sendall = tls.sendall
            write_count = 0

            def counted(data):
                nonlocal write_count
                sendall(data)
                write_count += 1

            tls.sendall = counted
            relay = threading.Thread(target=peer.relay, args=(fd, tls, 'client'))
            relay.start()
            try:
                for phase in ('fresh', 'warm'):
                    results = queue.Queue()
                    fixture.workload(target, trap, results, denied_only=False, traffic_only=True)
                    row = results.get_nowait()
                    if isinstance(row, Exception):
                        raise row
                    result['phases'][phase] = row
            finally:
                try:
                    tls.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                relay.join(5)
                if relay.is_alive():
                    raise RuntimeError('peer failed to terminate')
            result['client_tls_writes'] = write_count
    return result


def run(network, report):
    import run as vps
    lab = vps.HERE.parent
    archived = lab.parent / 'research/rogue-baseline-20261115/source/lab/nat_poc/peer.py'
    current = lab / 'nat_poc/peer.py'
    config = vps.SERVER_DIR / 'record-padding.cnf'
    vps.local_docker()
    image = vps.command(['docker', 'image', 'inspect', '--format', '{{.Id}}', IMAGE])
    if image != IMAGE:
        raise ValueError('incorrect VPS image')
    project = 'rogue-compat-' + secrets.token_hex(6)
    vps.ensure_project_unused(project)
    with tempfile.TemporaryDirectory(prefix='rogue-client-compat-') as tmp:
        root = Path(tmp)
        identity, saved = vps.identities(root)
        spec, addr = vps.topology(image, image, identity, saved, network)
        client = spec['services']['probe']
        client['environment'].update(GATEWAY_PREFIX='10.251', OPENSSL_CONF='/compat-openssl.cnf')
        mounts = {Path(__file__).resolve(): '/compat.py', archived: '/before/peer.py', current: '/after/peer.py',
                  lab / 'tun_poc/peer.py': '/work/tun/peer.py', lab / 'nat_poc/nft_kernel.py': '/shared/nft_kernel.py',
                  config: '/compat-openssl.cnf', saved / 'peer.crt': '/certs/client.crt',
                  saved / 'peer.key': '/certs/client.key', saved / 'ca.crt': '/certs/ca.crt'}
        client['volumes'].extend(f'{source}:{destination}:ro' for source, destination in mounts.items())
        compose_file = root / 'compose.json'
        compose_file.write_text(json.dumps(spec))
        compose = ['docker', 'compose', '-p', project, '-f', str(compose_file)]
        report.update(image=image, padding_sha256=digest(config), driver_sha256=digest(Path(__file__)),
                      peer_certificate_sha256=digest(saved / 'peer.crt'), sessions={})

        def logs(role):
            return vps.command([*compose, 'logs', '--no-log-prefix', '--no-color', role]).splitlines()

        try:
            vps.command([*compose, 'up', '--no-build', '--pull', 'never', '-d', 'gateway', 'probe', 'resource'], timeout=90)
            vps.wait_for(lambda: 'listening' in logs('gateway') and 'echo listening' in logs('resource'))
            for index, (arm, source) in enumerate((('before', archived), ('after', current)), 1):
                output = vps.command([*compose, 'exec', '-T', 'probe', 'python3', '/compat.py', 'probe', arm,
                                      addr['resource'], addr['trap']], timeout=90)
                stopped, result = [json.loads(line) for line in output.splitlines() if line.startswith('{')]
                counters = stopped['counters']
                if (stopped['event'] != 'relay_stopped' or stopped['role'] != 'client'
                        or result['peer_sha256'] != digest(source) or not counters['received']
                        or not 0 < result['client_tls_writes'] <= counters['sent']):
                    raise RuntimeError('inconsistent peer origin or relay counters')
                writes = counters['sent'] if arm == 'before' else counters['tls_writes']
                if writes != result['client_tls_writes']:
                    raise RuntimeError('independent TLS write count mismatch')
                result['relay_counters'] = counters
                report['sessions'][arm] = result
                vps.wait_for(lambda: logs('gateway').count('disconnected') == index)
            before, after = report['sessions']['before'], report['sessions']['after']
            if (before['phases'] != after['phases'] or before['server_der_sha256'] != after['server_der_sha256']
                    or before['session_reused'] or after['session_reused']
                    or logs('gateway').count('authenticated') != 2):
                raise RuntimeError('client workloads or authenticated connections differed')
        finally:
            vps.command([*compose, 'down', '--remove-orphans', '--timeout', '2'], timeout=45)
            for kind in ('container', 'volume', 'network'):
                if vps.command(['docker', kind, 'ls', '-aq' if kind == 'container' else '-q', '--filter',
                                'label=com.docker.compose.project=' + project]):
                    raise RuntimeError('project retained ' + kind)
            report['cleanup_ok'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--subnet', default='10.230.248.0/24')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    network = ipaddress.IPv4Network(args.subnet)
    private = map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
    if network.prefixlen != 24 or not any(network.subnet_of(n) for n in private) or network.overlaps(
            ipaddress.IPv4Network('10.253.240.0/30')):
        parser.error('choose an available RFC1918 /24 outside the tunnel prefix')
    report = {'status': 'incomplete', 'subnet': str(network), 'cleanup_ok': False}
    with args.output.open('x') as out:
        try:
            run(network, report)
            report['status'] = 'pass'
        finally:
            json.dump(report, out, indent=2)
            out.write('\n')


if __name__ == '__main__':
    if sys.argv[1:2] == ['probe']:
        print(json.dumps(probe(*sys.argv[2:])))
    else:
        main()
