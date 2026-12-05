"""Measure TLS record sizes at each endpoint with independent OpenSSL configurations.

Run inside the pinned Alpine image with the repository at /src and disposable
mTLS credentials under /certs/{server,client}.{crt,key} and /certs/ca.crt.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lab.tun_poc import peer
from server import gateway

CONFIG = ROOT / 'server' / 'record-padding.cnf'
CERTS = Path('/certs')
SIZES = (1, 41, 63, 64, 95, 127, 128, 129, 249, 1399)


def record_lengths(data):
    lengths = []
    pos = 0
    while pos < len(data):
        if data[pos:pos + 3] != b'\x17\x03\x03' or len(data) - pos < 5:
            raise ValueError('unexpected TLS record')
        size = int.from_bytes(data[pos + 3:pos + 5], 'big') + 5
        if pos + size > len(data):
            raise ValueError('truncated TLS record')
        pos += size
        lengths.append(size)
    return lengths


def endpoint(role, implementation, fd):
    # NAT uses these contexts for both directions. The deployable gateway has
    # its own equivalent context and also pins the peer on the accepted socket.
    ctx = (gateway.tls_context(CERTS) if role == 'server' and implementation == 'vps'
           else peer.context(role))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = role == 'server'
    tls = ctx.wrap_bio(incoming, outgoing, server_side=server,
                       server_hostname=None if server else 'rogue-server')
    with socket.socket(fileno=fd) as wire:
        wire.settimeout(4)

        def flush():
            data = outgoing.read()
            if data:
                wire.sendall(data)

        def exchange(operation):
            while True:
                try:
                    value = operation()
                except ssl.SSLWantReadError:
                    flush()
                    chunk = wire.recv(65536)
                    if not chunk:
                        raise EOFError('unexpected peer close')
                    incoming.write(chunk)
                else:
                    flush()
                    return value

        exchange(tls.do_handshake)
        expected = CERTS / ('client.crt' if server else 'server.crt')
        der = ssl.PEM_cert_to_DER_cert(expected.read_text())
        if tls.version() != 'TLSv1.3' or tls.getpeercert(binary_form=True) != der:
            raise ValueError('negotiated version or authenticated identity mismatch')
        if ctx.verify_mode != ssl.CERT_REQUIRED or (not server and not ctx.check_hostname):
            raise ValueError('authentication policy mismatch')
        lengths = []
        for size in SIZES:
            packet = bytes([size % 251]) * size

            def receive():
                received = bytearray()
                while len(received) < size:
                    received.extend(exchange(lambda: tls.read(size - len(received))))
                if received != packet:
                    raise ValueError('application payload mismatch')

            if server:
                receive()
            if tls.write(packet) != size:
                raise ValueError('incomplete TLS application write')
            data = outgoing.read()
            lengths.append(record_lengths(data))
            wire.sendall(data)
            if not server:
                receive()
    return {'wire_bytes_per_record': lengths, 'tls': tls.version(), 'cipher': tls.cipher()[0],
            'verified_peer': True, 'delivery_verified': True,
            'security_level': ctx.security_level, 'verify_flags': int(ctx.verify_flags),
            'cipher_list': [c['name'] for c in ctx.get_ciphers()]}


def measure(implementation, client_padding, server_padding):
    sockets = socket.socketpair()
    workers = {}
    try:
        for role, wire, padding in zip(('client', 'server'), sockets, (client_padding, server_padding)):
            env = dict(os.environ, OPENSSL_CONF=str(CONFIG) if padding else '/etc/ssl/openssl.cnf')
            workers[role] = subprocess.Popen(
                [sys.executable, '-B', __file__, '--role', role, '--implementation', implementation,
                 '--fd', str(wire.fileno())], env=env, pass_fds=(wire.fileno(),),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for wire in sockets:
            wire.close()
        result = {}
        for role, child in workers.items():
            output, error = child.communicate(timeout=10)
            if child.returncode:
                raise RuntimeError(error)
            padding = client_padding if role == 'client' else server_padding
            info = json.loads(output)
            # AEAD tag = 16, TLSCiphertext header = 5, inner content type = 1.
            expected = [[21 + (64 * ((n + 64) // 64) if padding else n + 1)] for n in SIZES]
            if info['wire_bytes_per_record'] != expected:
                raise AssertionError((implementation, role, padding, info, expected))
            result[role] = info
        return result
    finally:
        for wire in sockets:
            wire.close()
        for child in workers.values():
            if child.poll() is None:
                child.kill()
            child.communicate()


def run():
    report = {'openssl': ssl.OPENSSL_VERSION, 'config_sha256': hashlib.sha256(CONFIG.read_bytes()).hexdigest(),
              'alpine_openssl_config_sha256': hashlib.sha256(Path('/etc/ssl/openssl.cnf').read_bytes()).hexdigest(),
              'application_bytes': SIZES, 'cases': []}
    for implementation in ('nat', 'vps'):
        baseline = {}
        for cp, sp in ((False, False), (True, False), (False, True), (True, True)):
            results = measure(implementation, cp, sp)
            for role, info in results.items():
                policy = {k: info.pop(k) for k in ('security_level', 'verify_flags', 'cipher_list')}
                if policy != baseline.setdefault(role, policy):
                    raise ValueError('OpenSSL cipher or verification policy changed')
            report['cases'].append({'implementation': implementation, 'client_padding': cp, 'server_padding': sp,
                                    'same_cipher_and_verify_policy': True, **results})
    return report


def check_image(image):
    """Prepare a fresh disposable PKI, sharing only runtime certs with the container."""
    image_id = subprocess.check_output(['docker', 'image', 'inspect', '--format', '{{.Id}}', image],
                                       text=True).strip()
    with tempfile.TemporaryDirectory(prefix='rogue-record-check-') as tmp:
        root = Path(tmp)
        pki = root / 'pki'
        subprocess.run([sys.executable, ROOT/'server/provision.py', 'init', pki, 'rogue-server'],
                       check=True, capture_output=True)
        certs = root / 'certs'
        certs.mkdir(mode=0o700)
        for name in ('server.crt', 'server.key', 'ca.crt'):
            shutil.copyfile(pki/'runtime'/name, certs/name)
        for suffix in ('key', 'crt'):
            shutil.copyfile(pki/'peer'/('peer.' + suffix), certs/('client.' + suffix))
        argv = ['docker', 'run', '--rm', '--pull', 'never', '--network', 'none', '--read-only',
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--entrypoint', 'python3']
        for src, dst in ((ROOT/'server/gateway.py', '/src/server/gateway.py'),
                         (CONFIG, '/src/server/record-padding.cnf'), (certs, '/certs'),
                         (ROOT/'lab/tun_poc/peer.py', '/src/lab/tun_poc/peer.py'),
                         (Path(__file__).resolve(), '/src/lab/vps_server/check_record_padding.py')):
            argv += ['--mount', f'type=bind,src={src},dst={dst},readonly']
        report = json.loads(subprocess.check_output([*argv, image_id, '-B',
                                '/src/lab/vps_server/check_record_padding.py'], timeout=100))
    return {'image': image_id, **report}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=('client', 'server'))
    parser.add_argument('--implementation', choices=('nat', 'vps'))
    parser.add_argument('--fd', type=int)
    parser.add_argument('--image', help='check a local Linux image in an isolated container')
    args = parser.parse_args()
    if args.role:
        result = endpoint(args.role, args.implementation, args.fd)
    elif args.image:
        result = check_image(args.image)
    else:
        result = run()
    print(json.dumps(result, indent=2))
