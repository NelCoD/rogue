"""Disposable Linux PKI for the Windows Docker Desktop transport check."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import base64
import json
import os
import socket
import subprocess
from threading import Thread


@contextmanager
def gateway_port(compose, address):
    """One local TLS connection into the isolated probe, with no Docker port publication."""
    # Docker's attached stdin can outlive a remote FIN. Carry the remote EOF
    # explicitly so a revoked certificate is distinguishable from a timeout.
    relay = """import base64, os, socket, sys, threading
s = socket.create_connection((sys.argv[1], 4433), timeout=12)
def upload():
    try:
        while data := os.read(0, 65536):
            s.sendall(data)
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
threading.Thread(target=upload, daemon=True).start()
while data := s.recv(65536):
    print(base64.b64encode(data).decode('ascii'), flush=True)
print('EOF', flush=True)
"""
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(12)
        def forward():
            conn, _ = listener.accept()
            with conn, subprocess.Popen([*compose, 'exec', '-T', 'probe', 'python3', '-c', relay, address],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                conn.settimeout(12)
                def send():
                    try:
                        with proc.stdin:
                            while data := conn.recv(65536):
                                proc.stdin.write(data)
                                proc.stdin.flush()
                    except OSError:
                        pass  # The client closes first in negative TLS tests.
                upload = Thread(target=send)
                upload.start()
                try:
                    for line in proc.stdout:
                        if line.strip() == b'EOF':
                            break
                        conn.sendall(base64.b64decode(line.strip(), validate=True))
                    else:
                        raise RuntimeError('Docker relay ended without reporting remote EOF')
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                    pass  # The TLS client already closed its end.
                finally:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    upload.join()
                    if proc.poll() is None:
                        proc.kill()
        with ThreadPoolExecutor(max_workers=1) as pool:
            bridge = pool.submit(forward)
            try:
                yield listener.getsockname()[1]
            finally:
                bridge.result(timeout=20)


def require_local_pipe(command):
    host = os.getenv('DOCKER_HOST')
    if os.getenv('DOCKER_CONTEXT') or not host:
        context = command(['docker', 'context', 'show'])
        host = json.loads(command(['docker', 'context', 'inspect', context]))[0]['Endpoints']['docker']['Host']
    if host not in ('npipe:////./pipe/dockerDesktopLinuxEngine', 'npipe:////./pipe/docker_engine'):
        raise ValueError('Windows fixture needs a local Docker Desktop pipe')


@contextmanager
def credentials(root, provision_script, image, command):
    # Keep the CA key, POSIX locks and peer symlinks on Linux tmpfs. Export
    # only disposable runtime/peer files to the runner's temporary directory.
    cid = command(['docker', 'run', '--pull=never', '-d', '--rm', '--network', 'none',
                   '--read-only', '--tmpfs', '/tmp', '--cap-drop', 'ALL',
                   '--security-opt', 'no-new-privileges',
                   '--mount', f'type=bind,source={provision_script},target=/provision.py,readonly',
                   '--entrypoint', 'sleep', image, '3600'])
    def copy(source, destination):
        with destination.open('wb') as out:
            subprocess.run(['docker', 'exec', cid, 'cat', '/tmp/' + source],
                           stdout=out, check=True, timeout=30)

    def provision(action, directory, *args):
        command(['docker', 'exec', cid, 'python3', '/provision.py', action, '/tmp/' + directory, *args])

    try:
        runtime = root / 'deployment' / 'runtime'
        runtime.mkdir(parents=True)
        peer = root / 'test-identities'
        peer.mkdir()
        provision('init', 'gateway', 'rogue-server')
        for suffix in ('crt', 'key'):
            copy('gateway/peer/peer.' + suffix, peer / ('old.' + suffix))
        provision('rotate', 'gateway')
        for name in ('peer.crt', 'peer.key', 'ca.crt'):
            copy('gateway/peer/' + name, peer / name)
        provision('init', 'foreign', 'foreign.invalid')
        copy('foreign/peer/ca.crt', peer / 'foreign-ca.crt')

        def export_runtime():
            for name in ('ca.crt', 'server.crt', 'server.key', 'peer.sha256'):
                copy('gateway/runtime/' + name, runtime / name)

        def change(action, *args):
            provision(action, 'gateway', *args)
            export_runtime()
            if action == 'rotate':
                issued = runtime.parent / 'peer'
                issued.mkdir(exist_ok=True)
                for name in ('peer.crt', 'peer.key'):
                    copy('gateway/peer/' + name, issued / name)

        export_runtime()
        yield runtime.parent, peer, change
    finally:
        command(['docker', 'stop', '-t', '1', cid])
