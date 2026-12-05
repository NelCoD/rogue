#!/usr/bin/env python3
"""Local bounded TLS observer; metadata and decisions only, never TLS plaintext."""
import json
import os
import select
import socket
import threading
import time

from lab import read_hello, sni_matches

MODE = os.environ['DPI_MODE']
BLOCKED = ['rogue-server'] if MODE == 'block' else ['unrelated.local']


def handle(client):
    upstream = None
    peer=client.getpeername()
    event = {'event': 'decision', 'mode': MODE, 'source_ip':peer[0], 'source_port':peer[1],
             'observation': 'unknown', 'action': 'error'}
    try:
        hello, metadata, size = read_hello(client, include_metadata=True)
        event['first_record_bytes'] = size
        if metadata is None:
            raise ValueError('unparseable ClientHello')
        event.update(observation='known', sni=metadata['sni'], fingerprint=metadata['fingerprint'])
        event['action'] = 'blocked' if MODE == 'drop' or (MODE == 'block' and sni_matches(metadata['sni'], BLOCKED)) else 'pass'
        print(json.dumps(event), flush=True)
        if event['action'] == 'blocked':
            return
        # Routing uses only the visible SNI, not a runner-provided group label.
        target = 'web-target' if metadata['sni'] == 'web.local' else 'vpn-target'
        upstream = socket.create_connection((target, 4433), timeout=5)
        client.settimeout(None)
        upstream.settimeout(None)
        upstream.sendall(hello)
        sockets = [client, upstream]
        last = time.monotonic()
        while time.monotonic() - last < 90:
            readable, _, _ = select.select(sockets, [], [], 1)
            for src in readable:
                data = src.recv(65536)
                if not data:
                    return
                (upstream if src is client else client).sendall(data)
                last = time.monotonic()
    except (OSError, ValueError, EOFError, TimeoutError):
        if event['observation'] == 'unknown':
            print(json.dumps(event), flush=True)
    finally:
        client.close()
        if upstream is not None:
            upstream.close()


def main():
    if MODE not in ('block', 'nonmatch', 'pass', 'drop'):
        raise ValueError('unsupported mode')
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('0.0.0.0', 4433))
        listener.listen(16)
        print(json.dumps({'event': 'listening'}), flush=True)
        while True:
            client, peer = listener.accept()
            # Record acceptance before dispatching a worker so a delayed or
            # incomplete ClientHello cannot disappear from correlation.
            print(json.dumps({'event':'accepted','source_ip':peer[0],'source_port':peer[1]}),flush=True)
            threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == '__main__':
    main()
