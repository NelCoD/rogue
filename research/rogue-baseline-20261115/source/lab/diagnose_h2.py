"""Local, payload-free CONNECT timing probe; run inside the client container.

This measures a direct authenticated CONNECT through the same DPI and relay,
not the app's complete SOCKS session. No observer input is changed.
"""
import argparse
import json
import random
import socket
import ssl
import time
from collections import Counter

import h2.config
import h2.connection
import h2.events

BODY = b'Local control resource.\n'


def probe(load, nodelay):
    marks = {}
    started = time.monotonic_ns()

    def mark(name):
        marks.setdefault(name, (time.monotonic_ns() - started) / 1e6)

    ctx = ssl.create_default_context(cafile='/certs/ca.crt')
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain('/certs/client.crt', '/certs/client.key')
    ctx.set_alpn_protocols(['h2'])
    mark('context_ready_ms')
    counters = Counter()
    wait_ns = 0
    raw = socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'), 8000), timeout=5)
    with raw:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, int(nodelay))
        mark('tcp_connected_ms')
        with ctx.wrap_socket(raw, server_hostname='localhost') as sock:
            mark('tls_connected_ms')
            if sock.selected_alpn_protocol() != 'h2':
                raise ValueError('h2 not negotiated')
            conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8'))
            conn.initiate_connection()
            conn.send_headers(1, [(':method', 'CONNECT'), (':authority', 'control:11000')])
            sock.sendall(conn.data_to_send())
            mark('connect_sent_ms')
            pending = bytearray()
            request_sent = False
            expected = BODY if load == 'short' else BODY * 32768
            while True:
                t = time.monotonic_ns()
                data = sock.recv(65536)
                wait_ns += time.monotonic_ns() - t
                if not data:
                    raise EOFError('incomplete CONNECT response')
                for event in conn.receive_data(data):
                    counters[type(event).__name__] += 1
                    if isinstance(event, h2.events.RemoteSettingsChanged):
                        mark('server_settings_received_ms')
                    elif isinstance(event, h2.events.SettingsAcknowledged):
                        mark('client_settings_ack_ms')
                    elif isinstance(event, h2.events.ResponseReceived):
                        if event.stream_id != 1 or dict(event.headers).get(':status') != '200':
                            raise ValueError('CONNECT refused')
                        mark('connect_response_ms')
                        path = '/short' if load == 'short' else '/large'
                        query = ('GET ' + path + ' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode()
                        conn.send_data(1, query)
                        request_sent = True
                        mark('request_queued_ms')
                    elif isinstance(event, h2.events.DataReceived):
                        if event.stream_id != 1 or not request_sent:
                            raise ValueError('unexpected data')
                        mark('first_response_data_ms')
                        pending.extend(event.data)
                        if len(pending) > len(expected) + 8192:
                            raise ValueError('response too large')
                        conn.acknowledge_received_data(event.flow_controlled_length, 1)
                    elif isinstance(event, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                        raise ConnectionError('stream reset')
                output = conn.data_to_send()
                if output:
                    sock.sendall(output)
                    counters['flushes'] += 1
                if b'\r\n\r\n' in pending:
                    header, body = pending.split(b'\r\n\r\n', 1)
                    if len(body) >= len(expected):
                        if not header.startswith(b'HTTP/1.1 200') or body != expected:
                            raise ValueError('response integrity')
                        mark('response_verified_ms')
                        conn.end_stream(1)
                        sock.sendall(conn.data_to_send())
                        mark('end_stream_sent_ms')
                        break
    mark('socket_closed_ms')
    return {'load': load, 'client_tcp_nodelay': nodelay, 'marks': marks,
            'receive_wait_ms': wait_ns / 1e6, 'events': dict(counters),
            'verified_body_bytes': len(expected)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--samples', type=int, default=10)
    parser.add_argument('--seed', type=int, default=42)
    args = parser.parse_args()
    tasks = [(load, flag) for load in ('short', 'large') for flag in (False, True) for _ in range(args.samples)]
    random.Random(args.seed).shuffle(tasks)
    rows = []
    for load, flag in tasks:
        try:
            rows.append({'outcome': 'success', **probe(load, flag)})
        except (OSError, ValueError, EOFError) as exc:
            rows.append({'load': load, 'client_tcp_nodelay': flag, 'outcome': 'error', 'error_type': type(exc).__name__})
    print(json.dumps({'seed': args.seed, 'samples_per_case': args.samples, 'rows': rows}, indent=2))
    if any(r['outcome'] != 'success' for r in rows):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
