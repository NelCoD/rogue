#!/usr/bin/env python3
"""Three-process UDP experiment; only the adjacent Compose peer is accepted."""
import ipaddress
import contextlib
import json
import os
import select
import socket
import statistics
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import udp_benchmark
import udp_impair
if __package__:
    from .quic_observation import Observer
else:
    from quic_observation import Observer

READY = b'local-udp-lab-ready-v1'
STOP = b'local-udp-lab-stop-v1'
CLIENT_PORT, PROXY_PORT, SERVER_PORT = 40001, 40000, 40002
COUNT, INTERVAL, TIMEOUT = 40, .001, .5
PROFILE = os.environ.get('UDP_LAB_PROFILE', 'baseline')
SEED = int(os.environ.get('UDP_LAB_SEED', '20261114'))


def resolve_one(name):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        try:
            addresses = {x[4][0] for x in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_DGRAM)}
            if len(addresses) == 1:
                address = addresses.pop()
                ip = ipaddress.ip_address(address)
                blocks = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
                if any(ip in block for block in blocks):
                    return address
        except socket.gaierror:
            pass
        time.sleep(.1)
    raise RuntimeError('could not resolve a unique private address for ' + name)


def emit(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def server():
    proxy_address = (resolve_one('proxy-back'), PROXY_PORT)
    received = reordered = corrupt = 0
    vector_enabled=os.environ.get('UDP_LAB_QUIC_VECTOR','0')=='1'
    if vector_enabled:
        from quic_test_vectors import V1
    vector_verified=False
    highest = -1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('0.0.0.0', SERVER_PORT))
        sock.settimeout(20)
        while True:
            data, source = sock.recvfrom(65535)
            if source != proxy_address:
                continue
            if data == STOP:
                emit({'role': 'server', 'received': received, 'reorder_events': reordered, 'corrupt': corrupt,
                      'quic_fixture_verified':vector_verified})
                return
            if data == READY:
                sock.sendto(data, proxy_address)
                continue
            if vector_enabled and data==V1:
                vector_verified=True; sock.sendto(data,proxy_address); continue
            received += 1
            if len(data) != 36:
                corrupt += 1
            else:
                sequence = struct.unpack('!I', data[:4])[0]
                if sequence < highest:
                    reordered += 1
                highest = max(highest, sequence)
                if data != udp_benchmark.payload(SEED, sequence):
                    corrupt += 1
            sock.sendto(data, proxy_address)


def enqueue_client(queue,observer,data,destination):
    """Queue forwarding independently of best-effort, nonblocking observation."""
    queue.enqueue(time.monotonic(), 'client_to_server', ('back', destination), data)
    if observer is not None: observer.submit(data)


def proxy():
    if PROFILE not in udp_benchmark.PROFILES:
        raise ValueError('unknown profile')
    front = resolve_one('proxy-front')
    back = resolve_one('proxy-back')
    client_address = (resolve_one('client'), CLIENT_PORT)
    server_address = (resolve_one('server'), SERVER_PORT)
    profile = udp_benchmark.PROFILES[PROFILE]
    queue = udp_impair.DatagramQueue(SEED, **profile)
    ignored = 0
    observer=None
    if os.environ.get('UDP_LAB_QUIC_OBSERVE','0')=='1':
        try: names=json.loads(os.environ.get('UDP_LAB_QUIC_NAMES','[]'))
        except (ValueError,TypeError): names=None
        observer=Observer(names)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front_sock, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as back_sock:
            front_sock.bind((front, PROXY_PORT))
            back_sock.bind((back, PROXY_PORT))
            sockets = {'front': front_sock, 'back': back_sock}
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                now = time.monotonic()
                queue.forward_due(now, lambda data, destination: sockets[destination[0]].sendto(data, destination[1]))
                wait = min(.05, deadline-now)
                if queue.pending:
                    wait = max(0, min(wait, queue.pending[0][0] - now))
                readable, _, _ = select.select([front_sock, back_sock], [], [], wait)
                for sock in readable:
                    data, source = sock.recvfrom(65535)
                    if sock is front_sock and source == client_address:
                        if data == STOP:
                            back_sock.sendto(STOP, server_address)
                            summary=observer.finish() if observer is not None else {'enabled':False}
                            emit({'role': 'proxy', 'ignored_unexpected_source': ignored,
                                  'quic_observer':summary, **queue.snapshot()})
                            return
                        if data == READY:
                            back_sock.sendto(READY, server_address)
                            continue
                        enqueue_client(queue,observer,data,server_address)
                    elif sock is back_sock and source == server_address:
                        if data == READY:
                            front_sock.sendto(READY, client_address)
                            continue
                        queue.enqueue(time.monotonic(), 'server_to_client', ('front', client_address), data)
                    else:
                        ignored += 1
        raise TimeoutError('proxy timed out')
    finally:
        if observer is not None and observer.sock is not None:
            with contextlib.suppress(Exception): observer.finish()


def client():
    proxy_address = (resolve_one('proxy-front'), PROXY_PORT)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('0.0.0.0', CLIENT_PORT))
        sock.settimeout(.2)
        deadline = time.monotonic() + 12
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError('server/proxy readiness')
            sock.sendto(READY, proxy_address)
            try:
                data, source = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if source == proxy_address and data == READY:
                break
        vector_verified=False
        if os.environ.get('UDP_LAB_QUIC_VECTOR','0')=='1':
            from quic_test_vectors import V1
            sock.settimeout(3); sock.sendto(V1,proxy_address)
            response,source=sock.recvfrom(65535)
            if source!=proxy_address or response!=V1: raise RuntimeError('QUIC fixture did not round trip')
            vector_verified=True
        sock.setblocking(False)
        sent, replies, rtts = {}, set(), []
        corrupt = duplicates = unexpected = 0
        started = next_send = time.monotonic()
        sequence, final_deadline = 0, None
        while True:
            now = time.monotonic()
            if sequence < COUNT and now >= next_send:
                data = udp_benchmark.payload(SEED, sequence)
                sent[sequence] = time.monotonic()
                sock.sendto(data, proxy_address)
                sequence += 1
                next_send = started + sequence * INTERVAL
                if sequence == COUNT:
                    final_deadline = time.monotonic() + TIMEOUT
            if sequence == COUNT and len(replies) == len(sent):
                break
            now = time.monotonic()
            if final_deadline is not None and now >= final_deadline:
                break
            wait_until = next_send if sequence < COUNT else final_deadline
            readable, _, _ = select.select([sock], [], [], max(0, min(.05, wait_until-now)))
            if not readable:
                continue
            data, source = sock.recvfrom(65535)
            if source != proxy_address:
                unexpected += 1
            elif data == READY:
                continue
            elif len(data) != 36:
                corrupt += 1
            else:
                seq = struct.unpack('!I', data[:4])[0]
                if seq not in sent:
                    unexpected += 1
                elif data != udp_benchmark.payload(SEED, seq):
                    corrupt += 1
                elif seq in replies:
                    duplicates += 1
                else:
                    replies.add(seq)
                    rtts.append((time.monotonic()-sent[seq])*1000)
        elapsed = time.monotonic()-started
        sock.sendto(STOP, proxy_address)
        emit({'role': 'client', 'sent': len(sent), 'valid_responses': len(replies),
              'unanswered': len(sent)-len(replies), 'corrupt': corrupt,
              'quic_fixture_verified':vector_verified,
              'duplicates': duplicates, 'unexpected': unexpected,
              'observation_seconds': elapsed, 'verified_response_body_bytes': len(replies)*32,
              'verified_response_body_bytes_per_second': len(replies)*32/elapsed if elapsed else None,
              'rtt_ms': {'n': len(rtts), 'p50': statistics.median(rtts) if len(rtts) >= 2 else None,
                         'p95': udp_benchmark.percentile(rtts, 95) if len(rtts) >= 20 else None}})


if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('client', 'proxy', 'server'):
        raise SystemExit('usage: session.py client|proxy|server')
    {'client': client, 'proxy': proxy, 'server': server}[sys.argv[1]]()
