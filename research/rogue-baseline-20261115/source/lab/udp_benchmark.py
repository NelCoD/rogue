#!/usr/bin/env python3
"""Small, loopback-only acceptance experiment for udp_impair (not a network benchmark)."""
import argparse
import hashlib
import json
import platform
import select
import socket
import statistics
import struct
import threading
import time
from pathlib import Path

import udp_impair


PROFILES = {
    'baseline': dict(loss=0.0, delay_ms=0.0, hold_probability=0.0, hold_ms=0.0),
    'delay': dict(loss=0.0, delay_ms=25.0, hold_probability=0.0, hold_ms=0.0),
    'loss': dict(loss=0.25, delay_ms=2.0, hold_probability=0.0, hold_ms=0.0),
    'reorder': dict(loss=0.0, delay_ms=2.0, hold_probability=0.5, hold_ms=40.0),
}
BODY_BYTES = 32


def payload(seed, sequence):
    body = hashlib.sha256(f'{seed}:{sequence}'.encode('ascii')).digest()
    return struct.pack('!I', sequence) + body


def percentile(values, percentile_value):
    ordered = sorted(values)
    if not ordered:
        return None
    # Only report nearest-rank p95 with at least 20 observations; messages in a
    # single run still share one process and network environment.
    index = max(0, (len(ordered) * percentile_value + 99) // 100 - 1)
    return ordered[index]


def assess(name, result):
    failures, unexercised = [], []
    if result['send_errors'] or result['server_echo_errors'] or result['corrupt_responses'] or result['duplicate_responses'] or result['unexpected_datagrams']:
        failures.append('endpoint error, corruption, duplicate or unexpected datagram')
    proxy = result['proxy']
    if proxy['ignored_unexpected_source']:
        failures.append('proxy received an unexpected source')
    simulated = 0
    for direction, stats in proxy['directions'].items():
        simulated += stats['simulated_drops']
        accounted = (stats['simulated_drops'] + stats['queue_drops'] + stats['forwarded'] +
                     stats['send_errors'] + proxy['pending_at_stop'][direction])
        if stats['received'] != accounted:
            failures.append('proxy datagram accounting mismatch')
        if stats['queue_drops'] or stats['send_errors']:
            failures.append('proxy queue overflow or send error')
        if proxy['pending_at_stop'][direction]:
            unexercised.append('proxy queue not drained at stop')
    if name != 'loss' and result['unanswered']:
        failures.append('missing response without configured loss')
    if name == 'loss':
        if simulated == 0:
            unexercised.append('no simulated drop occurred in this sample')
        elif result['unanswered'] == 0:
            failures.append('simulated drop did not result in an unanswered request')
    if name == 'reorder' and result['server_reorder_events'] == 0:
        unexercised.append('no arrival reordering observed in this sample')
    return {'status': 'fail' if failures else 'inconclusive' if unexercised else 'pass',
            'failures': failures, 'inconclusive_reasons': unexercised}


def run_profile(name, seed, count, interval_ms, timeout_seconds):
    if name not in PROFILES or not 1 <= count <= 500 or not 0 <= interval_ms <= 10 or not .2 <= timeout_seconds <= 5:
        raise ValueError('invalid experiment parameters')
    profile = PROFILES[name]
    errors, results = [], []
    ready, stop = threading.Event(), threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        for sock in (client, server, relay):
            sock.bind(('127.0.0.1', 0))
            sock.setblocking(False)
        relay_address = relay.getsockname()
        args = argparse.Namespace(listen_port=relay_address[1], client_port=client.getsockname()[1],
                                  server_port=server.getsockname()[1], duration=30, seed=seed, **profile)

        def proxy_worker():
            try:
                results.append(udp_impair.run(args, ready.set, stop, relay))
            except Exception as exc:
                errors.append(type(exc).__name__ + ': ' + str(exc))
                ready.set()

        worker = threading.Thread(target=proxy_worker)
        worker.start()
        try:
            if not ready.wait(3) or errors:
                raise RuntimeError('UDP proxy failed to start' + (': ' + errors[0] if errors else ''))
            sequence, sent, replies, rtts = 0, {}, set(), []
            send_errors = echo_errors = corrupt = duplicates = unexpected = 0
            server_received = reorder_events = 0
            highest_server_sequence = -1
            started = next_send = time.monotonic()
            end_deadline = None
            while True:
                now = time.monotonic()
                if sequence < count and now >= next_send:
                    wire = payload(seed, sequence)
                    send_started = time.monotonic()
                    try:
                        if client.sendto(wire, relay_address) != len(wire):
                            raise OSError('partial UDP send')
                    except OSError:
                        send_errors += 1
                    else:
                        sent[sequence] = send_started
                    sequence += 1
                    next_send = started + sequence * interval_ms / 1000
                    if sequence == count:
                        end_deadline = time.monotonic() + timeout_seconds
                if sequence == count and len(replies) == len(sent):
                    break
                now = time.monotonic()
                if end_deadline is not None and now >= end_deadline:
                    break
                wait_until = next_send if sequence < count else end_deadline
                wait = max(0, min(.05, wait_until - now))
                readable, _, _ = select.select([client, server], [], [], wait)
                for sock in readable:
                    try:
                        data, source = sock.recvfrom(65535)
                    except BlockingIOError:
                        continue
                    if source != relay_address:
                        unexpected += 1
                        continue
                    if sock is server:
                        server_received += 1
                        if len(data) >= 4:
                            current = struct.unpack('!I', data[:4])[0]
                            if current < highest_server_sequence:
                                reorder_events += 1
                            highest_server_sequence = max(highest_server_sequence, current)
                        try:
                            if server.sendto(data, relay_address) != len(data):
                                raise OSError('partial UDP send')
                        except OSError:
                            echo_errors += 1
                        continue
                    if len(data) < 4:
                        corrupt += 1
                        continue
                    seq = struct.unpack('!I', data[:4])[0]
                    if seq not in sent:
                        unexpected += 1
                    elif data != payload(seed, seq):
                        corrupt += 1
                    elif seq in replies:
                        duplicates += 1
                    else:
                        replies.add(seq)
                        rtts.append((time.monotonic() - sent[seq]) * 1000)
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            worker.join(timeout=3)
        if worker.is_alive() or errors or len(results) != 1:
            raise RuntimeError('UDP proxy did not stop cleanly' + (': ' + errors[0] if errors else ''))
    result = {'profile': name, 'parameters': profile, 'requested': count, 'sent': len(sent),
            'send_errors': send_errors, 'server_received': server_received,
            'server_reorder_events': reorder_events, 'server_echo_errors': echo_errors,
            'valid_responses': len(replies), 'unanswered': len(sent) - len(replies),
            'corrupt_responses': corrupt, 'duplicate_responses': duplicates,
            'unexpected_datagrams': unexpected, 'observation_seconds': elapsed,
            'rtt_ms': {'n': len(rtts), 'p50': statistics.median(rtts) if len(rtts) >= 2 else None,
                       'p95': percentile(rtts, 95) if len(rtts) >= 20 else None},
            'verified_response_body_bytes': len(replies) * BODY_BYTES,
            'verified_response_body_bytes_per_second': len(replies) * BODY_BYTES / elapsed if elapsed else None,
            'proxy': results[0]}
    result['acceptance'] = assess(name, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=['all', *PROFILES], default='all')
    parser.add_argument('--seed', type=int, default=20261114)
    parser.add_argument('--count', type=int, default=40)
    parser.add_argument('--interval-ms', type=float, default=1)
    parser.add_argument('--timeout-seconds', type=float, default=.5)
    args = parser.parse_args()
    try:
        names = list(PROFILES) if args.profile == 'all' else [args.profile]
        profiles = [run_profile(name, args.seed, args.count, args.interval_ms, args.timeout_seconds) for name in names]
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(2, f'udp_benchmark: {exc}\n')
    files = ('udp_benchmark.py', 'udp_impair.py')
    hashes = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in files}
    print(json.dumps({'schema': 1, 'model': 'loopback UDP echo, not real network',
                      'seed': args.seed, 'count_per_profile': args.count,
                      'interval_ms': args.interval_ms, 'timeout_seconds': args.timeout_seconds,
                      'python': platform.python_version(), 'platform': platform.platform(),
                      'sha256': hashes, 'profiles': profiles}, ensure_ascii=False, sort_keys=True))
    if any(profile['acceptance']['status'] == 'fail' for profile in profiles):
        raise SystemExit(1)
    if any(profile['acceptance']['status'] == 'inconclusive' for profile in profiles):
        raise SystemExit(2)


if __name__ == '__main__':
    main()
