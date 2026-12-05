#!/usr/bin/env python3
"""Bounded, loopback-only UDP impairment proxy for local experiments.

This operates on UDP datagrams received by a socket, not on IP packets.
"""
import argparse
import heapq
import json
import math
import random
import select
import socket
import time


class DatagramQueue:
    """Schedule datagrams using a seeded PRNG and caller-supplied monotonic time."""

    def __init__(self, seed, loss, delay_ms, hold_probability, hold_ms,
                 max_packets=1024, max_bytes=4 * 1024 * 1024):
        for name, value in (('loss', loss), ('hold_probability', hold_probability)):
            if not math.isfinite(value) or not 0 <= value <= 1:
                raise ValueError(name + ' must be between 0 and 1')
        for name, value, limit in (('delay_ms', delay_ms, 2000), ('hold_ms', hold_ms, 5000)):
            if not math.isfinite(value) or not 0 <= value <= limit:
                raise ValueError(name + ' out of range')
        if max_packets < 1 or max_bytes < 1:
            raise ValueError('queue limits must be positive')
        self.random = random.Random(seed)
        self.loss, self.delay_ms = loss, delay_ms
        self.hold_probability, self.hold_ms = hold_probability, hold_ms
        self.max_packets, self.max_bytes = max_packets, max_bytes
        self.pending = []
        self.pending_bytes = 0
        self.serial = 0
        self.stats = {direction: dict(received=0, received_bytes=0, simulated_drops=0,
                                      queue_drops=0, forwarded=0, forwarded_bytes=0,
                                      send_errors=0)
                      for direction in ('client_to_server', 'server_to_client')}

    def enqueue(self, now, direction, destination, payload):
        stats = self.stats[direction]
        stats['received'] += 1
        stats['received_bytes'] += len(payload)
        # Draw both numbers for every datagram, including dropped datagrams. The
        # decisions are reproducible for an identical arrival order and seed.
        lose = self.random.random() < self.loss
        hold = self.random.random() < self.hold_probability
        if lose:
            stats['simulated_drops'] += 1
            return
        if len(self.pending) >= self.max_packets or self.pending_bytes + len(payload) > self.max_bytes:
            stats['queue_drops'] += 1
            return
        self.serial += 1
        delay = self.delay_ms + (self.hold_ms if hold else 0)
        heapq.heappush(self.pending, (now + delay / 1000, self.serial, direction, destination, payload))
        self.pending_bytes += len(payload)

    def forward_due(self, now, send):
        while self.pending and self.pending[0][0] <= now:
            _, _, direction, destination, payload = heapq.heappop(self.pending)
            self.pending_bytes -= len(payload)
            stats = self.stats[direction]
            try:
                if send(payload, destination) != len(payload):
                    raise OSError('partial datagram send')
            except OSError:
                stats['send_errors'] += 1
            else:
                stats['forwarded'] += 1
                stats['forwarded_bytes'] += len(payload)

    def snapshot(self):
        remaining = {direction: 0 for direction in self.stats}
        for _, _, direction, _, _ in self.pending:
            remaining[direction] += 1
        return {'directions': self.stats, 'pending_at_stop': remaining,
                'pending_bytes_at_stop': self.pending_bytes}


def port(value):
    value = int(value)
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError('port must be in 1..65535')
    return value


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--listen-port', type=port, required=True)
    p.add_argument('--client-port', type=port, required=True)
    p.add_argument('--server-port', type=port, required=True)
    p.add_argument('--seed', type=int, default=20261114)
    p.add_argument('--loss', type=float, default=0.0, help='independent simulated drop probability, 0..1')
    p.add_argument('--delay-ms', type=float, default=0.0)
    p.add_argument('--hold-probability', type=float, default=0.0, help='probability of extra delay, 0..1')
    p.add_argument('--hold-ms', type=float, default=0.0, help='extra delay; can cause reordering')
    p.add_argument('--duration', type=float, default=30.0, help='run duration, 0 < seconds <= 300')
    return p


def run(args, on_ready=None, stop_event=None, bound_socket=None):
    if len({args.listen_port, args.client_port, args.server_port}) != 3:
        raise ValueError('listen, client and server ports must be distinct')
    if not math.isfinite(args.duration) or not 0 < args.duration <= 300:
        raise ValueError('duration must be in (0, 300]')
    queue = DatagramQueue(args.seed, args.loss, args.delay_ms, args.hold_probability, args.hold_ms)
    host = '127.0.0.1'
    client, server = (host, args.client_port), (host, args.server_port)
    ignored = 0
    with (bound_socket if bound_socket is not None else socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as sock:
        if bound_socket is None:
            sock.bind((host, args.listen_port))
        elif sock.family != socket.AF_INET or sock.type != socket.SOCK_DGRAM or sock.getsockname() != (host, args.listen_port):
            raise ValueError('prebound socket must be the requested loopback UDP listener')
        sock.setblocking(False)
        start = time.monotonic()
        deadline = start + args.duration
        if on_ready is not None:
            on_ready()
        while True:
            now = time.monotonic()
            if now >= deadline or (stop_event is not None and stop_event.is_set()):
                break
            queue.forward_due(now, sock.sendto)
            wait = min(deadline - now, 0.05 if stop_event is not None else 0.2)
            if queue.pending:
                wait = min(wait, max(0, queue.pending[0][0] - now))
            ready, _, _ = select.select([sock], [], [], wait)
            if not ready:
                continue
            try:
                payload, source = sock.recvfrom(65535)
            except BlockingIOError:
                continue
            if source == client:
                queue.enqueue(time.monotonic(), 'client_to_server', server, payload)
            elif source == server:
                queue.enqueue(time.monotonic(), 'server_to_client', client, payload)
            else:
                ignored += 1
    return {'schema': 1, 'model': 'loopback UDP socket datagrams', 'seed': args.seed,
            'parameters': {'loss': args.loss, 'delay_ms': args.delay_ms,
                           'hold_probability': args.hold_probability, 'hold_ms': args.hold_ms,
                           'duration_seconds': args.duration, 'max_queued_datagrams': queue.max_packets,
                           'max_queued_bytes': queue.max_bytes},
            'ignored_unexpected_source': ignored, **queue.snapshot()}


def main():
    p = parser()
    args = p.parse_args()
    try:
        result = run(args)
    except (OSError, ValueError) as exc:
        p.exit(2, f'udp_impair: {exc}\n')
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
