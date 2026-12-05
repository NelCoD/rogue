#!/usr/bin/env python3
"""Bounded metadata-only Linux AF_PACKET observer for a local lab link."""
import argparse
import ctypes
import fcntl
import ipaddress
import json
import os
import select
import signal
import socket
import struct
import time

SCHEMA = 'rogue-packet-observation-v1'
DIRECTIONS = ('client_to_server', 'server_to_client')
PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
MAX_PACKETS = 12000
MAX_FLOWS = 256


def private_address(value):
    address = ipaddress.ip_address(value)
    if address.version != 4 or not any(address in n for n in PRIVATE):
        raise ValueError('only private IPv4 lab endpoints are supported')
    return address.packed


def find_interface(local_ip):
    expected = private_address(local_ip)
    matches = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _, name in socket.if_nameindex():
            try:
                data = fcntl.ioctl(probe.fileno(), 0x8915, struct.pack('256s', name.encode()[:15]))
                if data[20:24] == expected:
                    matches.append(name)
            except OSError:
                continue
    if len(matches) != 1:
        raise ValueError('local IP must identify exactly one interface')
    return matches[0]


def read_offloads(interface):
    """Read the observed interface's legacy ethtool flags without modifying it."""
    result = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for name, command in (('gro', 0x2b), ('gso', 0x23), ('tso', 0x1e)):
            value = (ctypes.c_uint32 * 2)(command, 0)
            request = bytearray(struct.pack('16sP', interface.encode()[:15], ctypes.addressof(value)) + b'\0'*16)
            try:
                fcntl.ioctl(probe.fileno(), 0x8946, request, True)
                result[name] = bool(value[1])
            except OSError:
                result[name] = None
    return result


def parse_frame(frame, local, remote, port, protocol):
    """Return metadata, None for nonmatches, or a reason for unparseable input."""
    if len(frame) < 14:
        return 'short_ethernet'
    ether = int.from_bytes(frame[12:14], 'big')
    offset = 14
    for _ in range(2):
        if ether not in (0x8100, 0x88a8):
            break
        if len(frame) < offset + 4:
            return 'short_vlan'
        ether = int.from_bytes(frame[offset+2:offset+4], 'big')
        offset += 4
    if ether != 0x0800:
        return None
    ip = frame[offset:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return 'short_ipv4'
    ihl = (ip[0] & 15) * 4
    length = int.from_bytes(ip[2:4], 'big')
    if ihl < 20 or length < ihl or len(ip) < ihl:
        return 'invalid_ipv4'
    src, dst = ip[12:16], ip[16:20]
    if (src, dst) == (remote, local):
        direction = DIRECTIONS[0]
    elif (src, dst) == (local, remote):
        direction = DIRECTIONS[1]
    else:
        return None
    if ip[9] != {'tcp': 6, 'udp': 17}[protocol]:
        return None
    if int.from_bytes(ip[6:8], 'big') & 0x3fff:
        return 'fragmented_ipv4'
    minimum = 20 if protocol == 'tcp' else 8
    if length < ihl + minimum or len(ip) < ihl + minimum or len(ip) < length:
        return 'truncated_ip'
    transport = ip[ihl:]
    sport, dport = struct.unpack('!HH', transport[:4])
    if (dport if direction == DIRECTIONS[0] else sport) != port:
        return None
    client_port = sport if direction == DIRECTIONS[0] else dport
    return {'direction': direction, 'ip_bytes': length, 'client_port': client_port}


class Collector:
    def __init__(self, protocol, window_ms=1000, burst_gap_ms=100, max_packets=MAX_PACKETS):
        if not 1 <= window_ms <= 60000 or not 1 <= burst_gap_ms <= 60000 or not 1 <= max_packets <= MAX_PACKETS:
            raise ValueError('invalid collector limits')
        self.protocol = protocol
        self.window_ns = window_ms * 1_000_000
        self.burst_ns = burst_gap_ms * 1_000_000
        self.max_packets = max_packets
        self.flows = {}
        self.packets = []
        self.excluded_limits = 0
        self.reasons = {}
        self.capture_start_ns = None

    def observe(self, record, now_ns):
        if isinstance(record, str):
            self.reasons[record] = self.reasons.get(record, 0) + 1
            return
        if record is None:
            return
        if self.capture_start_ns is None:
            self.capture_start_ns = now_ns
        if now_ns < self.capture_start_ns:
            raise ValueError('packet predates capture')
        if len(self.packets) >= self.max_packets:
            self.excluded_limits += 1
            return
        key = record['client_port']
        if key not in self.flows:
            if len(self.flows) >= MAX_FLOWS:
                self.excluded_limits += 1
                return
            self.flows[key] = {'flow_id': len(self.flows)+1, 'start_ns': now_ns, 'last_ns': now_ns,
                               'windows': {}, 'bursts': [], 'totals': {d: {'packets': 0, 'ip_bytes': 0} for d in DIRECTIONS}}
        flow = self.flows[key]
        if now_ns < flow['last_ns']:
            raise ValueError('capture clock moved backwards')
        elapsed = now_ns - flow['start_ns']
        delta = None if not sum(x['packets'] for x in flow['totals'].values()) else now_ns - flow['last_ns']
        direction, size = record['direction'], record['ip_bytes']
        event = {'flow_id': flow['flow_id'], 'transport': self.protocol, 'direction': direction,
                 'ip_bytes': size, 'capture_elapsed_ns': now_ns-self.capture_start_ns,
                 'elapsed_ns': elapsed, 'interarrival_ns': delta}
        self.packets.append(event)
        window = elapsed // self.window_ns
        if window not in flow['windows']:
            flow['windows'][window] = {d: {'packets': 0, 'ip_bytes': 0} for d in DIRECTIONS}
        for counts in (flow['totals'][direction], flow['windows'][window][direction]):
            counts['packets'] += 1
            counts['ip_bytes'] += size
        if delta is None or delta > self.burst_ns:
            flow['bursts'].append({'start_ns': elapsed, 'end_ns': elapsed,
                                   'directions': {d: {'packets': 0, 'ip_bytes': 0} for d in DIRECTIONS}})
        burst = flow['bursts'][-1]
        burst['end_ns'] = elapsed
        burst['directions'][direction]['packets'] += 1
        burst['directions'][direction]['ip_bytes'] += size
        flow['last_ns'] = now_ns

    def report(self, run_id, interface, capture_duration_ns, kernel, stop_reason, offloads=None, socket_buffer_bytes=None):
        flows = []
        for flow in self.flows.values():
            flows.append({'flow_id': flow['flow_id'], 'transport': self.protocol,
                          'observed_duration_ns': flow['last_ns']-flow['start_ns'],
                          'totals': flow['totals'],
                          'windows': [{'index': i, 'start_ns': i*self.window_ns,
                                       'end_ns': (i+1)*self.window_ns, 'directions': counts}
                                      for i, counts in sorted(flow['windows'].items())],
                          'bursts': flow['bursts']})
        quality = 'incomplete' if stop_reason != 'signal' or self.excluded_limits or self.reasons or kernel.get('drops') is None or kernel.get('drops') else 'no_known_capture_loss'
        return {'event': 'packet_capture_stopped', 'schema': SCHEMA, 'run_id': run_id,
                'observation_point': 'observer_front_interface', 'interface': interface,
                'timestamp_source': 'userspace_monotonic_after_receive', 'capture_duration_ns': capture_duration_ns,
                'observed_interface_offloads': offloads if offloads is not None else {'gro':None, 'gso':None, 'tso':None},
                'socket_receive_buffer_bytes': socket_buffer_bytes,
                'window_ms': self.window_ns//1_000_000, 'burst_gap_ms': self.burst_ns//1_000_000,
                'burst_definition': 'consecutive packets in both directions; a gap greater than threshold starts a new burst',
                'size_definition': 'IPv4 total length including IP header; no Ethernet header',
                'stop_reason': stop_reason, 'quality': quality, 'kernel': kernel,
                'excluded_by_limits': self.excluded_limits, 'unparseable': self.reasons,
                'packets': self.packets, 'flows': flows}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--local-ip', required=True)
    p.add_argument('--remote-ip', required=True)
    p.add_argument('--port', required=True, type=int)
    p.add_argument('--protocol', choices=('tcp', 'udp'), required=True)
    p.add_argument('--run-id', required=True)
    p.add_argument('--window-ms', type=int, default=1000)
    p.add_argument('--burst-gap-ms', type=int, default=100)
    p.add_argument('--max-seconds', type=int, default=300)
    p.add_argument('--force-buffer-mib', type=int, default=0, help='isolated lab only; requires NET_ADMIN')
    args = p.parse_args()
    local, remote = private_address(args.local_ip), private_address(args.remote_ip)
    if local == remote or not 1 <= args.port <= 65535 or not 1 <= args.max_seconds <= 900 or len(args.run_id) > 128 or not 0 <= args.force_buffer_mib <= 32:
        raise ValueError('invalid capture scope')
    collector = Collector(args.protocol, args.window_ms, args.burst_gap_ms)
    interface = find_interface(args.local_ip)
    offloads = read_offloads(interface)
    running = True
    def stop(_signal, _frame):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
        if args.force_buffer_mib:
            # SO_RCVBUFFORCE changes only this socket, not the host sysctl.
            sock.setsockopt(socket.SOL_SOCKET, 33, args.force_buffer_mib*1024*1024)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
        buffer_bytes = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        sock.bind((interface, 0))
        sock.setblocking(False)
        start = time.monotonic_ns()
        collector.capture_start_ns = start
        print(json.dumps({'event':'packet_capture_ready','schema':SCHEMA,'interface':interface}), flush=True)
        deadline = start + args.max_seconds*1_000_000_000
        while running and time.monotonic_ns() < deadline:
            ready, _, _ = select.select([sock], [], [], .2)
            if not ready:
                continue
            try:
                frame = sock.recv(131072)
            except BlockingIOError:
                continue
            observed = time.monotonic_ns()
            collector.observe(parse_frame(frame, local, remote, args.port, args.protocol), observed)
        try:
            packets, drops = struct.unpack('II', sock.getsockopt(263, 6, 8))
            kernel = {'packets': packets, 'drops': drops}
        except OSError:
            kernel = {'packets': None, 'drops': None}
        report = collector.report(args.run_id, interface, time.monotonic_ns()-start, kernel,
                                  'signal' if not running else 'time_limit', offloads, buffer_bytes)
        print(json.dumps(report, separators=(',', ':')), flush=True)


if __name__ == '__main__':
    main()
