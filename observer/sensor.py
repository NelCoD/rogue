"""Passive, single-interface, IPv4 observations. Raw bytes never leave the worker."""
from dataclasses import dataclass, field
import math
import socket
import struct
import time
import threading
from statistics import median

from traffic_detection.classify import DIRECTIONS
from traffic_detection.udp import UdpHandshakeEvidence, udp_handshake

INTERVAL = 60
MAX_FLOWS = 512
SAMPLES = 96
MAX_SAMPLES = 12288



def adapters():
    import psutil
    status = psutil.net_if_stats()
    return [(name, ip.address) for name, addresses in psutil.net_if_addrs().items()
            if name in status and status[name].isup
            for ip in addresses if ip.family == socket.AF_INET
            and not ip.address.startswith(('127.', '169.254.', '0.'))]


@dataclass
class Flow:
    number: int
    proto: str
    syn: int | None = None
    opened: bool = False
    start_seq: int | None = None
    samples: int = 0
    udp: UdpHandshakeEvidence = field(default_factory=UdpHandshakeEvidence)
    pending: dict = field(default_factory=dict)

    def metadata(self):
        row = dict(flow_id=self.number, transport=self.proto)
        if self.proto == 'udp':
            row['udp_handshakes'] = self.udp.report(self.samples, 'unverified')
        return row


class Window:
    """One minute. IDs, local tuple maps and UDP state reset on rotation."""

    def __init__(self, address, peer='', *, start=None):
        self.local = socket.inet_aton(address)
        self.only = socket.inet_aton(peer) if peer else None
        self.start = time.monotonic_ns() if start is None else start
        self.utc = time.time()
        self.by_tuple = {}
        self.groups = {}
        self.nflows = self.resets = self.invalid = self.untracked = self.samples = 0
        self.missed = self.offloaded = self.unknown_length = self.estimated = self.last = 0
        self.rtt = []
        self.bytes = [0, 0]
        self.packets = 0
        self.series = [[0, 0] for _ in range(INTERVAL)]

    def ingest(self, buf, ns, *, nic=False):
        if len(buf) < 20 or buf[0] >> 4 != 4 or buf[9] not in (6, 17):
            return
        src, dst = buf[12:16], buf[16:20]
        if src == self.local and dst != self.local:
            remote, incoming = dst, 0
        elif dst == self.local and src != self.local:
            remote, incoming = src, 1
        else:
            return
        if remote[0] in (0, 127) or remote[0] >= 224 or (self.only and remote != self.only):
            return
        offset = (buf[0] & 15) * 4
        size, frag = struct.unpack_from('!HxxH', buf, 2)
        tcp = buf[9] == 6
        unknown = nic and tcp and size == 0
        # With LSO a zero IPv4 length only provides a lower bound. For normal
        # segments the declared length remains valid beyond the captured prefix.
        if nic and tcp and (not size or size > 1500):
            self.offloaded += 1
            if not size:
                self.unknown_length += 1
                size = len(buf)
        if (offset < 20 or (size > len(buf) and not nic) or min(size, len(buf)) < offset + (20 if tcp else 8)
                or frag & 0x3fff):
            self.invalid += 1
            return
        a, b = struct.unpack_from('!HH', buf, offset)
        flags = buf[offset + 13] if tcp else 0
        if tcp:
            header = (buf[offset + 12] >> 4) * 4
            if header < 20 or offset + header > size:
                self.invalid += 1
                return
        elif struct.unpack_from('!H', buf, offset + 4)[0] != size - offset:
            self.invalid += 1
            return

        elapsed = self.last = max(self.last, ns - self.start)
        self.bytes[incoming] += size
        self.packets += 1
        bucket = min(INTERVAL - 1, elapsed // 1_000_000_000)
        self.series[bucket][incoming] += size
        if flags & 4:
            self.resets += 1
        key = (remote, buf[9], b, a) if incoming else (remote, buf[9], a, b)
        flow = self.by_tuple.get(key)
        syn = not incoming and flags & 0x12 == 2
        seq = struct.unpack_from('!I', buf, offset + 4)[0] if syn else None
        if not flow or (syn and (flow.opened or flow.start_seq != seq)):
            if self.nflows >= MAX_FLOWS or self.samples >= MAX_SAMPLES:
                self.untracked += 1
                return
            self.nflows += 1
            flow = self.by_tuple[key] = Flow(self.nflows, 'tcp' if tcp else 'udp', start_seq=seq)
            if remote not in self.groups:
                self.groups[remote] = ([], [])
            self.groups[remote][0].append(flow)
        if syn:
            flow.syn = elapsed
        elif incoming and flags & 0x12 == 0x12 and flow.syn is not None:
            ack = struct.unpack_from('!I', buf, offset + 8)[0]
            if ack == (flow.start_seq + 1) & 0xffffffff:
                self.rtt.append((elapsed - flow.syn) / 1e6)
                flow.syn, flow.opened = None, True

        # TCP LSO may leave Total Length zero. The next local sequence in
        # this direction gives a bounded estimate, not a wire packet size.
        # Never persist sequence values or mutate a previously emitted snapshot.
        samples = self.groups[remote][1]
        if tcp and (unknown or incoming in flow.pending):
            current = struct.unpack_from('!I', buf, offset + 4)[0]
            prior = flow.pending.pop(incoming, None)
            if prior and not flags & 6:
                previous, prefix, headers, slot, index = prior
                estimate = headers + ((current - previous) & 0xffffffff)
                if prefix <= estimate <= 65535:
                    self.estimated += 1
                    self.bytes[incoming] += estimate - prefix
                    self.series[slot][incoming] += estimate - prefix
                    if index is not None:
                        samples[index] = dict(samples[index], ip_bytes=estimate,
                                              tcp_payload_bytes=estimate - headers)
            if unknown and not flags & 7:
                index = len(samples) if flow.samples < SAMPLES and self.samples < MAX_SAMPLES else None
                flow.pending[incoming] = current, size, offset + header, bucket, index

        if flow.samples >= SAMPLES or self.samples >= MAX_SAMPLES:
            return
        direction = DIRECTIONS[incoming]
        packet = dict(flow_id=flow.number, transport=flow.proto, direction=direction,
                      ip_bytes=size, capture_elapsed_ns=elapsed)
        if tcp:
            packet.update(tcp_payload_bytes=size - offset - header,
                          tcp_flags=dict(syn=bool(flags & 2), ack=bool(flags & 16),
                                         fin=bool(flags & 1), rst=bool(flags & 4)))
        elif size <= len(buf):
            flow.udp.observe(udp_handshake(buf[offset + 8:size], direction), direction, elapsed)
        self.samples += 1
        flow.samples += 1
        samples.append(packet)

    def snapshot(self, ns, *, detail=True, failed=False):
        duration = max(ns - self.start, 1)
        data = dict(schema='observer-window-v1', utc=self.utc, seconds=duration / 1e9,
                    sent=self.bytes[0], received=self.bytes[1], packets=self.packets,
                    samples=self.samples, invalid=self.invalid, untracked=self.untracked,
                    missed=self.missed, offloaded=self.offloaded, unknown_length=self.unknown_length,
                    estimated=self.estimated,
                    flows=self.nflows, resets=self.resets, filtered=bool(self.only),
                    rtt_ms=round(median(self.rtt), 2) if self.rtt else None,
                    series=self.series[:math.ceil(duration / 1e9)], peers=[])
        if detail:
            for flows, packets in self.groups.values():
                data['peers'].append(dict(schema='observer-host-v1', capture_duration_ns=duration,
                                          quality='incomplete' if failed or self.invalid or self.untracked or self.missed
                                          else 'unverified', flows=[f.metadata() for f in flows],
                                          packets=packets.copy()))
        return data


def collect(address, peer, stop, send):
    """The callbacks never enqueue raw packets or touch the UI."""
    import pktmon

    lock = threading.Lock()
    win = Window(address, peer)
    tick = 0

    def consume(frame, missed, ns):
        with lock:
            win.missed += missed
            if frame:
                win.ingest(frame, ns, nic=True)

    ready = False
    failed = True
    try:
        with pktmon.stream(address, consume) as errors:
            ready = True
            send('ready', None)
            while not stop.wait(.15):
                if errors:
                    raise errors[0]
                with lock:
                    now = time.monotonic_ns()
                    second = (now - win.start) // 1_000_000_000
                    if second == tick:
                        continue
                    final = second >= INTERVAL
                    data = win.snapshot(now, detail=final or second % 5 == 0)
                    if final:
                        win = Window(address, peer, start=now)
                    tick = 0 if final else second
                send('final' if final else 'tick', data)
        if errors:
            raise errors[0]
        failed = False
    finally:
        if ready:
            send('final', win.snapshot(time.monotonic_ns(), failed=failed))
