"""Passive, single-interface, IPv4 observations. Raw bytes never leave the worker."""
from dataclasses import dataclass, field
from collections import Counter
import math
import secrets
import socket
import struct
import time
import threading
from statistics import median

from traffic_detection.classify import DIRECTIONS
from traffic_detection.hello import NameGroups
from traffic_detection.udp import PAIR_WINDOW_NS, UdpHandshakeEvidence, udp_handshake, quic_initial
from repetitions import describe, rollup
from tcp_progress import Progress

INTERVAL = 60
MAX_FLOWS = 512
SAMPLES = 96
MAX_SAMPLES = 12288
SENSOR_VERSION = 6
ADAPTERS = ('unknown', 'physical', 'virtual')
PURPOSES = ('general', 'gateway', 'applications')


def adapters():
    import psutil
    status = psutil.net_if_stats()
    return [(name, ip.address) for name, addresses in psutil.net_if_addrs().items()
            if name in status and status[name].isup
            for ip in addresses if ip.family == socket.AF_INET
            and not ip.address.startswith(('127.', '169.254.', '0.'))]


def betty_gateway(port, addresses, kinds):
    """Resolve one active Betty uplink on request. No probes or access to profile material."""
    import psutil
    try:
        pid = psutil.win_service_get('BettyVPN').pid()
        if not pid:
            raise ValueError('Служба BettyVPN не запущена.')
        targets = {(c.laddr.ip, c.raddr.ip) for c in psutil.net_connections(kind='tcp4')
                   if c.pid == pid and c.status == 'ESTABLISHED' and c.raddr and c.raddr.port == port}
    except (OSError, psutil.Error) as exc:
        raise ValueError('Не удалось проверить соединения службы BettyVPN.') from exc
    if len(targets) != 1:
        raise ValueError('Нужен один активный шлюз Betty на указанном порту. Проверьте подключение.')
    local, remote = targets.pop()
    indices = [i for i, (_, address) in enumerate(addresses) if address == local]
    if len(indices) != 1 or kinds[indices[0]] != 'physical':
        raise ValueError('Не удалось однозначно определить физический адаптер Betty.')
    return indices[0], remote


@dataclass
class Flow:
    number: int
    proto: str
    service: int | None = None
    tcp: Progress | None = None
    continued: bool = False
    limited: bool = False
    samples: int = 0
    udp: UdpHandshakeEvidence = field(default_factory=UdpHandshakeEvidence)
    udp_all: UdpHandshakeEvidence | None = None
    datagrams: int = 0
    outgoing: int = 0
    quic: Counter = field(default_factory=Counter)
    activity: dict = field(default_factory=dict)
    pending: dict = field(default_factory=dict)

    def metadata(self, now, start):
        row = dict(flow_id=self.number, transport=self.proto)
        if self.activity:
            row['activity'] = [[i, *values] for i, values in sorted(self.activity.items())]
        if self.proto == 'udp':
            row['udp_handshakes'] = self.udp.report(self.samples, 'unverified')
            row['quic_initial'] = dict(self.quic)
            if self.udp_all:
                row['udp_observation'] = dict(self.udp_all.report(self.datagrams, 'unverified'),
                                              packets=self.datagrams, outgoing=self.outgoing)
        else:
            row['tcp_progress'] = self.tcp.report(now, continued=self.continued, limited=self.limited)
            row['tcp_progress']['origin_ms'] = round((self.tcp.start - start)/1e6, 3)
        return row


class Window:
    """One minute. Active TCP state and bounded attempt groups stay in memory."""

    def __init__(self, address, peer='', *, start=None, adapter='unknown', purpose='general', run=None,
                 tcp_port=None, previous_ports=()):
        if adapter not in ADAPTERS or purpose not in PURPOSES:
            raise ValueError('Неизвестный тип наблюдения')
        self.adapter, self.purpose = adapter, purpose
        self.run = run or secrets.token_hex(8)
        self.serial = 0
        self.local = socket.inet_aton(address)
        self.only = socket.inet_aton(peer) if peer else None
        self.tcp_port = tcp_port
        # In a reconnection trial the old session may send FIN, RST and
        # delayed data after the command. Do not mix it into the new session.
        self.previous_ports = set(previous_ports)
        self.name_groups = NameGroups() if peer and purpose == 'gateway' else None
        self.start = time.monotonic_ns() if start is None else start
        self.utc = time.time()
        self.by_tuple = {}
        self.tcp_links = {}  # Transient only. A later SYN can reuse and replace by_tuple.
        self.previous = {}
        self.previous_udp = {}
        self.closed = {}
        self.cohorts = ()
        self.groups = {}
        self.errors = Counter()
        self.affected = Counter()
        self.global_error = False
        self.reset_directions = [0, 0]
        self.nflows = self.resets = self.invalid = self.untracked = self.samples = 0
        self.missed = self.offloaded = self.unknown_length = self.estimated = self.last = 0
        self.rtt = []
        self.bytes = [0, 0]
        self.packets = 0
        self.series = [[0, 0] for _ in range(INTERVAL)]

    def rotate(self, now):
        win = Window(socket.inet_ntoa(self.local), socket.inet_ntoa(self.only) if self.only else '',
                     start=now, adapter=self.adapter, purpose=self.purpose, run=self.run,
                     tcp_port=self.tcp_port, previous_ports=self.previous_ports)
        win.utc = self.utc + (now - self.start) / 1e9
        win.serial = self.serial
        win.name_groups = self.name_groups
        if not (self.missed or self.global_error):
            # Keep closed tuples separately for stragglers. Only the filtered
            # gateway view bridges silent minutes. Both caches are bounded.
            recent = {k: f.tcp for k, f in self.by_tuple.items() if f.tcp}
            if self.only and self.purpose == 'gateway':
                recent.update(self.previous)
            recent.update(self.closed)
            for key, tcp in recent.items():
                cache = win.closed if tcp.closed is not None else win.previous
                since = tcp.closed if tcp.closed is not None else tcp.last_seen
                if key[0] not in self.affected and len(cache) < MAX_FLOWS and now-since <= 180_000_000_000:
                    cache[key] = tcp
            win.cohorts = self.repeated(now)[0]
            for key, flow in self.by_tuple.items():
                if flow.udp_all and key[0] not in self.affected:
                    pending = {kind: item for kind, item in flow.udp_all.pending.items()
                               if 0 <= now-item[1] <= PAIR_WINDOW_NS}
                    if pending:
                        win.previous_udp[key] = pending
        return win

    def repeated(self, now, peers=None):
        if self.missed or self.global_error:
            return (), [], 0

        def attempts():
            for n, (remote, (flows, _)) in enumerate(self.groups.items(), 1):
                if remote in self.affected:
                    continue
                for i, f in enumerate(flows):
                    if not f.tcp or not f.tcp.syns:
                        continue
                    row = (peers[n-1]['flows'][i]['tcp_progress'] if peers is not None
                           else f.tcp.report(now))
                    yield f.tcp.token, f.continued, n, f.number, describe(remote, f.service, row)
        return rollup(self.cohorts, attempts(), self.affected)

    def affected_peer(self, remote):
        if remote in self.affected or len(self.affected) < MAX_FLOWS:
            self.affected[remote] += 1
        else:
            self.global_error = True

    def reject(self, reason, remote=None):
        self.invalid += 1
        self.errors[reason] += 1
        if remote is None:
            self.global_error = True
        else:
            self.affected_peer(remote)

    def ingest(self, buf, ns, *, nic=False):
        if not buf or buf[0] >> 4 != 4:
            return
        if len(buf) < 20:
            return self.reject('short_ipv4')
        if buf[9] not in (6, 17):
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
        if offset < 20 or offset > len(buf):
            return self.reject('ipv4_header', remote)
        if frag & 0x3fff:
            return self.reject('tcp_fragment' if tcp else 'udp_fragment', remote)
        unknown = nic and tcp and size == 0
        # With LSO a zero IPv4 length only provides a lower bound. For normal
        # segments the declared length remains valid beyond the captured prefix.
        if nic and tcp and (not size or size > 1500):
            self.offloaded += 1
            if not size:
                self.unknown_length += 1
                size = len(buf)
        if size < offset or (size > len(buf) and not nic):
            return self.reject('ipv4_length', remote)
        if min(size, len(buf)) < offset + (20 if tcp else 8):
            return self.reject('short_tcp' if tcp else 'short_udp', remote)
        a, b = struct.unpack_from('!HH', buf, offset)
        if self.tcp_port is not None and (not tcp or (a if incoming else b) != self.tcp_port):
            return
        flags = buf[offset + 13] if tcp else 0
        if tcp:
            local_port = b if incoming else a
            if local_port in self.previous_ports:
                if incoming or (flags & 0x17) != 2:
                    return
                self.previous_ports.remove(local_port)  # a fresh SYN can reuse the tuple
            header = (buf[offset + 12] >> 4) * 4
            if header < 20 or offset + header > min(size, len(buf)):
                return self.reject('tcp_header', remote)
            seq, ack, window = struct.unpack_from('!IIxxH', buf, offset + 4)
        elif struct.unpack_from('!H', buf, offset + 4)[0] != size - offset:
            return self.reject('udp_length', remote)

        elapsed = self.last = max(self.last, ns - self.start)
        self.bytes[incoming] += size
        self.packets += 1
        bucket = min(INTERVAL - 1, elapsed // 1_000_000_000)
        self.series[bucket][incoming] += size
        if flags & 4:
            self.resets += 1
            self.reset_directions[incoming] += 1
        key = (remote, buf[9], b, a) if incoming else (remote, buf[9], a, b)
        flow = self.by_tuple.get(key)
        syn = not incoming and flags & 0x12 == 2
        if not flow or (syn and flow.tcp.new_syn(seq)):
            if self.nflows >= MAX_FLOWS or self.samples >= MAX_SAMPLES:
                self.untracked += 1
                self.affected_peer(remote)
                self.by_tuple.pop(key, None)
                return
            self.nflows += 1
            flow = self.by_tuple[key] = Flow(self.nflows, 'tcp' if tcp else 'udp')
            if tcp:
                flow.service = a if incoming else b
                previous = self.previous.pop(key, None) or self.closed.pop(key, None)
                flow.continued = previous is not None and not (syn and previous.new_syn(seq))
                if flow.continued:
                    flow.tcp = previous
                    flow.tcp.begin_window()
                else:
                    self.serial += 1
                    flow.tcp = Progress(self.start + elapsed, self.serial, self.name_groups)
                    if self.only and self.purpose == 'gateway' and self.tcp_port:
                        self.tcp_links[self.serial] = local_port
            elif self.only and self.purpose == 'gateway':
                flow.udp_all = UdpHandshakeEvidence()
                flow.udp_all.pending = self.previous_udp.pop(key, {})
            if remote not in self.groups:
                self.groups[remote] = ([], [])
            self.groups[remote][0].append(flow)
        # TCP LSO may leave Total Length zero. The next local sequence in
        # this direction gives a bounded estimate, not a wire packet size.
        # Never persist sequence values or mutate a previously emitted snapshot.
        samples = self.groups[remote][1]
        if tcp and flow.tcp.closed is None and (unknown or incoming in flow.pending):
            current = seq
            prior = flow.pending.pop(incoming, None)
            if prior and not flags & 6:
                previous, prefix, headers, slot, index, at = prior
                estimate = headers + ((current - previous) & 0xffffffff)
                if prefix <= estimate <= 65535:
                    self.estimated += 1
                    self.bytes[incoming] += estimate - prefix
                    flow.tcp.add_payload(incoming, estimate - prefix, at)
                    self.series[slot][incoming] += estimate - prefix
                    if index is not None:
                        samples[index] = dict(samples[index], ip_bytes=estimate,
                                              tcp_payload_bytes=estimate - headers)
            if unknown and not flags & 7:
                index = len(samples) if flow.samples < SAMPLES and self.samples < MAX_SAMPLES else None
                flow.pending[incoming] = current, size, offset + header, bucket, index, self.start + elapsed

        if tcp:
            before = flow.tcp.sequences[incoming].unique
            rtt = flow.tcp.observe(incoming, flags, size - offset - header, self.start + elapsed,
                                   seq, ack, window, unknown, buf, offset + header)
            new_bytes = flow.tcp.sequences[incoming].unique - before
            if rtt is not None:
                self.rtt.append(rtt)
        else:
            new_bytes = size - offset - 8
            if flow.udp_all or (flow.samples < SAMPLES and self.samples < MAX_SAMPLES):
                data = buf[offset + 8:size]
                direction = DIRECTIONS[incoming]
                hint = udp_handshake(data, direction) if size <= len(buf) else None
                if not incoming:
                    version = quic_initial(data, new_bytes)
                    if version:
                        flow.quic[version] += 1
                if flow.udp_all:
                    flow.datagrams += 1
                    flow.outgoing += 1 - incoming
                    if size <= len(buf):
                        flow.udp_all.observe(hint, direction, self.start + elapsed)
        # Bound the time series to one value per direction per second. It
        # continues past the 96-packet sample and excludes repeated TCP data.
        if new_bytes and self.only and self.purpose == 'gateway':
            flow.activity.setdefault(bucket, [0, 0])[incoming] += new_bytes
        if flow.samples >= SAMPLES or self.samples >= MAX_SAMPLES:
            flow.limited = True
            return
        direction = DIRECTIONS[incoming]
        packet = dict(flow_id=flow.number, transport=flow.proto, direction=direction,
                      ip_bytes=size, capture_elapsed_ns=elapsed)
        if tcp:
            packet.update(tcp_payload_bytes=size - offset - header,
                          tcp_flags=dict(syn=bool(flags & 2), ack=bool(flags & 16),
                                         fin=bool(flags & 1), rst=bool(flags & 4)))
        elif size <= len(buf):
            # Preserve the old v1/v2 classifier's sample-scoped evidence.
            flow.udp.observe(hint, direction, elapsed)
        self.samples += 1
        flow.samples += 1
        samples.append(packet)

    def snapshot(self, ns, *, detail=True, failed=False, boundary='live'):
        duration = max(ns - self.start, 1)
        data = dict(schema='observer-window-v1', utc=self.utc, seconds=duration / 1e9,
                    sensor_version=SENSOR_VERSION, adapter=self.adapter, purpose=self.purpose, run=self.run,
                    boundary='failed' if failed else boundary, rules='v2', repetitions=[], attempts_checked=0,
                    errors=dict(self.errors), failed=failed, reset_directions=self.reset_directions.copy(),
                    sent=self.bytes[0], received=self.bytes[1], packets=self.packets,
                    samples=self.samples, invalid=self.invalid, untracked=self.untracked,
                    missed=self.missed, offloaded=self.offloaded, unknown_length=self.unknown_length,
                    estimated=self.estimated,
                    flows=self.nflows, resets=self.resets, filtered=bool(self.only),
                    rtt_ms=round(median(self.rtt), 2) if self.rtt else None,
                    series=[v.copy() for v in self.series[:math.ceil(duration / 1e9)]], peers=[])
        if detail:
            for remote, (flows, packets) in self.groups.items():
                partial = failed or self.global_error or self.missed or remote in self.affected
                data['peers'].append(dict(schema='observer-host-v1', capture_duration_ns=duration,
                                          quality='incomplete' if partial else 'unverified',
                                          issues=self.affected[remote], flows=[f.metadata(ns, self.start) for f in flows],
                                          packets=packets.copy()))
            if not failed:
                _, data['repetitions'], data['attempts_checked'] = self.repeated(ns, data['peers'])
        return data


def collect(address, peer, stop, send, *, adapter_name=None, purpose='general', tcp_port=None,
            prefix=256, previous_ports=(), reveal=False, link_ports=False):
    """The callbacks never enqueue raw packets or touch the UI."""
    import pktmon

    lock = threading.Lock()
    adapter = 'unknown'
    if adapter_name is not None:
        if pktmon.interface_identity(address)[0] != adapter_name:
            raise ValueError('Адаптер изменился. Обновите список.')
        adapter = pktmon.adapter_kind(adapter_name)
    win = Window(address, peer, adapter=adapter, purpose=purpose, tcp_port=tcp_port,
                 previous_ports=previous_ports)
    if reveal and peer and purpose == 'gateway' and tcp_port:
        win.name_groups = NameGroups(reveal=True)
    interval = 5 if previous_ports else INTERVAL
    tick = 0

    def links():
        # A separate, transient channel for the local Betty join. Never add a
        # local port to a snapshot, even when the join is explicitly enabled.
        if link_ports and purpose == 'gateway' and peer and tcp_port:
            return list(win.tcp_links.items())
        return []

    def consume(frame, missed, ns):
        with lock:
            win.missed += missed
            if frame:
                win.ingest(frame, ns, nic=True)

    ready = False
    failed = True
    try:
        options = {} if prefix == 256 else dict(prefix=prefix)
        with pktmon.stream(address, consume, **options) as errors:
            ready = True
            send('ready', win.utc-win.start/1e9)
            while not stop.wait(.15):
                if errors:
                    raise errors[0]
                with lock:
                    now = time.monotonic_ns()
                    second = (now - win.start) // 1_000_000_000
                    if second == tick:
                        continue
                    final = second >= interval
                    data = win.snapshot(now, detail=final or second % 5 == 0,
                                        boundary=('minute' if interval == INTERVAL else 'opening') if final else 'live')
                    if final:
                        mapping = links()
                        win = win.rotate(now)
                        interval = INTERVAL
                    tick = 0 if final else second
                if final and mapping:
                    send('links', mapping)
                send('final' if final else 'tick', data)
        if errors:
            raise errors[0]
        failed = False
    finally:
        if ready:
            if mapping := links():
                send('links', mapping)
            send('final', win.snapshot(time.monotonic_ns(), failed=failed, boundary='stopped'))
            if reveal and win.name_groups and win.name_groups.names:
                send('names', win.name_groups.names)
