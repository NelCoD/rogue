"""Passive TCP summaries. Sequence numbers and tuple keys stay in the capture thread."""
from collections import defaultdict

from traffic_detection.classify import DIRECTIONS
from tls_start import Opening
from traffic_detection.hello import ClientHello, ServerHello
from traffic_detection import ssh
from traffic_detection.tspu import RateModel

SYN, FIN, RST, ACK = 2, 1, 4, 16
MAX_RANGES = 32
SECOND = 1_000_000_000


def ms(ns):
    return round(ns / 1e6, 2)


class Sequence:
    """Track a bounded union of observed data ranges in unwrapped sequence space."""

    def __init__(self):
        self.ranges = []
        self.end = None
        self.unique = self.overlap = self.confirmed = self.longest = 0
        self.active = self.resumed = 0
        self.last_active = None
        self.waiting = None
        self.ack = None
        self.valid = True
        self.window_pause = None
        self.probe = self.previous_rtt = None
        self.reset_samples()

    def reset_samples(self):
        self.window_pause = None
        self.rtt_sum = self.rtt_count = self.variation = self.pairs = 0

    def sample(self):
        return dict(sum_ns=self.rtt_sum, count=self.rtt_count,
                    variation_ns=self.variation, pairs=self.pairs)

    def unwrap(self, seq):
        if self.end is None:
            return seq
        return self.end + ((seq - self.end + (1 << 31)) % (1 << 32)) - (1 << 31)

    def add(self, seq, size, now):
        if not self.valid:
            return
        start = self.unwrap(seq)
        stop = start + size
        # At most one outstanding probe. Discard ambiguous observations
        # (retransmission, reordering, gap or ACK already observed).
        if (self.end is not None and start != self.end) or (self.ack is not None and start < self.ack):
            self.probe = None
        elif self.probe is None:
            self.probe = stop, now
        if self.end is None or stop > self.end:
            self.end = stop
        ranges = self.ranges
        # The common in-order case extends the last range.
        if ranges and start == ranges[-1][1]:
            ranges[-1] = ranges[-1][0], stop
        else:
            left = len(ranges)
            while left and ranges[left-1][1] >= start:
                left -= 1
            right = left
            while right < len(ranges) and ranges[right][0] <= stop:
                a, b = ranges[right]
                overlap = min(stop, b) - max(start, a)
                self.overlap += overlap
                size -= overlap
                start, stop = min(start, a), max(stop, b)
                right += 1
            ranges[left:right] = [(start, stop)]
            if len(ranges) > MAX_RANGES:
                self.valid = False
                ranges.clear()
                return
        self.unique += size
        if size and self.last_active != now // SECOND:
            self.last_active = now // SECOND
            self.active += 1
        if size and self.ack is not None and start < self.ack:
            # Late/out-of-order observations can arrive after their cumulative ACK.
            self.confirmed = self.covered(self.ack)
        if self.unique > self.confirmed and self.waiting is None:
            self.waiting = now

    def covered(self, ack):
        if len(self.ranges) == 1:
            a, b = self.ranges[0]
            return max(0, min(b, ack) - a)
        return sum(max(0, min(b, ack) - a) for a, b in self.ranges)

    def acknowledge(self, number, now):
        if not self.valid or self.end is None:
            return
        ack = self.unwrap(number)
        if self.ack is not None and ack <= self.ack:
            return
        self.ack = ack
        confirmed = self.covered(ack)
        if confirmed > self.confirmed:
            if self.probe and ack >= self.probe[0]:
                rtt = now - self.probe[1]
                self.probe = None
                if rtt > 0 and ack <= self.end + 1:
                    self.rtt_sum += rtt
                    self.rtt_count += 1
                    if self.previous_rtt is not None:
                        self.variation += abs(rtt - self.previous_rtt)
                        self.pairs += 1
                    self.previous_rtt = rtt
            if self.waiting is not None:
                pause = now - self.waiting
                self.window_pause = max(self.window_pause or 0, pause)
                self.longest = max(self.longest, pause)
                self.resumed += pause >= SECOND
            self.confirmed = confirmed
            self.waiting = now if self.unique > confirmed else None

    def report(self, now):
        if not self.valid:
            return None
        wait = 0 if self.waiting is None else max(0, now - self.waiting)
        return dict(unique=self.unique, overlap=self.overlap, confirmed=self.confirmed,
                    active_seconds=self.active, resumed=self.resumed,
                    wait_ms=ms(wait), longest_ms=ms(max(wait, self.longest)))


class Progress:
    """One observed connection. Only summary fields leave the worker."""

    def __init__(self, now, number=None, name_groups=None):
        self.start = now
        self.number = number
        self.last_seen = now
        self.late = 0
        self.token = object()
        self.opening = None
        self.hello = self.server_hello = None
        self.ssh = None
        self.name_groups = name_groups
        self.first_segment = None
        self.rates = (RateModel(), RateModel())
        self.syn_time = self.syn_seq = self.rtt = self.closed = None
        self.syns = self.count = 0
        self.payload = [0, 0]
        self.first = [None, None]
        self.last = [None, None]
        self.fin = [None, None]
        self.rst = [None, None]
        self.resets = [0, 0]
        self.after_fin = [0, 0]
        self.zero = [0, 0]
        self.sequences = [Sequence(), Sequence()]
        self.approximate = False
        self.begin_window()

    def begin_window(self):
        self.baseline = [(self.payload[i], s.unique, s.overlap, s.confirmed, s.resumed)
                         for i, s in enumerate(self.sequences)]
        for s in self.sequences:
            s.reset_samples()
        self.had_pair = self.rtt is not None
        self.had_hello, self.had_reply = self.handshake()
        self.was_closed = self.closed is not None
        self.before_late = self.late
        self.before_count = self.count

    def handshake(self):
        if not self.opening or self.opening.ends[0].state != 'client':
            return False, False
        return True, self.opening.ends[1].state in ('server', 'alert')

    def interval(self, end):
        """Only additive increments and events first observed in this window."""
        directions = []
        for i, s in enumerate(self.sequences):
            size, unique, overlap, acked, resumed = self.baseline[i]
            row = dict(payload=self.payload[i] - size)
            if s.valid and not self.was_closed:
                longest = s.window_pause
                if s.waiting is not None:
                    longest = max(longest or 0, end - self.start - s.waiting)
                row.update(unique=s.unique-unique, overlap=s.overlap-overlap, confirmed=s.confirmed-acked,
                           resumed=s.resumed-resumed, ack_ms=None if longest is None else ms(longest))
                if not i:
                    row['data_ack'] = s.sample()
            directions.append(row)
        hello, reply = self.handshake()
        return dict(directions=directions, packets=self.count-self.before_count,
                    late=self.late-self.before_late, closed=self.closed is not None and not self.was_closed,
                    after_close=self.was_closed, syn_ack=self.rtt is not None and not self.had_pair,
                    hello=hello and not self.had_hello, reply=reply and not self.had_reply)

    def new_syn(self, seq):
        return self.closed is not None or self.syn_seq != seq

    def add_payload(self, side, size, now):
        if size:
            self.payload[side] += size
            if self.first[side] is None:
                self.first[side] = ms(now - self.start)
            self.last[side] = ms(now - self.start)

    def observe(self, side, flags, size, now, seq=None, ack=None, window=None, unknown=False,
                frame=None, offset=0):
        other = 1 - side
        self.count += 1
        self.last_seen = now
        elapsed = now - self.start
        paired = None
        if self.closed is not None:
            self.late += 1
            if flags & RST:
                self.resets[side] += 1
                self.after_fin[side] += any(t is not None for t in self.fin)
                if self.rst[side] is None:
                    self.rst[side] = ms(elapsed)
            return None
        if side == 0 and flags & (SYN | ACK) == SYN:
            self.syn_time, self.syn_seq = now, seq
            self.syns += 1
        elif (side == 1 and flags & (SYN | ACK | RST) == (SYN | ACK) and self.syn_time is not None
              and self.rtt is None and (seq is None or ack == (self.syn_seq + 1) & 0xffffffff)):
            paired = self.rtt = (now - self.syn_time) / 1e6
            if seq is not None:
                self.opening = Opening(self.syn_seq, seq)
                self.hello = ClientHello(self.syn_seq + 1, self.name_groups)
                self.server_hello = ServerHello(seq + 1)
                self.ssh = (ssh.Identification(self.syn_seq + 1), ssh.Identification(seq + 1, server=True))
        if size:
            if (self.opening and not side and not self.payload[0] and not unknown
                    and seq == (self.syn_seq + 1) & 0xffffffff and not flags & (SYN | RST)
                    and size <= 1460):
                self.first_segment = size
            self.add_payload(side, size, now)
            if self.opening and frame is not None and not flags & RST and self.closed is None:
                self.opening.observe(side, seq + bool(flags & SYN), frame, offset, size, elapsed)
                hello = self.server_hello if side else self.hello
                hello.feed(seq + bool(flags & SYN), frame, offset, size, elapsed)
                self.ssh[side].feed(seq + bool(flags & SYN), frame, offset, size, elapsed)
            if seq is not None and not unknown:
                direction = self.sequences[side]
                before = direction.unique
                direction.add(seq + bool(flags & SYN), size, elapsed)
                if direction.valid and direction.unique > before:
                    self.rates[side].add(direction.unique - before, elapsed)
        if unknown:
            self.approximate = True
            self.sequences[side].valid = False
        if ack is not None and flags & ACK and not flags & RST:
            self.sequences[other].acknowledge(ack, elapsed)
            if window == 0 and not flags & SYN:
                self.zero[side] += 1
        if flags & RST:
            self.resets[side] += 1
            self.after_fin[side] += any(t is not None for t in self.fin)
            if self.rst[side] is None:
                self.rst[side] = ms(elapsed)
        if flags & FIN and self.fin[side] is None:
            self.fin[side] = ms(elapsed)
        if self.closed is None and (flags & RST or None not in self.fin):
            self.closed = now
        return paired

    def report(self, now, *, continued=False, legacy=False, limited=False):
        end = now if self.closed is None else self.closed
        return dict(packets=self.count, syns=self.syns, paired=self.rtt is not None,
                    connection=self.number, interval=None if legacy else self.interval(end),
                    syn_rtt_ms=None if self.rtt is None else round(self.rtt, 3),
                    age_ms=None if legacy else ms(end - self.start),
                    tls=self.opening.report(self.payload) if self.opening else None,
                    hello_features=self.hello.report() if self.hello else None,
                    server_features=self.server_hello.report() if self.server_hello else None,
                    ssh=ssh.describe(self.ssh),
                    first_segment=self.first_segment,
                    rate_model=None if legacy else [r.report() if s.valid else None
                                                     for r, s in zip(self.rates, self.sequences)],
                    continued=continued, legacy=legacy,
                    limited=limited, approximate=self.approximate, payload=self.payload.copy(),
                    first_ms=self.first.copy(), last_ms=self.last.copy(), fin_ms=self.fin.copy(),
                    rst_ms=self.rst.copy(), resets=self.resets.copy(), after_fin=self.after_fin.copy(),
                    zero=None if legacy else self.zero.copy(),
                    progress=None if legacy else [s.report(end - self.start) for s in self.sequences])


def legacy_report(packets, duration, limited):
    """Older histories have flags and lengths but no SEQ/ACK or per-flow tail."""
    track = Progress(packets[0]['capture_elapsed_ns'])
    for p in packets:
        flags = p['tcp_flags']
        bits = flags['syn'] * SYN | flags['ack'] * ACK | flags['fin'] * FIN | flags['rst'] * RST
        track.observe(DIRECTIONS.index(p['direction']), bits, p['tcp_payload_bytes'], p['capture_elapsed_ns'])
    return track.report(duration, legacy=True, limited=limited)


def one_way(row):
    return row['paired'] and row['payload'][0] > 0 and row['payload'][1] == 0


def summarize(data):
    """Group by the same anonymous, window-local numbers as the classifier."""
    nodes = {}
    for number, peer in enumerate(data['peers'], 1):
        flows = {}
        legacy = defaultdict(list)
        for flow in peer['flows']:
            if flow['transport'] == 'tcp':
                flows[flow['flow_id']] = flow.get('tcp_progress')
        if None in flows.values():
            for packet in peer['packets']:
                if packet['transport'] == 'tcp':
                    legacy[packet['flow_id']].append(packet)
            for fid, packets in legacy.items():
                if flows[fid] is None and all('tcp_payload_bytes' in p and p.get('tcp_flags') for p in packets):
                    cut = len(packets) >= 96 or data['samples'] >= 12288
                    flows[fid] = legacy_report(packets, peer['capture_duration_ns'], cut)
        nodes[number] = {fid: row for fid, row in flows.items() if row is not None}
    return nodes
