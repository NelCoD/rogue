"""One physical Packet Monitor stream with a one-way change of phase.

Only control slots, anonymous packet metadata and ephemeral socket joins
cross the private pipe. Endpoints are fixed before the stream is opened.
"""
import threading
import time

import pktmon
from sensor import Window


class Phases:
    def __init__(self, local, peers, gateway, port, previous):
        self.local, self.gateway, self.port, self.previous = local, gateway, port, previous
        self.controls = [self.new_window(p, 443) for p in peers]
        first = self.controls[0]
        self.epoch = first.utc - first.start/1e9
        self.current = None
        self.end = None
        self.lock = threading.Lock()

    def new_window(self, peer, port, old=()):
        return Window(self.local, peer, adapter='physical', purpose='gateway',
                      tcp_port=port, previous_ports=old)

    def switch(self):
        with self.lock:
            if self.current is not None:
                raise ValueError('duplicate phase')
            self.current = self.new_window(self.gateway, self.port, self.previous)
            self.current.utc = self.epoch + self.current.start/1e9
            self.end = self.current.start

    def consume(self, frame, missed, ns):
        with self.lock:
            # Packet Monitor may deliver a record after the phase change.
            # Attribute it by capture time. Direct windows remain mutable
            # until the stream drains and never share state with the gateway.
            direct = self.end is None or ns < self.end
            for w in self.controls if direct else (self.current,):
                w.missed += missed
                if frame and (not direct or ns >= w.start):
                    w.ingest(frame, ns, nic=True)

    def rotate(self, now):
        with self.lock:
            if self.current is None or self.current.start != self.end or now-self.end < 5_000_000_000:
                return None
            first = self.current
            snapshot = first.snapshot(now, boundary='opening')
            self.current = first.rotate(now)
            return list(first.tcp_links.items()), snapshot


def collect(local, peers, gateway, port, previous, stop, switch, emit):
    phases = Phases(local, peers, gateway, port, previous)
    ready = False
    failed = True
    try:
        with pktmon.stream(local, phases.consume, prefix=2048) as errors:
            ready = True
            emit('ready', phases.epoch)
            pulse = time.monotonic() + 1
            while not stop.wait(.02):
                if errors:
                    raise errors[0]
                if switch.is_set() and phases.current is None:
                    phases.switch()
                    emit('opening_ready', None)
                if result := phases.rotate(time.monotonic_ns()):
                    emit('links', result[0])
                    emit('final', result[1])
                if time.monotonic() >= pulse:
                    emit('pulse', None)
                    pulse = time.monotonic() + 1
        if errors:
            raise errors[0]
        failed = False
    finally:
        if ready:
            now = time.monotonic_ns()
            if not failed and (result := phases.rotate(now)):
                emit('links', result[0])
                emit('final', result[1])
            w = phases.current
            if w is not None:
                emit('links', list(w.tcp_links.items()))
                emit('final', w.snapshot(now, failed=failed, boundary='stopped'))
            for slot, w in enumerate(phases.controls):
                emit('direct', [slot, list(w.tcp_links.items()),
                                w.snapshot(phases.end or now, failed=failed, boundary='stopped')])
