"""Count observed first ClientHellos per group in the preceding minute."""
from collections import Counter, deque
import hashlib
import threading
import time


class ClientHelloWindow:
    WINDOW_NS = 60_000_000_000

    def __init__(self, capacity=4096, clock=time.monotonic_ns):
        if capacity < 1:
            raise ValueError('capacity must be positive')
        self._capacity = capacity
        self._clock = clock
        self._start = clock()
        self._last_evicted = None
        self._events = deque()
        self._counts = Counter()
        self._lock = threading.Lock()

    def _remove_oldest(self):
        timestamp, key = self._events.popleft()
        self._counts[key] -= 1
        if not self._counts[key]:
            del self._counts[key]
        return timestamp

    def observe(self, source_ip, listen_port, metadata):
        if metadata is None:
            return {'count': None, 'status': 'unavailable_hello'}
        if metadata['sni'] is None:
            return {'count': None, 'status': 'unavailable_sni'}
        # Only the outer SNI is available, including when ECH was offered.
        name = hashlib.sha256(metadata['sni'].encode('ascii')).digest()
        key = (source_ip, listen_port, name, metadata['fingerprint'])
        with self._lock:
            now = self._clock()
            cutoff = now - self.WINDOW_NS
            while self._events and self._events[0][0] <= cutoff:
                self._remove_oldest()
            if len(self._events) == self._capacity:
                self._last_evicted = self._remove_oldest()
            self._events.append((now, key))
            self._counts[key] += 1
            # A global eviction watermark keeps keys and observations bounded.
            # During loss the lower-bound designation applies to every group.
            complete = cutoff >= self._start and (self._last_evicted is None or self._last_evicted <= cutoff)
            return {'count': self._counts[key], 'status': 'complete' if complete else 'lower_bound'}
