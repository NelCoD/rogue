"""Recognize only the first clear TLS record at each TCP stream origin.

No decryption, arbitrary-offset search or application data retention. The
short-lived prefix is never part of a snapshot. See RFC 8446 sections 4 and 5.
"""
from dataclasses import dataclass, field

HEADER = 11  # record header, handshake header, legacy_version
MAX_RECORD = 1 << 14


def server_name_extension(data, length):
    """True/False only on a visible extension header or complete list, else unknown.

    Only walk field lengths in this packet. Never copy or decode a name.
    """
    end = 9 + length
    if end > 5 + int.from_bytes(data[3:5], 'big') or len(data) < 44:
        return None
    limit = min(len(data), end)
    pos = 43
    for width, minimum, maximum, multiple in ((1, 0, 32, 1), (2, 2, 65534, 2), (1, 1, 255, 1)):
        if pos + width > limit:
            return None
        size = int.from_bytes(data[pos:pos + width], 'big')
        if not minimum <= size <= maximum or size % multiple:
            return None
        pos += width + size
    if pos == end and pos <= limit:
        return False
    if pos + 2 > limit:
        return None
    size = int.from_bytes(data[pos:pos + 2], 'big')
    pos += 2
    if pos + size != end:
        return None
    while pos < end:
        if pos + 4 > limit:
            return None
        kind = int.from_bytes(data[pos:pos+2], 'big')
        size = int.from_bytes(data[pos+2:pos+4], 'big')
        pos += 4 + size
        if pos > end:
            return None
        if kind == 0:
            return True if size >= 6 else None
    return False if limit == end else None


@dataclass
class Prefix:
    """At most the first 11 bytes, filled by TCP sequence offset, in memory."""
    origin: int
    at: int | None = None
    state: str = 'empty'
    buf: bytearray = field(default_factory=lambda: bytearray(HEADER), repr=False)
    mask: int = 0

    def finish(self, state):
        self.state = state
        self.buf.clear()

    def feed(self, seq, frame, offset, size, elapsed, side):
        if self.state not in ('empty', 'partial'):
            return None
        start = (seq - self.origin) & 0xffffffff
        self.state = 'partial'
        if start >= HEADER or offset >= len(frame):
            return None
        if start == 0 and self.at is None:
            self.at = elapsed
        for i in range(min(HEADER - start, size, len(frame) - offset)):
            pos = start + i
            byte = frame[offset + i]
            if self.mask & (1 << pos) and self.buf[pos] != byte:
                return self.finish('conflict')
            self.buf[pos] = byte
            self.mask |= 1 << pos
        if self.mask & 31 != 31:
            return None
        kind, major, minor = self.buf[:3]
        length = int.from_bytes(self.buf[3:5], 'big')
        if major != 3 or minor not in (1, 2, 3) or not 1 <= length <= MAX_RECORD:
            return self.finish('other')
        if kind == 21 and side == 1 and length == 2:
            if self.mask & 127 == 127:
                self.finish('alert' if self.buf[5] in (1, 2) else 'other')
            return None
        if kind != 22:
            return self.finish('other')
        if length < 6:
            return self.finish('fragment')
        if self.mask != (1 << HEADER) - 1:
            return None
        message_size = int.from_bytes(self.buf[6:9], 'big')
        if (self.buf[5] != 1 + side or self.buf[9] != 3 or self.buf[10] not in (1, 2, 3)
                or not (38 if side else 41) <= message_size <= (65607 if side else 131396)):
            return self.finish('other')
        self.finish('server' if side else 'client')
        if not side and not start:
            return server_name_extension(memoryview(frame)[offset:offset + min(size, 256)], message_size)
        return None


class Opening:
    def __init__(self, client_seq, server_seq):
        self.ends = (Prefix(client_seq + 1), Prefix(server_seq + 1))
        self.server_name = None

    def observe(self, side, seq, frame, offset, size, elapsed):
        end = self.ends[side]
        if end.state in ('empty', 'partial'):
            presence = end.feed(seq, frame, offset, size, elapsed, side)
            if presence is not None:
                self.server_name = presence

    def report(self, payload):
        client, server = self.ends
        start = client.at if client.state == 'client' else None
        reply = server.at if server.state in ('server', 'alert') else None
        delay = None
        if start is not None and reply is not None and reply >= start:
            delay = round((reply - start) / 1e6, 2)
        return dict(client='partial' if payload[0] and client.state == 'empty' else client.state,
                    server='partial' if payload[1] and server.state == 'empty' else server.state,
                    server_name_extension=self.server_name,
                    client_ms=None if start is None else round(start / 1e6, 2),
                    reply_ms=None if reply is None else round(reply / 1e6, 2),
                    delay_ms=delay)
