"""Bounded TCP-origin reassembly of the first clear TLS handshake in each direction."""
import hashlib
import re
import secrets
import struct

LIMIT = 8192
MAX_RECORDS = 8
RETRY = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')


def display_name(name):
    """Only print safe ASCII hostnames. No IP literals or terminal control characters."""
    if not isinstance(name, str) or not 1 <= len(name) <= 253 or not re.search('[a-zA-Z]', name):
        return None
    if all(re.fullmatch('[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
           for label in name.split('.')):
        return name


def vector(data, pos, width, minimum=0, maximum=65535):
    if pos + width > len(data):
        raise ValueError
    n = int.from_bytes(data[pos:pos+width], 'big')
    pos += width
    if not minimum <= n <= maximum or pos+n > len(data):
        raise ValueError
    return data[pos:pos+n], pos+n


class NameGroups:
    """Neither names nor digests enter a snapshot. Optional live display only."""
    def __init__(self, reveal=False):
        self.key = secrets.token_bytes(16)
        self.ids = {}
        self.names = {} if reveal else None

    def group(self, name):
        tag = hashlib.blake2s(bytes(name).lower(), key=self.key, digest_size=16).digest()
        if tag not in self.ids and len(self.ids) < 512:
            self.ids[tag] = len(self.ids) + 1
            if self.names is not None:
                plain = display_name(bytes(name).decode('ascii', 'replace'))
                if plain:
                    self.names[self.ids[tag]] = plain
        return self.ids.get(tag)


def extensions(body, pos):
    ext = {}
    if pos < len(body):
        block, pos = vector(body, pos, 2)
        if pos != len(body):
            raise ValueError
        off = 0
        while off < len(block):
            kind = int.from_bytes(block[off:off+2], 'big')
            if kind in ext:
                raise ValueError
            ext[kind], off = vector(block, off+2, 2)
    return ext


def server_features(body):
    if len(body) < 38 or body[0] != 3 or body[1] not in (1, 2, 3):
        raise ValueError
    _, pos = vector(body, 34, 1, maximum=32)
    if pos + 3 > len(body):
        raise ValueError
    ext = extensions(body, pos + 3)
    retry = body[2:34] == RETRY
    version = ('1.0', '1.1', '1.2')[body[1] - 1]
    if 43 in ext:
        if body[1] != 3 or body[pos+2] != 0 or len(ext[43]) != 2:
            raise ValueError
        version = '1.3' if ext[43] == b'\x03\x04' else None
    if retry and version != '1.3':
        raise ValueError
    return dict(state='retry' if retry else 'parsed', version=version,
                cipher_suite=bytes(body[pos:pos+2]).hex(), hello_bytes=len(body)+4)


def features(body, groups):
    if len(body) < 41 or body[0] != 3 or body[1] not in (1, 2, 3):
        raise ValueError
    _, pos = vector(body, 34, 1, maximum=32)
    ciphers, pos = vector(body, pos, 2, 2)
    if len(ciphers) % 2:
        raise ValueError
    _, pos = vector(body, pos, 1, 1)
    ext = extensions(body, pos)
    hostname = None
    if 0 in ext:
        names, end = vector(ext[0], 0, 2, 1)
        if end != len(ext[0]):
            raise ValueError
        # A host_name entry has a nonempty length-prefixed value.
        hostname, end = vector(names, 1, 2, 1)
        if names[0] != 0 or end != len(names):
            raise ValueError
    h2 = False
    if 16 in ext:
        protocols, end = vector(ext[16], 0, 2, 2)
        if end != len(ext[16]):
            raise ValueError
        p = 0
        while p < len(protocols):
            name, p = vector(protocols, p, 1, 1)
            h2 |= name == b'h2'
    tls13 = False
    if 43 in ext:
        versions, end = vector(ext[43], 0, 1, 2)
        if end != len(ext[43]) or len(versions) % 2:
            raise ValueError
        tls13 = any(v == 0x304 for v, in struct.iter_unpack('!H', versions))
    cohort = groups.group(hostname) if groups and hostname is not None else None
    return dict(state='parsed', sni=hostname is not None, sni_group=cohort,
                sni_bytes=len(hostname) if hostname is not None else 0, ech_extension=0xfe0d in ext,
                offers_h2=h2, offers_tls13=tls13, hello_bytes=len(body)+4, extensions=len(ext))


def parse(data, groups=None, *, server=False):
    """The first handshake may span multiple complete TLSPlaintext records."""
    pos, msg = 0, bytearray()
    for _ in range(MAX_RECORDS):
        if len(data) < pos+5:
            return None
        if data[pos:pos+2] != b'\x16\x03' or data[pos+2] not in (1, 2, 3):
            return dict(state='other')
        size = int.from_bytes(data[pos+3:pos+5], 'big')
        if not 1 <= size <= 16384:
            raise ValueError
        pos += 5
        msg.extend(data[pos:pos+size])
        if len(msg) >= 4:
            if msg[0] != (2 if server else 1):
                return dict(state='other')
            end = 4 + int.from_bytes(msg[1:4], 'big')
            if end > LIMIT:
                return dict(state='limit')
            if len(msg) >= end:
                body = memoryview(msg)[4:end]
                return server_features(body) if server else features(body, groups)
        pos += size
        if len(data) < pos:
            return None
    return dict(state='limit')


class StreamPrefix:
    """Bounded reassembly from a known TCP origin, with no arbitrary-offset search."""

    def __init__(self, origin, limit):
        self.origin = origin
        self.limit = limit
        self.result = None
        self.buf = bytearray()
        self.seen = bytearray()
        self.attempts = 0
        self.at = None

    def finish(self, result):
        self.result = result
        self.buf.clear()
        self.seen.clear()

    def feed(self, seq, frame, offset, size, elapsed=None):
        if self.result:
            return
        start = (seq - self.origin) & 0xffffffff
        self.attempts += 1
        if self.attempts > 32:
            return self.finish(dict(state='limit'))
        if start >= self.limit:
            return
        chunk = memoryview(frame)[offset:offset+min(size, self.limit-start)]
        if not chunk:
            return
        if start == 0 and chunk and self.at is None:
            self.at = elapsed
        end = start + len(chunk)
        if end > len(self.buf):
            gap = bytes(end-len(self.buf))
            self.buf.extend(gap)
            self.seen.extend(gap)
        if any(self.seen[start:end]) and any(self.seen[i] and self.buf[i] != b
                                              for i, b in enumerate(chunk, start)):
            return self.finish(dict(state='conflict'))
        self.buf[start:end] = chunk
        self.seen[start:end] = b'\x01' * len(chunk)
        stop = self.seen.find(0)
        try:
            result = self.parse(self.buf if stop == -1 else self.buf[:stop], elapsed)
        except ValueError:
            result = dict(state='invalid')
        if result:
            self.finish(result)
        elif stop == -1 and len(self.buf) == self.limit:
            self.finish(dict(state='limit'))

    def report(self):
        return self.result.copy() if self.result else dict(state='partial' if self.attempts else 'empty')


class ClientHello(StreamPrefix):
    server = False

    def __init__(self, origin, groups=None):
        super().__init__(origin, LIMIT)
        self.groups = groups

    def parse(self, data, elapsed):
        return parse(data, self.groups, server=self.server)

    def report(self):
        row = super().report()
        if row['state'] in ('parsed', 'retry') and self.at is not None:
            row['at_ms'] = round(self.at / 1e6, 3)
        return row


class ServerHello(ClientHello):
    server = True
