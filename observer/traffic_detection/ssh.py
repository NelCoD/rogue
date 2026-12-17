"""Passive SSH-2 identification and first packet headers (RFC 4253 §§4–7).

Keep only protocol versions, lengths and observation times. Never emit software
names, comments, preamble, cookies, algorithm lists or key material.
"""
import re

from traffic_detection.hello import StreamPrefix

MAX_PREAMBLE = 1024
MAX_LINE = 255
HEADER = 6  # uint32 length, padding length, message number
IDENT = re.compile(rb'SSH-(2\.0|1\.99)-[!-~]+(?: [^\x00-\x1f\x7f]*)?(\r?\n)')


class Identification(StreamPrefix):
    def __init__(self, origin, *, server=False):
        super().__init__(origin, MAX_LINE + HEADER + (MAX_PREAMBLE if server else 0))
        self.server = server
        self.ident = None
        self.end = None

    def parse(self, data, elapsed):
        observed_ms = None if elapsed is None else round(elapsed/1e6, 3)
        if self.end is None:
            pos = 0
            while True:
                # Only a server may send complete lines before its version.
                lf = data.find(b'\n', pos)
                if data.startswith(b'SSH-', pos):
                    break
                if not self.server:
                    return None if b'SSH-'.startswith(data) else dict(state='other')
                line = data[pos:] if lf < 0 else data[pos:lf]
                if b'\0' in line or (line and line[0] < 32 and line[0] != 13):
                    return dict(state='other')
                if lf < 0:
                    return None if len(data) <= MAX_PREAMBLE+3 else dict(state='limit')
                pos = lf + 1
                if pos > MAX_PREAMBLE:
                    return dict(state='limit')
            if lf < 0:
                return None if len(data)-pos < MAX_LINE else dict(state='invalid')
            length = lf+1-pos
            match = IDENT.fullmatch(data, pos, lf+1)
            if not match or length > MAX_LINE:
                return dict(state='invalid')
            version, newline = match.groups()
            if ((version == b'1.99' and not self.server) or
                    (version == b'2.0' and newline != b'\r\n')):
                return dict(state='invalid')
            self.end = lf+1
            self.ident = dict(version=version.decode('ascii'), identification_bytes=length,
                              identification_ms=observed_ms)
        if len(data) < self.end + HEADER:
            return None
        header = data[self.end:self.end+HEADER]
        packet = int.from_bytes(header[:4], 'big') + 4
        padding, message = header[4:]
        # Cleartext framing only. KEXINIT has a cookie, ten name-lists (at
        # least eight nonempty), a boolean and a reserved uint32.
        if (message != 20 or padding < 4 or packet % 8 or packet > 35000
                or packet - 5 - padding < 70):
            return dict(state='identification')
        return dict(state='kexinit', kexinit_ms=observed_ms, packet_bytes=packet)

    def report(self):
        row = super().report()
        if self.ident and row['state'] != 'conflict':
            row.update(self.ident)
        return row


def describe(ends):
    if not ends:
        return None
    client, server = (end.report() for end in ends)
    if not (client.get('version') or server.get('version')):
        return None
    return dict(client=client, server=server,
                identified=bool(client.get('version') and server.get('version')),
                kexinit=client['state'] == server['state'] == 'kexinit')
