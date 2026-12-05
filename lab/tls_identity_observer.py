"""Passively observe a nonempty plaintext TLS Certificate list on the client uplink."""


class ClientCertificateObserver:
    """Consume ordered bytes from ClientHello onward. Export only a tri-state flag.

    False means no client certificate was visible before encryption (or the list
    was empty). It says nothing about authentication inside the encrypted channel.
    Truncation, unsupported framing and the inspection limit leave visible unset.
    """

    MAX_WIRE = 128 * 1024

    def __init__(self):
        self.visible = None
        self.done = False
        self._hello_seen = False
        self._key_exchange_seen = False
        self._budget = self.MAX_WIRE
        self._records = bytearray()
        self._handshake = bytearray()

    def _finish(self, visible):
        self.visible = visible
        self.done = True
        self._records.clear()
        self._handshake.clear()

    @staticmethod
    def _certificate_list(body):
        # RFC 5246 section 7.4.2. Check the framing of every entry. There is
        # no need to decode DER, extract names or hash certificate contents.
        if len(body) < 3 or int.from_bytes(body[:3], 'big') != len(body) - 3:
            return None
        pos = 3
        while pos < len(body):
            if pos + 3 > len(body):
                return None
            size = int.from_bytes(body[pos:pos + 3], 'big')
            pos += 3
            if not size or size > len(body) - pos:
                return None
            pos += size
        return len(body) > 3

    def _read_handshakes(self):
        buf = self._handshake
        while len(buf) >= 4:
            kind = buf[0]
            size = int.from_bytes(buf[1:4], 'big')
            if kind not in (1, 11, 16, 23) or (not self._hello_seen and kind != 1):
                self._finish(None)
                return
            if size > self.MAX_WIRE:
                self._finish(None)
                return
            if len(buf) < 4 + size:
                return
            if kind == 1:  # Initial or retry ClientHello.
                if size < 41 or buf[4] != 3 or self._key_exchange_seen:
                    self._finish(None)
                    return
                self._hello_seen = True
            elif kind == 11:
                result = None if self._key_exchange_seen else self._certificate_list(buf[4:4 + size])
                self._finish(result)
                return
            elif kind == 16:
                self._key_exchange_seen = True
            del buf[:4 + size]

    def feed(self, data):
        if self.done:
            return
        size = min(len(data), self._budget)
        self._records.extend(memoryview(data)[:size])
        self._budget -= size
        buf = self._records
        pos = 0
        while len(buf) - pos >= 5:
            kind = buf[pos]
            size = int.from_bytes(buf[pos + 3:pos + 5], 'big')
            limit = 16640 if kind == 23 else 16384
            if (kind not in (20, 22, 23) or buf[pos + 1] != 3 or
                    buf[pos + 2] not in (0, 1, 2, 3) or not 0 < size <= limit):
                self._finish(None)
                return
            end = pos + 5 + size
            if len(buf) < end:
                break
            if kind == 22:
                self._handshake.extend(buf[pos + 5:end])
                self._read_handshakes()
            else:
                valid_boundary = self._hello_seen and not self._handshake
                if kind == 20:
                    valid_boundary = valid_boundary and size == 1 and buf[pos + 5] == 1
                self._finish(False if valid_boundary else None)
            if self.done:
                return
            pos = end
        del buf[:pos]
        if not self._budget:
            self._finish(None)
