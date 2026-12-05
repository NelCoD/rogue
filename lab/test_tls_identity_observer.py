import unittest

from tls_identity_observer import ClientCertificateObserver


def record(kind, payload):
    return bytes([kind, 3, 3]) + len(payload).to_bytes(2, 'big') + payload


def handshake(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, 'big') + body


def certificate(*entries):
    chain = b''.join(len(entry).to_bytes(3, 'big') + entry for entry in entries)
    return handshake(11, len(chain).to_bytes(3, 'big') + chain)


HELLO = handshake(1, b'\x03\x03' + bytes(32) + b'\x00\x00\x02\xc0\x2f\x01\x00')
SWITCH = record(20, b'\x01')


class ClientIdentityTests(unittest.TestCase):
    def observe(self, wire, chunk=17):
        observer = ClientCertificateObserver()
        for offset in range(0, len(wire), chunk):
            observer.feed(wire[offset:offset + chunk])
        return observer

    def test_fragmented_record_headers_handshake_headers_and_chain(self):
        message = certificate(b'leaf', b'intermediate')
        chunks = [HELLO[:2], HELLO[2:] + message[:1], message[1:6], message[6:-2], message[-2:]]
        wire = b''.join(record(22, chunk) for chunk in chunks)
        for chunk in (1, 4, 17, len(wire)):
            self.assertIs(self.observe(wire + SWITCH, chunk).visible, True)

    def test_empty_chain_and_encrypted_records_do_not_expose_identity(self):
        encrypted = record(23, certificate(b'bytes inside ciphertext'))
        for tail in (record(22, certificate()), SWITCH + encrypted, encrypted):
            observer = self.observe(record(22, HELLO) + tail)
            self.assertIs(observer.visible, False)
            observer.feed(record(22, certificate(b'later')))
            self.assertIs(observer.visible, False)

    def test_unsupported_incomplete_or_inconsistent_framing_is_unknown(self):
        for tail in (b'', record(22, certificate(b'test'))[:-1], record(22, b'\x0b') + SWITCH,
                     record(22, handshake(11, b'\0\0\x05\0\0\x02a')),
                     record(22, handshake(11, b'\0\0\x03\0\0\0')),
                     record(22, handshake(2, b'server')), record(20, b'\x02'),
                     record(22, handshake(16, b'key') + certificate(b'late'))):
            self.assertIsNone(self.observe(record(22, HELLO) + tail).visible)
        self.assertIsNone(self.observe(record(22, certificate(b'midstream'))).visible)

    def test_byte_budget_stops_even_when_wire_contains_many_small_records(self):
        observer = ClientCertificateObserver()
        observer.feed(record(22, HELLO))
        padding = record(22, handshake(23, bytes(16000)))
        for _ in range(10):
            observer.feed(padding)
        self.assertTrue(observer.done)
        observer.feed(record(22, certificate(b'too late')))
        self.assertIsNone(observer.visible)


if __name__ == '__main__':
    unittest.main()
