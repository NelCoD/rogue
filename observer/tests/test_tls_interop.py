"""Independent TLS endpoint checks using OpenSSL's in-memory BIOs. No sockets."""
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial  # Adds the same local dependencies as the Windows CLI.
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_tspu import window
from test_tls_repetitions import connect, segment, MS
from traffic_detection.hello import ClientHello, ServerHello
from traffic_detection.tspu import inspect
from trial_opening import opening
from trial_selection import candidates, version_conflict

HOSTNAME = 'only-in-memory.invalid'
ADDRESS = '192.0.2.10'


def contexts(version, h2):
    """Ephemeral self-signed fixture trusted just by this pair of test endpoints."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOSTNAME)])
    now = datetime.now(timezone.utc)
    alt = x509.SubjectAlternativeName([x509.DNSName(HOSTNAME),x509.IPAddress(ipaddress.ip_address(ADDRESS))])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=1)).add_extension(alt, critical=False)
            .sign(key,hashes.SHA256()))
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    for endpoint in (client,server):
        endpoint.minimum_version = version
        endpoint.maximum_version = version
    client.set_alpn_protocols(['h2','http/1.1'] if h2 else ['http/1.1'])
    server.set_alpn_protocols(['http/1.1'])
    pem = cert.public_bytes(serialization.Encoding.PEM)
    client.load_verify_locations(cadata=pem.decode('ascii'))
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp)/'temporary-test-chain.pem'
        fixture.write_bytes(pem + key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        server.load_cert_chain(fixture)
    return client, server


def handshake(contexts, name):
    read, write = [ssl.MemoryBIO(),ssl.MemoryBIO()], [ssl.MemoryBIO(),ssl.MemoryBIO()]
    peers = [contexts[0].wrap_bio(read[0],write[0],server_hostname=name),
             contexts[1].wrap_bio(read[1],write[1],server_side=True)]
    wire = [[],[]]
    done = [False,False]
    for _ in range(10):
        for side, peer in enumerate(peers):
            if done[side]:
                continue
            try:
                peer.do_handshake()
                done[side] = True
            except ssl.SSLWantReadError:
                pass
            if data := write[side].read():
                wire[side].append(data)
                read[1-side].write(data)
        if all(done):
            break
    if not all(done):
        raise AssertionError('TLS test peers did not finish')
    name = peers[0].cipher()[0]
    suite = next(c['id'] & 0xffff for c in contexts[0].get_ciphers() if c['name']==name)
    return peers, f'{suite:04x}', [messages[0] for messages in wire]


def replay(wire, reorder):
    w = window(tcp_port=4433)
    connect(w)
    tick = 2
    for side, stream in enumerate(wire):
        offsets = list(range(0,len(stream),257))
        if reorder:
            offsets.reverse()
        for pos in offsets:
            tick += 1
            w.ingest(segment(100, bool(side), payload=stream[pos:pos+257],pos=pos),tick*MS)
    data = w.snapshot(200*MS)
    o = opening(dict(connect_utc=w.utc,ready_ms=150,stop_ms=10),inspect([data]))
    return data, o


class RealHello(unittest.TestCase):
    def test_compare_to_negotiated_values_with_sni_ip_and_alpn(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for h2 in (False, True):
                pair = contexts(version, h2)
                for name in (HOSTNAME, ADDRESS):
                    with self.subTest(version=version, h2=h2, name=name), patch('socket.socket') as sock:
                        peers, suite, wire = handshake(pair, name)
                        self.assertEqual(peers[0].version(), peers[1].version())
                        self.assertEqual(peers[0].selected_alpn_protocol(), 'http/1.1')
                        for reorder in (False,True):
                            data, o = replay(wire,reorder)
                            self.assertEqual(o['coverage'],'observed')
                            f, = o['connections']
                            self.assertTrue(f['complete'])
                            self.assertFalse(f['version_conflict'])
                            self.assertEqual(f['selected_tls'],peers[0].version().removeprefix('TLSv'))
                            self.assertEqual(f['cipher_suite'],suite)
                            self.assertEqual(f['offers_h2'],h2)
                            self.assertNotIn('selected_alpn', f)
                            self.assertEqual(f['sni'],name==HOSTNAME)
                            self.assertEqual(f['offers_tls13'],version==ssl.TLSVersion.TLSv1_3)
                            for token in (HOSTNAME, ADDRESS, HOSTNAME.encode().hex(), wire[0].hex()):
                                self.assertNotIn(token,json.dumps([data,o]))
                        sock.assert_not_called()

    def test_prefix_gaps_in_actual_records_cannot_establish_absence(self):
        _, _, wire = handshake(contexts(ssl.TLSVersion.TLSv1_3,True), HOSTNAME)
        for cls, stream in zip((ClientHello, ServerHello), wire):
            for pos in (0, 3, 5, 11, 55):
                reader = cls(0xfffffffa)
                if pos:
                    reader.feed(0xfffffffa,stream,0,pos)
                reader.feed((0xfffffffa+pos+1)&0xffffffff,stream,pos+1,len(stream)-pos-1)
                self.assertNotIn('sni',reader.report())
                self.assertNotIn('version',reader.report())
                reader.feed((0xfffffffa+pos)&0xffffffff,stream,pos,1)
                self.assertEqual(reader.report()['state'],'parsed')
                self.assertFalse(reader.buf or reader.seen)

    def test_observed_conflict_excludes_all_windows_but_unknown_is_not_conflict(self):
        _, _, wire = handshake(contexts(ssl.TLSVersion.TLSv1_3, False), HOSTNAME)
        data, _ = replay(wire,False)
        tcp = data['peers'][0]['flows'][0]['tcp_progress']
        ch, sh = tcp['hello_features'],tcp['server_features']
        self.assertFalse(version_conflict(None,sh))
        self.assertFalse(version_conflict(dict(state='parsed'),sh))
        ch['offers_tls13'] = False
        self.assertTrue(version_conflict(ch,sh))
        self.assertIn('version_conflict',next(candidates([data])).common)


if __name__ == '__main__':
    unittest.main()
