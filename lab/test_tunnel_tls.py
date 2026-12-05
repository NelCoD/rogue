"""Use real TLS records and a disposable identity to check the tunnel's privacy policy."""

import asyncio
from contextlib import nullcontext
from dataclasses import dataclass
import importlib.util
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import AsyncMock, Mock, patch

from tls_identity_observer import ClientCertificateObserver
from tunnel_tls import server_context, tunnel_client_context

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server import gateway


@dataclass
class TLSExchange:
    peer: ssl.SSLObject
    exit_node: ssl.SSLObject
    uplink: bytearray
    server_out: ssl.MemoryBIO
    client_in: ssl.MemoryBIO


def handshake(client, server, name='localhost'):
    """Return both authenticated endpoints and the bytes visible on the client uplink."""
    client_in, client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = client.wrap_bio(client_in, client_out, server_hostname=name)
    exit_node = server.wrap_bio(server_in, server_out, server_side=True)
    uplink = bytearray()
    for _ in range(12):
        for endpoint in (peer, exit_node):
            try:
                endpoint.do_handshake()
            except ssl.SSLWantReadError:
                pass
        outgoing = client_out.read()
        uplink.extend(outgoing)
        server_in.write(outgoing)
        client_in.write(server_out.read())
        if peer.version() and exit_node.version():
            return TLSExchange(peer, exit_node, uplink, server_out, client_in)
    raise AssertionError('TLS handshake did not finish in memory')


class TunnelTLS(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name) / 'pki'
        provision = Path(gateway.__file__).with_name('provision.py')
        subprocess.run([sys.executable, provision, 'init', root, 'localhost'],
                       check=True, capture_output=True)
        cls.server_dir = root / 'runtime'
        cls.client_dir = root / 'peer'
        for extension in ('crt', 'key'):
            (cls.client_dir / ('client.' + extension)).symlink_to('peer.' + extension)
            (cls.server_dir / ('https.' + extension)).symlink_to('server.' + extension)
        cls.der = ssl.PEM_cert_to_DER_cert((cls.client_dir / 'peer.crt').read_text())

    def assert_server_records(self, tls, expected, count):
        wire = tls.server_out.read()
        tls.client_in.write(wire)
        plaintext = []
        while wire:
            self.assertEqual(wire[:3], b'\x17\x03\x03')
            size = int.from_bytes(wire[3:5], 'big')
            self.assertGreater(size, 0)
            self.assertLessEqual(5 + size, len(wire))
            wire = wire[5 + size:]
            plaintext.append(tls.peer.read(16384))
        self.assertEqual(len(plaintext), count)
        self.assertEqual(b''.join(plaintext), expected)

    def test_device_certificate_visible_in_legacy_mtls_and_encrypted_in_tunnel(self):
        for variant in ('legacy', 'tunnel', 'vps'):
            with self.subTest(variant=variant):
                legacy = variant == 'legacy'
                client = tunnel_client_context(self.client_dir)
                server = (gateway.tls_context(self.server_dir) if variant == 'vps'
                          else server_context(client_cert=True, directory=self.server_dir))
                if legacy:
                    # Reference handshake under the previous policy with a TLS 1.2 peer.
                    client.minimum_version = server.minimum_version = ssl.TLSVersion.TLSv1_2
                    server.maximum_version = ssl.TLSVersion.TLSv1_2
                tls = handshake(client, server)
                self.assertEqual(tls.peer.version(), 'TLSv1.2' if legacy else 'TLSv1.3')
                self.assertEqual(tls.exit_node.getpeercert(binary_form=True), self.der)
                self.assertEqual(self.der in tls.uplink, legacy)
                observer = ClientCertificateObserver()
                for start in range(0, len(tls.uplink), 37):
                    observer.feed(tls.uplink[start:start + 37])
                self.assertIs(observer.visible, legacy)

    def test_each_endpoint_rejects_tls12_only_peer(self):
        for legacy_endpoint in ('client', 'server'):
            with self.subTest(legacy_endpoint=legacy_endpoint):
                client = tunnel_client_context(self.client_dir)
                server = server_context(client_cert=True, directory=self.server_dir)
                legacy = client if legacy_endpoint == 'client' else server
                legacy.minimum_version = legacy.maximum_version = ssl.TLSVersion.TLSv1_2
                with self.assertRaises(ssl.SSLError) as error:
                    handshake(client, server)
                self.assertEqual(error.exception.reason, 'UNSUPPORTED_PROTOCOL')

    def test_https_control_still_accepts_tls12_without_device_certificate(self):
        client = ssl.create_default_context(cafile=str(self.client_dir / 'ca.crt'))
        client.maximum_version = ssl.TLSVersion.TLSv1_2
        client.set_alpn_protocols(['http/1.1'])
        tls = handshake(client, server_context(https=True, directory=self.server_dir))
        self.assertEqual(tls.peer.version(), 'TLSv1.2')
        self.assertEqual(tls.peer.selected_alpn_protocol(), 'http/1.1')
        self.assertIsNone(tls.exit_node.getpeercert(binary_form=True))

    def test_nat_ticket_and_queued_tls_records(self):
        root = Path(__file__).resolve().parents[1]
        previous = root / 'research/rogue-baseline-20261115/source/lab/nat_poc/peer.py'
        current = root / 'lab/nat_poc/peer.py'
        for source, expect_ticket, expected_records in ((previous, True, 9), (current, False, 2)):
            with self.subTest(source=source):
                spec = importlib.util.spec_from_file_location('measured_nat', source)
                nat = importlib.util.module_from_spec(spec)
                with patch.dict(os.environ, {'GATEWAY_PREFIX': '10.251'}), \
                     patch.object(sys, 'path', [str(source.parent), *sys.path]):
                    spec.loader.exec_module(nat)

                # Exercise the policy the server applies at startup, stopping
                # before its TCP listener. Both arms use the same test identity.
                ctx = server_context(client_cert=True, directory=self.server_dir)
                with patch.object(nat, 'tun', return_value=os.open(os.devnull, os.O_RDONLY)), \
                     patch.object(nat.base, 'context', return_value=ctx), \
                     patch.object(nat.socket, 'socket', side_effect=StopIteration), self.assertRaises(StopIteration):
                    nat.main('server')
                tls = handshake(tunnel_client_context(self.client_dir), ctx)
                self.assertEqual(tls.exit_node.getpeercert(binary_form=True), self.der)
                self.assertFalse(tls.peer.session_reused)

                frames = []
                tun, kernel = socket.socketpair(type=socket.SOCK_DGRAM)
                with tun, kernel:
                    for index in range(9):
                        payload = bytes([index]) * 8
                        packet = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), index,
                                             0, 64, 1, 0, socket.inet_aton(nat.RESOURCE), socket.inet_aton(nat.APP)) + payload
                        kernel.send(packet)
                        frames.append(struct.pack('!H', len(packet)) + packet)
                    expected = b''.join(frames)
                    done = threading.Event()
                    sent = 0

                    def send(data):
                        nonlocal sent
                        sent += tls.exit_node.write(data)
                        if sent == len(expected):
                            done.set()

                    def finish(_count):
                        if not done.wait(3):
                            raise TimeoutError('NAT did not write the queued frames')
                        return b''

                    stream = Mock(sendall=send, recv=finish)
                    with patch.object(nat, 'print', create=True):
                        nat.relay(tun.fileno(), stream, 'server')
                    self.assertTrue(done.is_set())
                self.assert_server_records(tls, expected, expected_records)
                # OpenSSL processes post-handshake tickets when the client reads.
                self.assertEqual(tls.peer.session.has_ticket, expect_ticket)

    async def test_vps_tls_records_for_lone_packet_and_queued_burst(self):
        # Use the same nonblocking packet source, TLS engine, credentials and
        # framing for both policies. Queue packets before waking the TUN reader.
        for count in (1, 8, 9):
            packets = []
            for i in range(count):
                payload = bytes([i]) * (gateway.MTU - 28 if i % 2 else i + 1)
                body = struct.pack('!HHHH', 11000, 11001, len(payload) + 8, 0) + payload
                header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), i, 0, 64, 17,
                                     0, socket.inet_aton('1.2.3.4'), gateway.PEER_BYTES)
                packets.append(header + body)
            expected = b''.join(struct.pack('!H', len(packet)) + packet for packet in packets)
            for legacy, record_count in ((True, count), (False, (count + 7) // 8)):
                with self.subTest(packets=count, legacy=legacy):
                    tls = handshake(tunnel_client_context(self.client_dir), gateway.tls_context(self.server_dir))
                    tun, kernel = socket.socketpair(type=socket.SOCK_DGRAM)
                    policy = patch.object(gateway, 'MAX_PACKETS_PER_WRITE', 1) if legacy else nullcontext()
                    with tun, kernel, policy:
                        tun.setblocking(False)
                        tun.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
                        kernel.setblocking(False)
                        kernel.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
                        for packet in packets:
                            kernel.send(packet)
                        written = asyncio.Queue()
                        def write(data):
                            written.put_nowait(tls.exit_node.write(data))

                        writer = Mock(write=write, drain=AsyncMock())
                        sending = asyncio.create_task(gateway.send_packets(tun.fileno(), writer))
                        try:
                            sent = 0
                            while sent < len(expected):
                                sent += await asyncio.wait_for(written.get(), timeout=2)
                        finally:
                            sending.cancel()
                            await asyncio.gather(sending, return_exceptions=True)
                    self.assert_server_records(tls, expected, record_count)


if __name__ == '__main__':
    unittest.main()
