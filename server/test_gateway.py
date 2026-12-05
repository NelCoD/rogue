import asyncio
import ipaddress
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock

import gateway


def udp_packet(source, destination, payload=b'test'):
    udp = struct.pack('!HHHH', 11000, 11001, 8 + len(payload), 0) + payload
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                       socket.inet_aton(source), socket.inet_aton(destination)) + udp


class PolicyTests(unittest.TestCase):
    def test_only_exact_fingerprint_is_an_enrollment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'peer.sha256'
            self.assertIsNone(gateway.load_pin(path))
            path.write_text('\n')
            self.assertIsNone(gateway.load_pin(path))
            path.write_text('AB' * 32 + '\n')
            self.assertEqual(gateway.load_pin(path), bytes.fromhex('ab' * 32))
            path.write_text('AB' * 31 + '\n')
            with self.assertRaises(ValueError):
                gateway.load_pin(path)

    def test_packet_direction_and_header(self):
        outgoing = udp_packet(gateway.PEER, '1.2.3.4')
        incoming = udp_packet('1.2.3.4', gateway.PEER)
        self.assertTrue(gateway.valid_packet(outgoing, from_peer=True))
        self.assertTrue(gateway.valid_packet(incoming, from_peer=False))
        self.assertFalse(gateway.valid_packet(incoming, from_peer=True))
        self.assertFalse(gateway.valid_packet(outgoing, from_peer=False))
        for packet in (b'', outgoing[:-1], outgoing + b'X', b'\x46' + outgoing[1:],
                       b'\x60' + outgoing[1:], outgoing[:9] + b'\x2f' + outgoing[10:]):
            with self.subTest(packet=packet):
                self.assertFalse(gateway.valid_packet(packet, from_peer=True))

    def test_private_exception_cannot_broaden_special_or_operator_exclusions(self):
        rules = gateway.nft_rules('172.21.1.0/24', '9.9.9.9/32', [ipaddress.IPv4Address('172.21.1.1')])
        allow = rules.index('ip daddr 172.21.1.0/24 accept')
        for protected in ('169.254.0.0/16', '9.9.9.9/32', '172.21.1.1/32'):
            self.assertLess(rules.index(protected), allow)
        self.assertGreater(rules.index('172.16.0.0/12'), allow)
        for network in ('0.0.0.0/0', '169.254.0.0/16', '::/0', '10.0.0.1/24'):
            with self.subTest(network=network), self.assertRaises(ValueError):
                gateway.nft_rules(network, '', [])


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_batch_is_bounded_and_respects_backpressure(self):
        tun, kernel = socket.socketpair(type=socket.SOCK_DGRAM)
        self.addCleanup(tun.close)
        self.addCleanup(kernel.close)
        tun.setblocking(False)
        kernel.setblocking(False)
        writes = asyncio.Queue()
        drained = asyncio.Event()
        writer = Mock()
        writer.write = writes.put_nowait
        writer.drain = drained.wait
        invalid = udp_packet('1.2.3.4', '10.253.240.3')
        packets = [udp_packet('1.2.3.4', gateway.PEER, bytes([i]))
                   for i in range(gateway.MAX_PACKETS_PER_WRITE + 1)]
        for packet in [invalid, *packets]:
            kernel.send(packet)
        frames = [struct.pack('!H', len(packet)) + packet for packet in packets]
        sending = asyncio.create_task(gateway.send_packets(tun.fileno(), writer))
        try:
            first = await asyncio.wait_for(writes.get(), 2)
            # Invalid packets count towards the read limit but never reach TLS.
            self.assertEqual(first, b''.join(frames[:gateway.MAX_PACKETS_PER_WRITE - 1]))
            await asyncio.sleep(0)
            self.assertTrue(writes.empty())
            drained.set()
            self.assertEqual(await asyncio.wait_for(writes.get(), 2), b''.join(frames[-2:]))
        finally:
            sending.cancel()
            await asyncio.gather(sending, return_exceptions=True)

    async def test_real_duplex_frames_and_cleanup(self):
        # Datagram sockets preserve the packet boundaries that TUN presents.
        tun, kernel = socket.socketpair(type=socket.SOCK_DGRAM)
        self.addCleanup(tun.close)
        self.addCleanup(kernel.close)
        tun.setblocking(False)
        kernel.setblocking(False)
        reader = asyncio.StreamReader()
        written = asyncio.Queue()
        writer = Mock()
        writer.write = written.put_nowait
        writer.drain = AsyncMock()
        task = asyncio.create_task(gateway.relay(reader, writer, tun.fileno()))
        try:
            to_kernel = udp_packet(gateway.PEER, '1.2.3.4')
            wrong_source = udp_packet('10.253.240.3', '1.2.3.4')
            for packet in (wrong_source, to_kernel):
                reader.feed_data(struct.pack('!H', len(packet)) + packet)
            self.assertEqual(await asyncio.wait_for(asyncio.get_running_loop().sock_recv(kernel, 1500), 2), to_kernel)
            from_kernel = udp_packet('1.2.3.4', gateway.PEER)
            kernel.send(from_kernel)
            self.assertEqual(await asyncio.wait_for(written.get(), 2), struct.pack('!H', len(from_kernel)) + from_kernel)
            reader.feed_data(struct.pack('!H', gateway.MTU + 1))
            with self.assertRaisesRegex(ValueError, 'frame length'):
                await asyncio.wait_for(task, 2)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


if __name__ == '__main__':
    unittest.main()
