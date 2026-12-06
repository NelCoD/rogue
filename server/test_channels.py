"""Datagram-channel admission, queue isolation and shutdown without root."""
import asyncio
from contextlib import contextmanager
from unittest.mock import Mock
import socket
import struct
import unittest

import gateway
from test_gateway import udp_packet


def reader(payload):
    stream = asyncio.StreamReader()
    stream.feed_data(payload)
    stream.feed_eof()
    return stream


class DatagramTests(unittest.IsolatedAsyncioTestCase):
    async def test_single_use_proof_and_teardown(self):
        pair = gateway.DatagramChannel()
        pair.offer(b'a' * 32)
        wrong = Mock()
        await pair.attach(reader(b'b' * 32), wrong)
        wrong.write.assert_not_called()
        self.assertFalse(pair.ready.is_set())
        writer = Mock()
        task = asyncio.create_task(pair.attach(reader(b'a' * 32), writer))
        try:
            await asyncio.wait_for(pair.ready.wait(), 1)
            writer.write.assert_called_once_with(b'ROGUE-UDP-1\n')
            replay = Mock()
            await pair.attach(reader(b'a' * 32), replay)
            replay.write.assert_not_called()
            with self.assertRaises(ValueError):
                pair.offer(b'c' * 32)
        finally:
            pair.close()
            await asyncio.wait_for(task, 1)
        writer.transport.abort.assert_called_once()

    async def test_proof_cannot_cross_session_boundary(self):
        first = gateway.DatagramChannel()
        old = Mock()
        waiting = asyncio.create_task(first.attach(reader(b'p' * 32), old))
        await asyncio.sleep(0)
        first.close()
        second = gateway.DatagramChannel()
        second.offer(b'p' * 32)
        await asyncio.wait_for(waiting, 1)
        old.write.assert_not_called()
        self.assertFalse(second.ready.is_set())

    async def test_peer_reads_fragmented_request_and_rejects_misrouting(self):
        pair = gateway.DatagramChannel()
        primary = asyncio.StreamReader()
        run = asyncio.create_task(gateway.receive_packets(primary, -1, pair))
        primary.feed_data(b'\0')
        await asyncio.sleep(0)
        primary.feed_data(b'\0' + bytes(range(32)))
        await asyncio.wait_for(pair.offered.wait(), 1)
        self.assertEqual(pair.token, bytes(range(32)))
        data = udp_packet(gateway.PEER, '10.0.0.1')
        primary.feed_data(struct.pack('!H', len(data)) + data)
        with self.assertRaisesRegex(ValueError, 'wrong channel'):
            await asyncio.wait_for(run, 1)
        tcp = data[:9] + b'\x06' + data[10:]
        with self.assertRaisesRegex(ValueError, 'wrong channel'):
            await gateway.receive_packets(reader(struct.pack('!H', len(tcp)) + tcp), -1, pair, udp=True)
        for cfg, aux in [(None, False), (pair, True)]:
            with self.assertRaisesRegex(ValueError, 'frame length'):
                await gateway.receive_packets(reader(bytes(34)), -1, cfg, udp=aux)

    async def test_congested_tcp_queue_does_not_block_udp(self):
        pair = gateway.DatagramChannel()
        pair.ready.set()
        for _ in range(pair.queues[0].maxsize):
            pair.enqueue(0, b'old')
        with self.socket_pair() as (tun, kernel):
            tun.setblocking(False)
            udp = udp_packet('10.0.0.1', gateway.PEER)
            tcp = udp[:9] + b'\x06' + udp[10:]
            kernel.send(tcp)
            kernel.send(udp)
            task = asyncio.create_task(gateway.send_packets(tun.fileno(), Mock(), pair))
            try:
                frame = await asyncio.wait_for(pair.queues[1].get(), 1)
                self.assertEqual(frame, struct.pack('!H', len(udp)) + udp)
                self.assertEqual(pair.drops, [1, 0])
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_auxiliary_eof_ends_both_directions(self):
        with self.socket_pair() as (tun, kernel):
            tun.setblocking(False)
            pair = gateway.DatagramChannel()
            pair.offer(b'j' * 32)
            task = asyncio.create_task(pair.attach(reader(b'j' * 32), Mock()))
            try:
                with self.assertRaises(asyncio.IncompleteReadError):
                    await asyncio.wait_for(gateway.relay(asyncio.StreamReader(), Mock(), tun.fileno(), pair), 1)
            finally:
                pair.close()
                await asyncio.wait_for(task, 1)

    @staticmethod
    @contextmanager
    def socket_pair():
        first, second = socket.socketpair(type=socket.SOCK_DGRAM)
        with first, second:
            yield first, second
