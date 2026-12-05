import argparse
import socket
import threading
import unittest

import udp_impair


class SequenceRandom:
    def __init__(self, values):
        self.values = iter(values)

    def random(self):
        return next(self.values)


class DatagramQueueTests(unittest.TestCase):
    def test_reorder_is_caused_by_extra_delay(self):
        queue = udp_impair.DatagramQueue(1, 0, 10, .5, 100)
        # First datagram held, second delivered after base delay.
        queue.random = SequenceRandom([.9, .1, .9, .9])
        queue.enqueue(1, 'client_to_server', ('127.0.0.1', 2), b'first')
        queue.enqueue(1, 'client_to_server', ('127.0.0.1', 2), b'second')
        sent = []
        def send(payload, destination):
            sent.append(payload)
            return len(payload)
        queue.forward_due(1.011, send)
        self.assertEqual(sent, [b'second'])
        queue.forward_due(1.111, send)
        self.assertEqual(sent, [b'second', b'first'])
        self.assertEqual(queue.snapshot()['directions']['client_to_server']['forwarded'], 2)

    def test_seed_reproduces_decisions_given_arrival_order(self):
        def sample(seed):
            queue = udp_impair.DatagramQueue(seed, .3, 20, .5, 70)
            for i in range(100):
                queue.enqueue(i / 1000, 'client_to_server' if i % 2 else 'server_to_client',
                              ('127.0.0.1', 100), bytes([i]))
            sent = []
            queue.forward_due(10, lambda payload, address: sent.append(payload) or len(payload))
            return sent, queue.snapshot()
        self.assertEqual(sample(2026), sample(2026))
        self.assertNotEqual(sample(2026), sample(2027))

    def test_drop_queue_boundaries_and_send_error_are_distinct(self):
        queue = udp_impair.DatagramQueue(1, 0, 0, 0, 0, max_packets=1, max_bytes=3)
        queue.enqueue(0, 'client_to_server', ('127.0.0.1', 2), b'abc')
        queue.enqueue(0, 'client_to_server', ('127.0.0.1', 2), b'x')
        def broken_send(payload, destination):
            raise OSError('simulated failure')
        queue.forward_due(1, broken_send)
        stats = queue.snapshot()['directions']['client_to_server']
        self.assertEqual((stats['received'], stats['simulated_drops'], stats['queue_drops'],
                          stats['send_errors'], stats['forwarded']), (2, 0, 1, 1, 0))
        queue = udp_impair.DatagramQueue(1, 1, 0, 0, 0)
        queue.enqueue(0, 'server_to_client', ('127.0.0.1', 1), b'abc')
        self.assertEqual(queue.snapshot()['directions']['server_to_client']['simulated_drops'], 1)

    def test_stop_preserves_pending_and_empty_datagram(self):
        queue = udp_impair.DatagramQueue(1, 0, 100, 0, 0)
        queue.enqueue(1, 'server_to_client', ('127.0.0.1', 1), b'')
        queue.forward_due(1.01, lambda payload, address: len(payload))
        self.assertEqual(queue.snapshot()['pending_at_stop']['server_to_client'], 1)
        queue.forward_due(2, lambda payload, address: len(payload))
        self.assertEqual(queue.snapshot()['directions']['server_to_client']['forwarded'], 1)

    def test_invalid_parameters_fail_before_binding(self):
        for values in ((1, float('nan'), 0, 0, 0), (1, 0, -1, 0, 0),
                       (1, 0, 0, 1.1, 0), (1, 0, 0, 0, 5001)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                udp_impair.DatagramQueue(*values)
        args = argparse.Namespace(listen_port=1111, client_port=1111, server_port=2222,
                                  duration=1, seed=1, loss=0, delay_ms=0,
                                  hold_probability=0, hold_ms=0)
        with self.assertRaises(ValueError):
            udp_impair.run(args)


class DatagramSocketTests(unittest.TestCase):
    def test_loopback_forwards_both_directions_and_ignores_other_sender(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
            for sock in (client, server, other, reserve):
                sock.bind(('127.0.0.1', 0))
                sock.settimeout(2)
            listen_port = reserve.getsockname()[1]
            reserve.close()
            args = argparse.Namespace(listen_port=listen_port, client_port=client.getsockname()[1],
                                      server_port=server.getsockname()[1], duration=1.5, seed=1,
                                      loss=0, delay_ms=5, hold_probability=0, hold_ms=0)
            ready, results = threading.Event(), []
            worker = threading.Thread(target=lambda: results.append(udp_impair.run(args, ready.set)))
            worker.start()
            try:
                self.assertTrue(ready.wait(1))
                relay = ('127.0.0.1', listen_port)
                other.sendto(b'ignored', relay)
                client.sendto(b'request', relay)
                self.assertEqual(server.recvfrom(100)[0], b'request')
                server.sendto(b'response', relay)
                self.assertEqual(client.recvfrom(100)[0], b'response')
            finally:
                worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(results[0]['ignored_unexpected_source'], 1)
            self.assertEqual(results[0]['directions']['client_to_server']['forwarded'], 1)
            self.assertEqual(results[0]['directions']['server_to_client']['forwarded'], 1)


if __name__ == '__main__':
    unittest.main()
