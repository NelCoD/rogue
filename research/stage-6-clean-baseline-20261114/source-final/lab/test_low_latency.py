"""Exercise the forwarding option on real loopback TCP sockets."""
import socket
import threading
import time
import unittest

import lab


class ForwardingTests(unittest.TestCase):
    def pair(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        peer = socket.create_connection(listener.getsockname(), timeout=3)
        forwarded, _ = listener.accept()
        listener.close()
        peer.settimeout(3)
        return peer, forwarded

    def test_bidirectional_bytes_and_half_close_with_low_latency(self):
        left, a = self.pair()
        right, b = self.pair()
        errors = []

        def forward():
            try:
                lab.pump(a, b, low_latency=True)
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=forward)
        worker.start()
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if all(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) for s in (a, b)):
                    break
                time.sleep(.005)
            self.assertTrue(all(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) for s in (a, b)))
            left.sendall(b'local request')
            left.shutdown(socket.SHUT_WR)
            data = bytearray()
            while part := right.recv(1024):
                data.extend(part)
            self.assertEqual(data, b'local request')
            right.sendall(b'local response')
            right.shutdown(socket.SHUT_WR)
            data = bytearray()
            while part := left.recv(1024):
                data.extend(part)
            self.assertEqual(data, b'local response')
            worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertFalse(errors)
        finally:
            for sock in (left, right, a, b):
                sock.close()
            worker.join(6)


if __name__ == '__main__':
    unittest.main()
