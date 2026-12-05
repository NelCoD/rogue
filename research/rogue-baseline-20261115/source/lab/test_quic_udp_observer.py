"""Check best-effort observation while forwarding real local UDP datagrams."""
import json
from pathlib import Path
import socket
import tempfile
import time
import unittest

import quic_observer
from quic_test_vectors import V1
import udp_impair
from udp_net import quic_observation, session


class QuicUDPObserverTests(unittest.TestCase):
    def actual_udp_exchange(self, observer, payloads):
        queue=udp_impair.DatagramQueue(42,0,0,0,0)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender, \
             socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as inbound, \
             socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as outbound, \
             socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as destination:
            inbound.bind(('127.0.0.1',0)); inbound.settimeout(2)
            destination.bind(('127.0.0.1',0)); destination.settimeout(2)
            for payload in payloads:
                sender.sendto(payload,inbound.getsockname())
                wire,_=inbound.recvfrom(65535)
                session.enqueue_client(queue,observer,wire,destination.getsockname())
                queue.forward_due(time.monotonic()+1,lambda data,dest: outbound.sendto(data,dest[1]))
                delivered,_=destination.recvfrom(65535)
                self.assertEqual(delivered,payload)
        return queue.snapshot()

    def test_rfc_initial_and_bad_datagrams_are_forwarded_and_counted(self):
        try: quic_observer.NativeCrypto()
        except quic_observer.CryptoUnavailable: self.skipTest('OpenSSL EVP not available')
        observer=quic_observation.Observer(['example.com'])
        unsupported=b'\xc0\xde\xad\xbe\xef\x00\x00'
        try:
            forwarded=self.actual_udp_exchange(observer,[V1,b'not QUIC',unsupported])
            summary=observer.finish()
        finally:
            if observer.sock is not None: observer.finish()
        self.assertEqual(forwarded['directions']['client_to_server']['forwarded'],3)
        self.assertEqual(summary['status'],'complete')
        self.assertEqual((summary['submitted'],summary['queued'],summary['skipped']),(3,3,0))
        self.assertEqual(summary['counts']['parsed'],1)
        self.assertEqual(summary['counts']['unknown'],1)
        self.assertEqual(summary['counts']['unsupported'],1)
        self.assertEqual(summary['counts']['sni_matches'],1)
        self.assertNotIn('example.com',json.dumps(summary))

    def test_full_observer_queue_never_drops_forwarding(self):
        with tempfile.TemporaryDirectory() as root:
            slow=Path(root)/'slow.py'; slow.write_text('import time\ntime.sleep(30)\n')
            observer=quic_observation.Observer(executable=slow)
            payloads=[bytes([n%256])*4096 for n in range(80)]
            try:
                forwarded=self.actual_udp_exchange(observer,payloads)
                summary=observer.finish()
            finally:
                if observer.sock is not None: observer.finish()
        self.assertEqual(forwarded['directions']['client_to_server']['forwarded'],80)
        self.assertGreater(summary['skipped'],0)
        self.assertEqual(summary['queued']+summary['skipped'],80)
        self.assertEqual(summary['status'],'incomplete')
        self.assertIsNone(summary['counts'])
        self.assertEqual(summary['unconfirmed'],summary['queued'])

    def test_invalid_observer_config_does_not_prevent_forwarding(self):
        observer=quic_observation.Observer(['*.bad.example'])
        try:
            forwarded=self.actual_udp_exchange(observer,[b'unrelated UDP'])
            summary=observer.finish()
        finally:
            if observer.sock is not None: observer.finish()
        self.assertEqual(forwarded['directions']['client_to_server']['forwarded'],1)
        self.assertEqual(summary['status'],'incomplete')
        self.assertEqual(summary['error'],'worker_failed')

    def test_observer_queue_unexpected_error_is_only_a_skip(self):
        class BrokenSocket:
            def sendmsg(self,_): raise RuntimeError('simulated IPC failure')
        observer=quic_observation.Observer.__new__(quic_observation.Observer)
        observer.submitted=observer.queued=observer.skipped=0
        observer.sock=BrokenSocket(); observer.process=object()
        observer.submit(b'packet')
        self.assertEqual((observer.submitted,observer.queued,observer.skipped),(1,0,1))


if __name__=='__main__': unittest.main()
