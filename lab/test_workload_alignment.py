"""Verify the comparison contract against the actual SOCKS application path."""
import contextlib
import hashlib
import socket
import threading
import unittest
from unittest.mock import patch

import lab
import workload_contract as contract


class SocketWrapper:
    def __init__(self, sock): self.sock=sock
    def getsockname(self): return ('127.0.0.1',12345)
    def __getattr__(self, name): return getattr(self.sock,name)
    def __enter__(self): return self
    def __exit__(self,*args): self.sock.close()


class CaptureSocket:
    def __init__(self, sock): self.sock=sock; self.received=bytearray()
    def recv(self, size):
        data=self.sock.recv(size); self.received.extend(data); return data
    def __getattr__(self, name): return getattr(self.sock,name)


class WorkloadAlignmentTests(unittest.TestCase):
    def test_contract_matches_running_control_data(self):
        self.assertEqual(contract.LOADS,lab.LOADS)
        for path in ('/short','/large'):
            body=lab.BODIES[path]
            self.assertEqual(contract.SPEC['responses'][path],
                             {'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()})

    def test_real_application_sends_expected_bytes_and_verifies_bodies(self):
        for load,spec in contract.LOADS.items():
            with self.subTest(load=load):
                client,server=socket.socketpair(); captured=CaptureSocket(server); failures=[]
                def handle():
                    try:
                        self.assertEqual(lab.exact(server,3),b'\x05\x01\x00')
                        server.sendall(b'\x05\x00')
                        self.assertEqual(lab.exact(server,4),b'\x05\x01\x00\x03')
                        self.assertEqual(lab.exact(server,1),b'\x07')
                        self.assertEqual(lab.exact(server,9),b'control'+(11000).to_bytes(2,'big'))
                        server.sendall(b'\x05\x00\x00\x01'+b'\x00'*6)
                        lab.http_reply(captured)
                    except BaseException as exc: failures.append(exc)
                    finally: server.close()
                worker=threading.Thread(target=handle); worker.start()
                try:
                    with patch.object(lab,'connect',return_value=SocketWrapper(client)), patch.object(lab,'writejson'):
                        result=lab.request('vpn','baseline',load)
                finally:
                    with contextlib.suppress(OSError): client.close()
                    worker.join(10)
                self.assertFalse(worker.is_alive()); self.assertFalse(failures,failures)
                expected=b''.join(contract.REQUEST_TEMPLATE.format(path=spec['path'],
                    connection='close' if i==spec['requests']-1 else 'keep-alive').encode('ascii')
                    for i in range(spec['requests']))
                self.assertEqual(bytes(captured.received),expected)
                self.assertEqual(result['outcome'],'success')
                self.assertEqual(result['useful_down'],len(lab.BODIES[spec['path']])*spec['requests'])
                self.assertIsNotNone(result['first_verified_ms'])


if __name__=='__main__': unittest.main()
