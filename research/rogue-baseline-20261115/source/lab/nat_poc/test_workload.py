import contextlib
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import workload

class WorkloadFixtureTests(unittest.TestCase):
    def test_requests_and_responses_against_independent_fixture(self):
        for load,path,count in (('short','/short',1),('large','/large',1),('sequential','/short',3),('long','/short',2)):
            with self.subTest(load=load):
                client,server=socket.socketpair(); captured=[]
                def fixture():
                    try:
                        pending=b''
                        for _ in range(count):
                            while b'\r\n\r\n' not in pending:
                                chunk=server.recv(2048)
                                if not chunk: return
                                pending+=chunk
                            head,pending=pending.split(b'\r\n\r\n',1); captured.append(head+b'\r\n\r\n')
                            body=b'Local control resource.\n'*(32768 if path=='/large' else 1)
                            server.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
                    finally: server.close()
                worker=threading.Thread(target=fixture); worker.start()
                try:
                    with patch.object(workload.socket,'create_connection',return_value=client):
                        row=workload.session(load,1,'test-tunnel','127.0.0.1')
                    expected=[('GET '+path+' HTTP/1.1\r\nHost: localhost\r\nConnection: '+('close' if i==count-1 else 'keep-alive')+'\r\n\r\n').encode() for i in range(count)]
                    self.assertEqual(captured,expected); self.assertEqual(row['outcome'],'success')
                    self.assertEqual(row['useful_down'],count*(786432 if path=='/large' else 24))
                    self.assertEqual(len(row['attempts']),count)
                    self.assertGreaterEqual(row['first_verified_ms'],0)
                    self.assertLessEqual(row['first_verified_ms'],row['session_duration_ms']+1)
                finally:
                    with contextlib.suppress(OSError): client.close()
                    worker.join(timeout=5); self.assertFalse(worker.is_alive())
    def test_invalid_body_records_error_not_zero_latency(self):
        client,server=socket.socketpair()
        def fail():
            try: server.recv(2048); server.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno')
            finally: server.close()
        worker=threading.Thread(target=fail); worker.start()
        try:
            with patch.object(workload.socket,'create_connection',return_value=client):
                row=workload.session('short',1,'test-tunnel','127.0.0.1')
            self.assertEqual(row['outcome'],'error'); self.assertIsNone(row['first_verified_ms'])
            self.assertEqual(row['attempts'][0]['outcome'],'error')
        finally:
            with contextlib.suppress(OSError): client.close()
            worker.join(timeout=5); self.assertFalse(worker.is_alive())
