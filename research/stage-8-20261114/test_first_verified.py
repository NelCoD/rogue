import socket, threading, unittest
from unittest.mock import Mock, patch
import lab

class WrappedSocket:
    def __init__(self,sock): self.sock=sock
    def getsockname(self): return ('local',12345)
    def __getattr__(self,name): return getattr(self.sock,name)
    def __enter__(self): return self
    def __exit__(self,*args): self.sock.close()

class FirstVerifiedTests(unittest.TestCase):
    def run_response(self,body):
        client,server=socket.socketpair()
        def reply():
            with server:
                server.recv(8192)
                server.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
        worker=threading.Thread(target=reply); worker.start()
        ctx=Mock(); ctx.wrap_socket.side_effect=lambda sock,server_hostname:sock
        with patch.object(lab,'connect',return_value=WrappedSocket(client)), patch.object(lab.ssl,'create_default_context',return_value=ctx):
            result=lab.request('https','baseline','short')
        worker.join(5)
        return result
    def test_verified_response_has_continuous_time(self):
        result=self.run_response(lab.BODIES['/short'])
        self.assertEqual(result['outcome'],'success')
        self.assertGreater(result['first_verified_ms'],0)
        self.assertGreaterEqual(result['session_duration_ms']+.01,result['first_verified_ms'])
    def test_wrong_body_is_not_first_verified(self):
        result=self.run_response(b'x'*len(lab.BODIES['/short']))
        self.assertEqual(result['outcome'],'error')
        self.assertIsNone(result['first_verified_ms'])
        self.assertGreater(result['session_duration_ms'],0)
        self.assertEqual(len(result['attempts']),1)

    def test_no_retry_after_application_bytes_are_sent(self):
        client=Mock()
        client.recv.side_effect=[b'\x05\x01',b'\x00',b'\x05\x01\x00\x03',b'\x07',b'control',(11000).to_bytes(2,'big'),b'GET /short HTTP/1.1\r\n\r\n']
        secured=Mock(); secured.__enter__=Mock(return_value=secured); secured.__exit__=Mock(return_value=False)
        ctx=Mock(); ctx.wrap_socket.return_value=secured
        def sent_then_failed(upstream,app,conn,role):
            upstream.sendall(app.recv(4096))
            raise ConnectionResetError()
        with patch.object(lab,'readjson',return_value={'transport':'h2-failover'}), patch.object(lab.ssl,'create_default_context',return_value=ctx), patch.object(lab,'connect',return_value=Mock()) as connect, patch.object(lab,'writejson'), patch.object(lab,'record_mapping'), patch.object(lab.h2_tunnel,'setup'), patch.object(lab.h2_tunnel,'wait_headers'), patch.object(lab,'h2_bridge',side_effect=sent_then_failed) as bridge:
            lab.client_socks(client)
        self.assertEqual(connect.call_count,1)
        self.assertEqual(bridge.call_count,1)
        self.assertEqual(secured.sendall.call_count,1)

if __name__=='__main__': unittest.main()
