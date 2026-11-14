import http.server, io, socket, ssl, threading, unittest
from email.message import Message
from unittest.mock import Mock, patch

import h2.config, h2.connection
import h2.exceptions
from hyperframe.frame import DataFrame
import h2_tunnel
import lab


class BufferSocket:
    def __init__(self, data): self.data=data; self.sent=b''
    def recv(self, size): data,self.data=self.data,b''; return data
    def sendall(self, data): self.sent+=data


class SecurityTests(unittest.TestCase):
    def test_http_connection_limit_releases_slot(self):
        entered=threading.Event(); release=threading.Event()
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                entered.set(); release.wait(2); self.send_response(200); self.end_headers()
        server=lab.ThreadHTTP(('127.0.0.1',0),Handler)
        server.slots=threading.BoundedSemaphore(1)
        worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
        try:
            with socket.create_connection(server.server_address,timeout=2) as first:
                first.sendall(b'GET / HTTP/1.0\r\n\r\n'); self.assertTrue(entered.wait(2))
                with socket.create_connection(server.server_address,timeout=2) as second:
                    second.settimeout(2)
                    try: rejected=second.recv(1)==b''
                    except ConnectionResetError: rejected=True
                    self.assertTrue(rejected)
                release.set(); self.assertIn(b'200',first.recv(100))
            self.assertTrue(server.slots.acquire(timeout=2)); server.slots.release()
            with socket.create_connection(server.server_address,timeout=2) as third:
                third.sendall(b'GET / HTTP/1.0\r\n\r\n'); self.assertIn(b'200',third.recv(100))
        finally:
            release.set(); server.shutdown(); server.server_close(); worker.join(2)

    def test_diagnostics_redact_arbitrary_alpn_values(self):
        self.assertEqual(lab.diagnostic_alpn(['h2','private-value','http/1.1']),['h2','<other>','http/1.1'])
        self.assertIsNone(lab.diagnostic_alpn(None))

    def test_flow_control_violation_rejected_before_connect_reply(self):
        peer=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True,header_encoding='utf-8'))
        peer.initiate_connection(); peer.send_headers(1,[(':method','CONNECT'),(':authority',h2_tunnel.AUTHORITY)])
        frames=[]
        for _ in range(4):
            frame=DataFrame(1); frame.data=b'x'*16384; frames.append(frame.serialize())
        sock=BufferSocket(peer.data_to_send()+b''.join(frames))
        server=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False,header_encoding='utf-8')); server.initiate_connection()
        with self.assertRaises(h2.exceptions.FlowControlError): h2_tunnel.wait_headers(sock,server,False)
        self.assertEqual(sock.sent,b'')

    def test_failover_categories_do_not_weaken_authentication(self):
        failures=[(ConnectionRefusedError(),2),(TimeoutError(),2),(EOFError(),2),
                  (ssl.SSLEOFError(),2),(ssl.SSLCertVerificationError(),1),(ValueError(),1)]
        for failure, attempts in failures:
            with self.subTest(failure=type(failure).__name__):
                client=Mock()
                client.recv.side_effect=[b'\x05\x01',b'\x00',b'\x05\x01\x00\x03',b'\x07',b'control',(11000).to_bytes(2,'big')]
                ctx=Mock()
                tls_failure=isinstance(failure,ssl.SSLError)
                if tls_failure: ctx.wrap_socket.side_effect=failure
                with patch.object(lab,'readjson',return_value={'transport':'h2-failover'}), patch.object(lab.ssl,'create_default_context',return_value=ctx) as create_context, patch.object(lab,'connect',side_effect=None if tls_failure else failure,return_value=Mock()) as connect, patch.object(lab,'writejson'):
                    lab.client_socks(client)
                self.assertEqual(connect.call_count,attempts)
                create_context.assert_called_once_with(cafile='/certs/ca.crt')
                ctx.load_cert_chain.assert_called_once()
                self.assertEqual(client.sendall.call_args_list[-1].args[0][1],1)

    def test_failover_does_not_reconnect_after_success(self):
        client=Mock()
        client.recv.side_effect=[b'\x05\x01',b'\x00',b'\x05\x01\x00\x03',b'\x07',b'control',(11000).to_bytes(2,'big')]
        secured=Mock(); secured.__enter__=Mock(return_value=secured); secured.__exit__=Mock(return_value=False)
        ctx=Mock(); ctx.wrap_socket.return_value=secured
        with patch.object(lab,'readjson',return_value={'transport':'h2-failover'}), patch.object(lab.ssl,'create_default_context',return_value=ctx), patch.object(lab,'connect',return_value=Mock()) as connect, patch.object(lab,'writejson'), patch.object(lab,'record_mapping'), patch.object(lab.h2_tunnel,'setup'), patch.object(lab.h2_tunnel,'wait_headers'), patch.object(lab,'h2_bridge',side_effect=ConnectionResetError()):
            lab.client_socks(client)
        self.assertEqual(connect.call_count,1)
        self.assertEqual([call.args[0][1] for call in client.sendall.call_args_list],[0,0])

    def test_connect_does_not_discard_coalesced_data_or_second_stream(self):
        for extra in ('data','stream'):
            with self.subTest(extra=extra):
                peer=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True,header_encoding='utf-8'))
                peer.initiate_connection()
                peer.send_headers(1,[(':method','CONNECT'),(':authority',h2_tunnel.AUTHORITY)])
                if extra=='data': peer.send_data(1,b'test')
                else: peer.send_headers(3,[(':method','CONNECT'),(':authority',h2_tunnel.AUTHORITY)])
                sock=BufferSocket(peer.data_to_send())
                server=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False,header_encoding='utf-8'))
                server.initiate_connection()
                with self.assertRaises(ValueError): h2_tunnel.wait_headers(sock,server,False)
                self.assertEqual(sock.sent,b'')

    def test_json_body_length_is_strict(self):
        for length, body, transfer in [('-1',b'',None),('4097',b'',None),('2',b'{',None),('2',b'{}','chunked')]:
            with self.subTest(length=length,transfer=transfer):
                headers=Message(); headers['Content-Length']=length
                if transfer: headers['Transfer-Encoding']=transfer
                with self.assertRaises(ValueError): lab.read_api_json(Mock(headers=headers,rfile=io.BytesIO(body)))
        headers=Message(); headers['Content-Length']='2'
        self.assertEqual(lab.read_api_json(Mock(headers=headers,rfile=io.BytesIO(b'{}'))),{})

    def test_single_path_error_after_socks_success_never_writes_second_reply(self):
        app,client=socket.socketpair(); app.settimeout(2)
        upstream=Mock(); upstream.__enter__=Mock(return_value=upstream); upstream.__exit__=Mock(return_value=False)
        secured=Mock(); secured.__enter__=Mock(return_value=secured); secured.__exit__=Mock(return_value=False)
        ctx=Mock(); ctx.wrap_socket.return_value=secured
        with patch.object(lab,'readjson',return_value={'transport':'baseline'}), patch.object(lab.ssl,'create_default_context',return_value=ctx), patch.object(lab,'connect',return_value=upstream), patch.object(lab,'record_mapping'), patch.object(lab,'pump',side_effect=OSError('closed')):
            worker=threading.Thread(target=lab.guard,args=(lab.client_socks,client)); worker.start()
            app.sendall(b'\x05\x01\x00'); self.assertEqual(app.recv(2),b'\x05\x00')
            app.sendall(b'\x05\x01\x00\x03\x07control'+(11000).to_bytes(2,'big'))
            self.assertEqual(lab.exact(app,10),b'\x05\x00\x00\x01'+b'\x00'*6)
            self.assertEqual(app.recv(10),b''); worker.join(2)
        app.close()


if __name__=='__main__': unittest.main()
