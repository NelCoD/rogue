import contextlib, socket, ssl, threading, unittest
from unittest.mock import patch, Mock
import lab

class ObservableTests(unittest.TestCase):
    def test_exit_disables_nagle_before_forwarding_first_response(self):
        for alpn in (None, 'h2'):
            with self.subTest(alpn=alpn), patch.object(lab,'connect') as connect, \
                    patch.object(lab,'pump') as pump, patch.object(lab,'h2_bridge') as bridge, \
                    patch.object(lab.h2_tunnel,'setup'), patch.object(lab.h2_tunnel,'wait_headers'):
                ctx=Mock()
                tls=Mock()
                tls.selected_alpn_protocol.return_value=alpn
                ctx.wrap_socket.return_value=contextlib.nullcontext(tls)
                def destination(*args):
                    tls.setsockopt.assert_called_once_with(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                    return contextlib.nullcontext(Mock())
                connect.side_effect=destination
                lab.exit_handler(ctx)(Mock())
                connect.assert_called_once()
                self.assertEqual((pump.called,bridge.called),(alpn is None,alpn == 'h2'))

    def hello(self, alpn=None):
        outgoing=ssl.MemoryBIO(); ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        if alpn: ctx.set_alpn_protocols(alpn)
        s=ctx.wrap_bio(ssl.MemoryBIO(),outgoing,server_hostname='localhost')
        with self.assertRaises(ssl.SSLWantReadError): s.do_handshake()
        return outgoing.read()
    def exchange(self, wire, fragments=1):
        a,b=socket.socketpair()
        def send():
            try:
                for i in range(0,len(wire),fragments): b.sendall(wire[i:i+fragments])
                with contextlib.suppress(OSError): b.shutdown(socket.SHUT_WR)
            except OSError: pass
            finally: b.close()
        t=threading.Thread(target=send); t.start()
        try: return lab.read_hello(a)
        finally: a.close(); t.join()
    def test_fragmented_tcp_and_tls_records(self):
        record=self.hello(['http/1.1']); payload=record[5:]; parts=[payload[:2],payload[2:19],payload[19:]]
        wire=b''.join(b'\x16\x03\x03'+len(part).to_bytes(2,'big')+part for part in parts)
        data,alpn,size=self.exchange(wire,1)
        self.assertEqual(data,wire); self.assertEqual(alpn,['http/1.1']); self.assertEqual(size,7)
        self.assertEqual(self.exchange(self.hello(),3)[1],[])
    def test_incomplete_and_bad_records(self):
        record=self.hello(); hello=record[5:]
        for wire in (record[:4],record[:-1],b'\x16\x03\x03\xff\xff',b'\x17\x03\x03\x00\x01x'):
            with self.subTest(wire=wire[:8]), self.assertRaises((EOFError,ValueError)): self.exchange(wire,5)
        self.assertIsNone(lab.tls_hello_alpn(hello[:-1]))
        corrupt=bytearray(hello); corrupt[0]=2
        self.assertIsNone(lab.tls_hello_alpn(corrupt))
        # A declared extension block extending beyond the handshake is unknown, never absent.
        corrupt=bytearray(hello); corrupt[-1:]=b''
        self.assertIsNone(lab.tls_hello_alpn(corrupt))
    def test_deadline_even_with_partial_data(self):
        a,b=socket.socketpair()
        try:
            b.sendall(b'\x16')
            with patch.object(lab,'HELLO_TIMEOUT',.05), self.assertRaises(TimeoutError): lab.read_hello(a)
        finally: a.close(); b.close()
    def test_malformed_alpn_is_unknown(self):
        hello=bytearray(self.hello(['http/1.1'])[5:]); pos=hello.index(b'http/1.1'); hello[pos-1]=250
        self.assertIsNone(lab.tls_hello_alpn(hello))
    def test_sequential_https_client_hellos_count_without_a_vpn_verdict(self):
        from io import BytesIO
        with patch.object(lab,'client_hello_window',lab.ClientHelloWindow()), \
                patch.object(lab,'readjson',return_value={'mode':'pass'}), \
                patch.object(lab,'connect'), patch.object(lab,'pump'), patch.object(lab,'append_event') as event:
            for attempt in range(1,5):
                client=Mock()
                client.getpeername.return_value=('127.0.0.1',40000+attempt)
                client.recv.side_effect=BytesIO(self.hello(['http/1.1'])).read
                lab.dpi_handler(8000)(client)
                record=event.call_args.args[0]
                self.assertEqual(record['client_hello_group_60s'],{'count':attempt,'status':'lower_bound'})
                self.assertEqual(record['action'],'pass')
                self.assertIs(record['matched'],False)
    def test_rules_boundaries_and_unknown(self):
        r=lab.evaluate_rules([],1024,999.99,4095,True)
        self.assertEqual(r,{'alpn_no_http11':True,'hello_over_1024':False,'duration_ge_1000ms':False,'up_ge_4096':False})
        r=lab.evaluate_rules(['http/1.1'],1025,1000,4096,True)
        self.assertEqual(r,{'alpn_no_http11':False,'hello_over_1024':True,'duration_ge_1000ms':True,'up_ge_4096':True})
        self.assertTrue(all(x is None for x in lab.evaluate_rules(None,None,1000,4096,False).values()))
    def test_percentiles(self):
        self.assertIsNone(lab.percentile([1],.95)); self.assertEqual(lab.percentile([1,2,3],.5),2)

class DpiMetadataTests(unittest.TestCase):
    def hello(self, hostname='Example.COM', ech=False, alpn=b'http/1.1'):
        def ext(kind, body): return kind.to_bytes(2,'big')+len(body).to_bytes(2,'big')+body
        name=hostname.encode('ascii')
        names=b'\x00'+len(name).to_bytes(2,'big')+name
        extensions=ext(0,len(names).to_bytes(2,'big')+names)
        extensions+=ext(16,(len(alpn)+1).to_bytes(2,'big')+bytes([len(alpn)])+alpn)
        extensions+=ext(10,b'\x00\x02\x00\x1d')+ext(11,b'\x01\x00')
        if ech: extensions+=ext(0xfe0d,b'opaque')
        body=b'\x03\x03'+b'X'*32+b'\x00'+b'\x00\x02\x13\x01'+b'\x01\x00'+len(extensions).to_bytes(2,'big')+extensions
        return b'\x01'+len(body).to_bytes(3,'big')+body
    def test_sni_and_structural_fingerprint(self):
        first=lab.tls_hello_metadata(self.hello())
        changed_name=lab.tls_hello_metadata(self.hello('other.example'))
        changed_ech=lab.tls_hello_metadata(self.hello(ech=True))
        self.assertEqual(first['sni'],'example.com')
        self.assertEqual(first['alpn'],['http/1.1'])
        self.assertFalse(first['ech_extension']); self.assertTrue(changed_ech['ech_extension'])
        self.assertEqual(first['fingerprint'],changed_name['fingerprint'])
        self.assertNotEqual(first['fingerprint'],changed_ech['fingerprint'])
        self.assertTrue(lab.sni_matches('sub.example.com',['example.com']))
        self.assertTrue(lab.sni_matches('example.com',['example.com']))
        self.assertFalse(lab.sni_matches('badexample.com',['example.com']))
        self.assertFalse(lab.sni_matches(None,['example.com']))
    def test_malformed_sni_unknown(self):
        self.assertIsNone(lab.tls_hello_metadata(self.hello('bad..name')))
        malformed=bytearray(self.hello()); i=malformed.index(b'Example.COM'); malformed[i-1]=255
        self.assertIsNone(lab.tls_hello_metadata(malformed))
    def test_mode_configuration_validates_inputs(self):
        with patch.object(lab,'writejson'):
            cfg=lab.setmode('sni_blackhole',blocked_sni=['EXAMPLE.COM'],blackhole_ms=9000)
            self.assertEqual(cfg['blocked_sni'],['example.com']); self.assertEqual(cfg['blackhole_ms'],5000)
            for value in (['bad..name'],['*.example.com'], 'example.com'):
                with self.subTest(value=value), self.assertRaises(ValueError): lab.setmode('sni_block',blocked_sni=value)
            with self.assertRaises(ValueError): lab.setmode('tls_fingerprint_block',blocked_fingerprints=['123'])
    def test_sni_rule_with_real_fragmented_clienthello(self):
        class SocketWithPeer:
            def __init__(self, sock): self.sock=sock
            def getpeername(self): return ('127.0.0.1',12345)
            def __getattr__(self, name): return getattr(self.sock,name)
        for hostname, blocked in (('sub.example.com',True),('other.example',False)):
            handshake=self.hello(hostname)
            # Fragment the handshake across both TLS records and TCP writes.
            parts=(handshake[:7],handshake[7:])
            wire=b''.join(b'\x16\x03\x03'+len(part).to_bytes(2,'big')+part for part in parts)
            client,server=socket.socketpair(); upstream=Mock()
            manager=Mock(); manager.__enter__=Mock(return_value=upstream); manager.__exit__=Mock(return_value=False)
            with self.subTest(hostname=hostname), patch.object(lab,'readjson',return_value={'mode':'sni_block','blocked_sni':['example.com']}), patch.object(lab,'append_event') as event, patch.object(lab,'writejson'), patch.object(lab,'connect',return_value=manager) as connect, patch.object(lab,'pump'):
                worker=threading.Thread(target=lab.dpi_handler(8000),args=(SocketWithPeer(server),)); worker.start()
                try:
                    for i in range(0,len(wire),3): client.sendall(wire[i:i+3])
                    worker.join(timeout=3); self.assertFalse(worker.is_alive())
                    self.assertEqual(event.call_args.args[0]['action'],'blocked' if blocked else 'pass')
                    if blocked: connect.assert_not_called()
                    else:
                        connect.assert_called_once(); upstream.sendall.assert_called_once_with(wire)
                finally:
                    client.close(); server.close(); worker.join(timeout=3)
    def test_enforcement_and_timeout_are_recorded(self):
        metadata=lab.tls_hello_metadata(self.hello())
        for mode in ('sni_block','sni_blackhole','tls_fingerprint_block'):
            cfg={'mode':mode,'blocked_sni':['example.com'],'blocked_fingerprints':[metadata['fingerprint']],'blackhole_ms':37}
            c=Mock(); c.getpeername.return_value=('127.0.0.1',12345)
            with self.subTest(mode=mode), patch.object(lab,'readjson',return_value=cfg), patch.object(lab,'read_hello',return_value=(b'hello',metadata,5)), patch.object(lab,'append_event') as event, patch.object(lab,'writejson'), patch.object(lab,'connect') as connect, patch.object(lab.time,'sleep') as sleep:
                lab.dpi_handler(8000)(c)
                connect.assert_not_called()
                record=event.call_args.args[0]
                self.assertEqual(record['action'],'blackhole' if mode=='sni_blackhole' else 'blocked')
                self.assertEqual(record['tls_fingerprint'],metadata['fingerprint'])
                self.assertIsNone(record['plaintext_client_certificate_visible'])
                self.assertNotIn('sni',record)
                if mode=='sni_blackhole': sleep.assert_called_once_with(.037)
                else: sleep.assert_not_called()

    def test_end_event_records_only_uplink_client_certificate_visibility(self):
        from test_tls_identity_observer import SWITCH, certificate, record

        def tcp_pair():
            with socket.create_server(('127.0.0.1',0)) as listener:
                sender=socket.create_connection(listener.getsockname(),timeout=3)
                receiver,_=listener.accept()
            return sender,receiver

        hello=self.hello(alpn=b'http/1.1')
        cert=certificate(b'client-name-must-not-be-logged')
        for tail,visible in ((record(22,cert),True),(SWITCH,False),(b'',None)):
            with self.subTest(visible=visible), contextlib.ExitStack() as stack:
                client,incoming=tcp_pair()
                outgoing,server=tcp_pair()
                for sock in (client,incoming,outgoing,server): stack.enter_context(sock)
                stack.enter_context(patch.object(lab,'connect',return_value=outgoing))
                stack.enter_context(patch.object(lab,'readjson',return_value={'mode':'pass'}))
                event=stack.enter_context(patch.object(lab,'append_event'))
                # The server certificate is on the other side of the observer.
                server.sendall(record(22,cert))
                server.shutdown(socket.SHUT_WR)
                wire=record(22,hello[:7])+record(22,hello[7:])+tail
                client.sendall(wire)
                client.shutdown(socket.SHUT_WR)
                lab.dpi_handler(8000)(incoming)
                self.assertEqual(lab.exact(server,len(wire)),wire)
                observed=event.call_args.args[0]
                self.assertEqual(observed['action'],'pass')
                self.assertFalse(observed['matched'])
                self.assertIs(observed['plaintext_client_certificate_visible'],visible)
                self.assertNotIn('client-name-must-not-be-logged',str(observed))

class WorkloadTests(unittest.TestCase):
    def test_large_and_sequential_responses(self):
        for load in ('large','sequential'):
            with self.subTest(load=load):
                client,server=socket.socketpair()
                worker=threading.Thread(target=lambda: lab.guard(lab.http_reply,server)); worker.start()
                ctx=Mock(); ctx.wrap_socket.side_effect=lambda sock,server_hostname: sock
                with patch.object(lab,'connect',return_value=client), patch.object(lab.ssl,'create_default_context',return_value=ctx):
                    # A socketpair has no TCP port, so supply an equivalent fake port.
                    class SocketWrapper:
                        def __init__(self,sock): self.sock=sock
                        def getsockname(self): return ('local',12345)
                        def __getattr__(self,name): return getattr(self.sock,name)
                        def __enter__(self): return self
                        def __exit__(self,*args): self.sock.close()
                    wrapped=SocketWrapper(client)
                    with patch.object(lab,'connect',return_value=wrapped): result=lab.request('https','baseline',load)
                worker.join(timeout=5)
                self.assertEqual(result['outcome'],'success')
                self.assertEqual(len(result['attempts']),lab.LOADS[load]['requests'])
                self.assertEqual(result['useful_down'],len(lab.BODIES[lab.LOADS[load]['path']])*lab.LOADS[load]['requests'])
    def test_unknown_and_missing_remain_distinct(self):
        base={'kind':'https_no_alpn','variant':'baseline','load':'short','outcome':'error','latency_ms':None,'attempts':[]}
        rows=[dict(base,observer={'matched':None,'duration_ms':1,'up_bytes':2,'down_bytes':0}),dict(base)]
        result=lab.summarize(rows)['https_no_alpn/baseline/short']
        self.assertEqual(result['matched'],[0,2]); self.assertEqual(result['unknown'],1); self.assertEqual(result['missing'],1)
        self.assertIsNone(result['useful_down_bytes'])

class FailoverTests(unittest.TestCase):
    def test_failure_categories_do_not_expose_exception_text(self):
        self.assertEqual(lab.failure_category(ssl.SSLCertVerificationError('private detail')), 'server authentication failed')
        self.assertEqual(lab.failure_category(TimeoutError('private detail')), 'network unavailable or timeout')
        self.assertEqual(lab.failure_category(ValueError('private detail')), 'tunnel protocol failure')

if __name__=='__main__': unittest.main()
