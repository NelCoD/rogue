import contextlib, socket, ssl, threading, unittest
from unittest.mock import patch, Mock
import lab

class ObservableTests(unittest.TestCase):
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
    def test_rules_boundaries_and_unknown(self):
        r=lab.evaluate_rules([],1024,999.99,4095,True)
        self.assertEqual(r,{'alpn_no_http11':True,'hello_over_1024':False,'duration_ge_1000ms':False,'up_ge_4096':False})
        r=lab.evaluate_rules(['http/1.1'],1025,1000,4096,True)
        self.assertEqual(r,{'alpn_no_http11':False,'hello_over_1024':True,'duration_ge_1000ms':True,'up_ge_4096':True})
        self.assertTrue(all(x is None for x in lab.evaluate_rules(None,None,1000,4096,False).values()))
    def test_percentiles(self):
        self.assertIsNone(lab.percentile([1],.95)); self.assertEqual(lab.percentile([1,2,3],.5),2)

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
