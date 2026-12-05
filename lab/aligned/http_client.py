"""Isolated HTTP/1.1, HTTP/2 or Xray workload with explicit phase markers."""
import json
import socket
import ssl
import sys
import time

import lab
import h2_control


def read_exact(sock,n):
    data=bytearray()
    while len(data)<n:
        part=sock.recv(n-len(data))
        if not part: raise EOFError('incomplete SOCKS response')
        data.extend(part)
    return bytes(data)


def http1_get(sock,path):
    request=('GET '+path+' HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n').encode()
    sock.sendall(request); data=b''
    while b'\r\n\r\n' not in data:
        chunk=sock.recv(8192)
        if not chunk: raise EOFError('incomplete HTTP headers')
        data+=chunk
        if len(data)>8192 and b'\r\n\r\n' not in data: raise ValueError('HTTP header too large')
    header,body=data.split(b'\r\n\r\n',1)
    if not header.startswith(b'HTTP/1.1 200'): raise ValueError('HTTP status')
    length=int(next(x.split(b':',1)[1] for x in header.split(b'\r\n') if x.lower().startswith(b'content-length:')))
    if length!=len(lab.BODIES[path]): raise ValueError('HTTP content length')
    while len(body)<length:
        chunk=sock.recv(min(65536,length-len(body)))
        if not chunk: raise EOFError('incomplete HTTP body')
        body+=chunk
    if body!=lab.BODIES[path]: raise ValueError('HTTP body mismatch')
    return len(body)


def main():
    group,phase,prefix,load,spec_json=sys.argv[1:]
    spec=json.loads(spec_json); started=time.monotonic_ns(); sock=None; negotiated=None
    try:
        if group=='xray':
            sock=socket.create_connection((prefix+'.141.4',1080),timeout=8); sock.settimeout(8)
            sock.sendall(b'\x05\x01\x00')
            if read_exact(sock,2)!=b'\x05\x00': raise ValueError('SOCKS greeting')
            sock.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(prefix+'.145.3')+(11000).to_bytes(2,'big'))
            reply=read_exact(sock,10)
            if reply[1]!=0: raise ValueError('SOCKS connection')
        elif group in ('https1','https2','https12'):
            ctx=ssl.create_default_context(cafile='/ca.crt')
            if group=='https12': ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(['h2'] if group=='https2' else ['http/1.1'])
            raw=socket.create_connection((prefix+'.141.3',1081),timeout=8)
            sock=ctx.wrap_socket(raw,server_hostname='localhost'); sock.settimeout(8)
            negotiated={'tls':sock.version(),'alpn':sock.selected_alpn_protocol()}
            if negotiated['alpn']!=('h2' if group=='https2' else 'http/1.1'): raise ValueError('unexpected ALPN')
        else: raise ValueError('unknown group')
        h2=h2_control.client(sock) if group=='https2' else None
        def get(path):
            if h2 is None: return http1_get(sock,path)
            body,_=h2_control.get(sock,h2,path)
            if body!=lab.BODIES[path]: raise ValueError('HTTP/2 body mismatch')
            return len(body)
        if phase=='warm':
            if get('/short')!=len(lab.BODIES['/short']): raise ValueError('prewarm response')
            print(json.dumps({'event':'prewarm_ready'}),flush=True)
            if sys.stdin.readline().strip()!='begin': raise EOFError('missing begin signal')
            started=time.monotonic_ns()
        total=0
        for index in range(spec['requests']):
            if index and spec['pause_seconds']: time.sleep(spec['pause_seconds'])
            total+=get(spec['path'])
        ended=time.monotonic_ns()
        print(json.dumps({'event':'workload_complete','outcome':'success','group':group,'phase':phase,'load':load,'verified_bytes':total,
                          'start_ns':started,'end_ns':ended,'prewarm_verified':phase=='warm',
                          'connection_reused':phase=='warm','negotiated':negotiated}),flush=True)
        if sys.stdin.readline().strip()!='release': raise EOFError('missing release signal')
    finally:
        if sock is not None: sock.close()


if __name__=='__main__': main()
