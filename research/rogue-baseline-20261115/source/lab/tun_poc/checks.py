#!/usr/bin/env python3
import errno
import hashlib
import json
import socket
import ssl
import sys
import time
import workload_contract
from peer import SERVER, TRAP


def exact(sock,n):
    data=bytearray()
    while len(data)<n:
        part=sock.recv(min(65536,n-len(data)))
        if not part: raise EOFError('short response')
        data.extend(part)
    return bytes(data)


def echo(addr,port,payload,timeout=2,df=False):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        if df: sock.setsockopt(socket.IPPROTO_IP,10,2) # Linux IP_MTU_DISCOVER / IP_PMTUDISC_DO
        sock.sendto(payload,(addr,port))
        data,source=sock.recvfrom(65535)
        if data!=payload or source!=(addr,port): raise ValueError('bad UDP echo')


def auth_bad():
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations('/certs/ca.crt'); ctx.load_cert_chain('/certs/bad.crt','/certs/bad.key')
    denied=False
    try:
        with socket.create_connection(('server',4433),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname='rogue-server') as conn:
                if conn.recv(12)==b'ROGUE-TUN-1\n': raise ValueError('bad credential accepted')
                raise ValueError('connection closed without authenticated denial')
    except ssl.SSLError: denied=True
    if not denied: raise ValueError('authentication failure was not observed')
    print(json.dumps({'bad_auth_rejected':True}))


def auth_wrong_server():
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations('/certs/ca.crt'); ctx.load_cert_chain('/certs/client.crt','/certs/client.key')
    try:
        with socket.create_connection(('server',4433),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname='wrong-server'):
                raise ValueError('wrong server identity accepted')
    except ssl.SSLCertVerificationError:
        print(json.dumps({'wrong_server_name_rejected':True})); return
    raise ValueError('server identity failure was not observed')


def workload(load):
    spec=workload_contract.LOADS[load]; started=time.monotonic(); pending=b''; total=0
    with socket.create_connection((SERVER,11000),timeout=10) as sock:
        sock.settimeout(10)
        for i in range(spec['requests']):
            if i and spec['pause_seconds']: time.sleep(spec['pause_seconds'])
            query=workload_contract.REQUEST_TEMPLATE.format(path=spec['path'],connection='close' if i==spec['requests']-1 else 'keep-alive').encode()
            sock.sendall(query)
            while b'\r\n\r\n' not in pending:
                chunk=sock.recv(65536)
                if not chunk: raise EOFError()
                pending+=chunk
                if len(pending)>8192 and b'\r\n\r\n' not in pending: raise ValueError('header too long')
            header,pending=pending.split(b'\r\n\r\n',1)
            expected=workload_contract.BODIES[spec['path']]
            if not header.startswith(b'HTTP/1.1 200 ') or b'Content-Length: '+str(len(expected)).encode() not in header: raise ValueError('wrong header')
            if len(pending)<len(expected): pending+=exact(sock,len(expected)-len(pending))
            body,pending=pending[:len(expected)],pending[len(expected):]
            if body!=expected: raise ValueError('wrong body')
            total+=len(body)
    return {'load':load,'verified_bytes':total,'duration_ms':round((time.monotonic()-started)*1000,3)}


def positive():
    payload=bytes(range(256))*1024
    started=time.monotonic()
    with socket.create_connection((SERVER,11000),timeout=10) as conn:
        conn.settimeout(15); conn.sendall(b'ECHO'+payload); reply=exact(conn,len(payload))
    if reply!=payload: raise ValueError('TCP payload mismatch')
    duration=round((time.monotonic()-started)*1000,3)
    sizes=[0,1,100,1372]
    for size in sizes: echo(SERVER,12000,bytes([size%251])*size,df=True)
    try: echo(SERVER,12000,b'x'*1373,df=True)
    except OSError as exc:
        if exc.errno!=errno.EMSGSIZE: raise
    else: raise ValueError('oversize DF UDP unexpectedly sent')
    trap_denied=False
    try: echo(TRAP,12001,b'trap-control',timeout=1)
    except socket.timeout: trap_denied=True
    if not trap_denied: raise ValueError('forbidden destination replied')
    rows=[workload(name) for name in ('short','large','sequential','long')]
    print(json.dumps({'tcp_echo_bytes_each_direction':len(payload),'tcp_sha256':hashlib.sha256(payload).hexdigest(),
        'tcp_roundtrip_ms':duration,'udp_df_payload_sizes':sizes,'udp_df_oversize_errno':'EMSGSIZE',
        'trap_timeout':trap_denied,'workload_spec_sha256':workload_contract.SPEC_SHA256,'workloads':rows}))


def trap():
    echo(TRAP,12001,b'trap-control'); print(json.dumps({'trap_positive':True}))


def stopped():
    try: echo(SERVER,12000,b'after-stop',timeout=1)
    except OSError as exc:
        print(json.dumps({'after_stop_failed':True,'error':type(exc).__name__})); return
    raise ValueError('server replied after stop')

if __name__=='__main__':
    try: {'bad_auth':auth_bad,'wrong_server':auth_wrong_server,'positive':positive,'trap':trap,'stopped':stopped}[sys.argv[1]]()
    except Exception as exc:
        print(json.dumps({'error':type(exc).__name__,'message':str(exc)}),file=sys.stderr); sys.exit(1)
