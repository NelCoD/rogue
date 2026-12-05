#!/usr/bin/env python3
"""Fixed local UDP checks including fragmentation and PMTU."""
import errno
import json
import os
import socket
import ssl
import struct
import sys
import time

P=os.environ['GATEWAY_PREFIX']; TARGET=P+'.1.20'


def udp(payload,df,timeout=3):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_IP,10,2 if df else 0) # IP_MTU_DISCOVER
        sock.connect((TARGET,12000)); sock.send(payload); data=sock.recv(65535)
        if data!=payload: raise ValueError('UDP content mismatch')


def fragmentation():
    sizes=[1372,1373,2600,4000]
    for size in sizes: udp(bytes([size%251])*size,False)
    print(json.dumps({'fragmentation_udp_verified_sizes':sizes,'pmtudisc':'DONT'}))


def mtu():
    # App interface is MTU 1500, while the gateway's TUN is MTU 1400.
    udp(b'x'*1372,True)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(3); sock.setsockopt(socket.IPPROTO_IP,10,2)
        sock.connect((TARGET,12000)); before=sock.getsockopt(socket.IPPROTO_IP,14) # IP_MTU
        try:
            sock.send(b'y'*1373); sock.recv(65535)
        except OSError as exc:
            if exc.errno!=errno.EMSGSIZE: raise
            after=sock.getsockopt(socket.IPPROTO_IP,14)
            if before!=1500 or after!=1400: raise ValueError('MTU transition was not observed')
            print(json.dumps({'df_1372_echo':True,'df_1373_errno':'EMSGSIZE','route_mtu_before':before,'route_mtu_after':after})); return
    raise ValueError('oversized DF datagram unexpectedly echoed')


def icmp_echo():
    payload=b'rogue-local-icmp-echo'; header=struct.pack('!BBHHH',8,0,0,1234,77)
    packet=header[:2]+struct.pack('!H',checksum(header+payload))+header[4:]+payload
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP) as sock:
        sock.settimeout(3); sock.connect((TARGET,0)); sock.send(packet); reply=sock.recv(2048)
        if len(reply)<8 or reply[0:2]!=b'\0\0' or reply[6:8]!=struct.pack('!H',77) or reply[8:]!=payload:
            raise ValueError('bad ICMP echo response')
    print(json.dumps({'icmp_echo_verified':True,'payload_bytes':len(payload)}))


def remote_mtu():
    # Called only after the server's resource-side link has been set to 1300.
    udp(b'p'*1272,True)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(5); sock.setsockopt(socket.IPPROTO_IP,10,2); sock.connect((TARGET,12000))
        before=sock.getsockopt(socket.IPPROTO_IP,14)
        try:
            sock.send(b'q'*1350); sock.recv(65535)
        except OSError as exc:
            if exc.errno!=errno.EMSGSIZE: raise
            after=sock.getsockopt(socket.IPPROTO_IP,14)
            if before!=1400 or after!=1300: raise ValueError('remote MTU transition not observed')
            print(json.dumps({'df_1272_echo':True,'df_1350_errno':'EMSGSIZE','route_mtu_before':before,'route_mtu_after':after})); return
    raise ValueError('remote oversized DF datagram unexpectedly echoed')


def exact(sock,n):
    data=bytearray()
    while len(data)<n:
        chunk=sock.recv(n-len(data))
        if not chunk: raise EOFError('truncated TLS frame')
        data.extend(chunk)
    return bytes(data)


def checksum(data):
    if len(data)%2: data+=b'\0'
    total=sum(struct.unpack('!'+str(len(data)//2)+'H',data))
    while total>>16: total=(total&0xffff)+(total>>16)
    return (~total)&0xffff


def packet(source,destination,payload,port):
    udp=struct.pack('!HHHH',34567,port,8+len(payload),0)+payload
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),123,0,64,17,0,socket.inet_aton(source),socket.inet_aton(destination))
    return header[:10]+struct.pack('!H',checksum(header))+header[12:]+udp


def injected():
    """Exercise server peer policy directly using a valid client certificate."""
    app=P+'.1.2'; resource=P+'.3.3'; trap=P+'.3.4'
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations('/certs/ca.crt'); ctx.load_cert_chain('/certs/client.crt','/certs/client.key')
    with socket.create_connection(('server',4433),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname='rogue-server') as sock:
            if exact(sock,12)!=b'ROGUE-TUN-1\n': raise ValueError('no authenticated readiness')
            good=packet(app,resource,b'allowed-injection',12000); sock.sendall(struct.pack('!H',len(good))+good)
            n=struct.unpack('!H',exact(sock,2))[0]; reply=exact(sock,n)
            if reply[12:16]!=socket.inet_aton(resource) or reply[16:20]!=socket.inet_aton(app) or reply[28:]!=b'allowed-injection':
                raise ValueError('injected positive control failed')
            for source,dest,port in ((app,trap,12001),(P+'.1.9',resource,12000)):
                bad=packet(source,dest,b'forbidden-injection',port); sock.sendall(struct.pack('!H',len(bad))+bad)
            sock.settimeout(1)
            try: sock.recv(2)
            except socket.timeout: pass
            else: raise ValueError('denied packet replied or peer closed')
    print(json.dumps({'injected_allowed_echo':True,'injected_denied_no_response':True}))


if __name__=='__main__':
    try: {'fragmentation':fragmentation,'mtu':mtu,'icmp_echo':icmp_echo,'remote_mtu':remote_mtu,'injected':injected}[sys.argv[1]]()
    except Exception as exc:
        print(json.dumps({'error':type(exc).__name__,'message':str(exc)}),file=sys.stderr); sys.exit(1)
