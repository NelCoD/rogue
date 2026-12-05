#!/usr/bin/env python3
"""Fixed test targets; no arbitrary destination is accepted from arguments."""
import hashlib
import errno
import json
import os
import socket
import ssl
import struct
import sys
import time
import checks
import workload_contract

P=os.environ['GATEWAY_PREFIX']; APP=P+'.1.2'; RESOURCE=P+'.3.3'; TRAP=P+'.3.4'
APP_RESOURCE=P+'.1.20'; APP_TRAP=P+'.1.21'


def echo(target,port,payload=b'gateway-probe',timeout=2):
    return checks.echo(target,port,payload,timeout=timeout)


def cap_check():
    status=open('/proc/self/status').read().splitlines()
    cap=next(x.split(':',1)[1].strip() for x in status if x.startswith('CapEff:'))
    if int(cap,16)!=0: raise ValueError('application has effective capabilities')
    return cap


def direct_unrouted():
    cap=cap_check()
    outcomes={}
    for label,action in (
        ('resource',lambda:echo(RESOURCE,12000,timeout=1)),
        ('server_underlay',lambda:socket.create_connection((P+'.2.3',4433),timeout=1))):
        try:
            result=action()
            if result is not None: result.close()
        except OSError as exc:
            if exc.errno!=errno.ENETUNREACH: raise ValueError(label+' failed for an unexpected reason') from exc
            outcomes[label]='ENETUNREACH'
        else: raise ValueError(label+' directly reachable')
    print(json.dumps({'direct_routes_unreachable':outcomes,'cap_eff':cap}))


def direct_controls():
    echo(RESOURCE,12000); echo(TRAP,12001)
    print(json.dumps({'resource_direct_positive':True,'trap_direct_positive':True}))


def positive():
    cap=cap_check(); payload=bytes(range(256))*1024
    checks.SERVER=APP_RESOURCE
    started=time.monotonic()
    with socket.create_connection((APP_RESOURCE,11000),timeout=10) as conn:
        conn.settimeout(15); conn.sendall(b'ECHO'+payload); reply=checks.exact(conn,len(payload))
    if reply!=payload: raise ValueError('incorrect TCP echo')
    duration=round((time.monotonic()-started)*1000,3)
    for size in (0,1,100,1372): echo(APP_RESOURCE,12000,bytes([size%251])*size,5)
    # An explicit route points to the trap, so this tests policy, not ENETUNREACH.
    try: echo(APP_TRAP,12001,b'trap-control',1)
    except socket.timeout: denied=True
    else: raise ValueError('forbidden destination replied')
    rows=[checks.workload(name) for name in ('short','large','sequential','long')]
    print(json.dumps({'cap_eff':cap,'tcp_echo_bytes_each_direction':len(payload),'tcp_sha256':hashlib.sha256(payload).hexdigest(),
       'tcp_roundtrip_ms':duration,'udp_payload_sizes':[0,1,100,1372],'trap_timed_out':denied,
       'workload_spec_sha256':workload_contract.SPEC_SHA256,'workloads':rows}))


def stopped():
    cap=cap_check()
    try: echo(APP_RESOURCE,12000,b'after-stop',2)
    except OSError as exc:
        print(json.dumps({'resource_unreachable_after_stop':True,'error':type(exc).__name__,'cap_eff':cap})); return
    raise ValueError('resource reachable after server stop')


def checksum(data):
    if len(data)%2: data+=b'\0'
    value=sum(struct.unpack('!'+str(len(data)//2)+'H',data))
    while value>>16: value=(value&0xffff)+(value>>16)
    return (~value)&0xffff


def packet(destination,payload,source=APP):
    # IPv4 UDP checksum 0 is valid; IPv4 header checksum is calculated here.
    udp=struct.pack('!HHHH',34567,12000 if destination==RESOURCE else 12001,8+len(payload),0)+payload
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),123,0,64,17,0,socket.inet_aton(source),socket.inet_aton(destination))
    return header[:10]+struct.pack('!H',checksum(header))+header[12:]+udp


def injected_peer():
    """Authenticated client bypasses the client filter; server must enforce it."""
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations('/certs/ca.crt'); ctx.load_cert_chain('/certs/client.crt','/certs/client.key')
    with socket.create_connection(('server',4433),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname='rogue-server') as sock:
            if checks.exact(sock,12)!=b'ROGUE-TUN-1\n': raise ValueError('no readiness')
            good=packet(RESOURCE,b'injected-allowed')
            sock.sendall(struct.pack('!H',len(good))+good)
            n=struct.unpack('!H',checks.exact(sock,2))[0]; reply=checks.exact(sock,n)
            if reply[12:16]!=socket.inet_aton(RESOURCE) or reply[16:20]!=socket.inet_aton(APP) or reply[28:]!=b'injected-allowed':
                raise ValueError('server-side positive control failed')
            bad=packet(TRAP,b'injected-forbidden'); sock.sendall(struct.pack('!H',len(bad))+bad)
            spoof=packet(RESOURCE,b'injected-spoof',P+'.1.9'); sock.sendall(struct.pack('!H',len(spoof))+spoof)
            fragment=bytearray(packet(RESOURCE,b'injected-fragment'))
            fragment[6:8]=b'\x20\x00'; fragment[10:12]=b'\0\0'
            fragment[10:12]=struct.pack('!H',checksum(fragment[:20])); sock.sendall(struct.pack('!H',len(fragment))+fragment)
            sock.settimeout(1)
            try: sock.recv(2)
            except socket.timeout: pass
            else: raise ValueError('forbidden injected packet received response or peer closed')
    print(json.dumps({'authenticated_injection_allowed_echo':True,'authenticated_injection_denied_no_response':True}))

if __name__=='__main__':
    try:
        {'unrouted':direct_unrouted,'controls':direct_controls,'positive':positive,'stopped':stopped,'injected':injected_peer}[sys.argv[1]]()
    except Exception as exc:
        print(json.dumps({'error':type(exc).__name__,'message':str(exc)}),file=sys.stderr); sys.exit(1)
