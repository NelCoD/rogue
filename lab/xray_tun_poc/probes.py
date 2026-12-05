#!/usr/bin/env python3
"""Fixed-target probes for the isolated Xray TUN experiment."""
import errno
import hashlib
import json
import os
import secrets
import socket
import ssl
import sys

sys.path.insert(0,'/work/tun')
import checks

P=os.environ['GATEWAY_PREFIX']; RESOURCE=P+'.3.3'; TRAP=P+'.3.4'; SERVER=P+'.2.3'
APP_RESOURCE=P+'.1.20'; APP_TRAP=P+'.1.21'


def caps():
    value=next(line.split(':',1)[1].strip() for line in open('/proc/self/status') if line.startswith('CapEff:'))
    if int(value,16): raise ValueError('probe has effective capabilities')
    return value


def udp(host,port,payload,timeout=3):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout); sock.sendto(payload,(host,port)); data,source=sock.recvfrom(65535)
        if source!=(host,port) or data!=payload: raise ValueError('UDP response mismatch')


def unrouted():
    result={}
    for name,host,port in [('resource',RESOURCE,11000),('server_underlay',SERVER,4433)]:
        try:
            with socket.create_connection((host,port),timeout=2): raise ValueError(name+' directly reachable')
        except OSError as exc:
            if exc.errno!=errno.ENETUNREACH: raise ValueError(name+' unexpected direct connection error: '+str(exc)) from exc
            result[name]='ENETUNREACH'
    return {'cap_eff':caps(),'direct_routes_unreachable':result}


def direct_controls():
    udp(RESOURCE,12000,b'direct-resource'); udp(TRAP,12001,b'direct-trap')
    with socket.create_connection((RESOURCE,11000),timeout=3) as sock:
        payload=bytes(range(256))*1024; sock.settimeout(10); sock.sendall(b'ECHO'+payload)
        if checks.exact(sock,len(payload))!=payload: raise ValueError('direct TCP mismatch')
    return {'resource_tcp':True,'resource_udp':True,'trap_udp':True}


def tls_control():
    ctx=ssl.create_default_context(cafile='/ca.crt'); ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    with socket.create_connection((SERVER,4433),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname='rogue-server') as sock: version=sock.version()
    rejected=False
    try:
        with socket.create_connection((SERVER,4433),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname='wrong-server'): pass
    except ssl.SSLCertVerificationError: rejected=True
    if not rejected: raise ValueError('wrong server identity accepted')
    return {'valid_server_certificate':True,'wrong_server_name_rejected':True,'tls_version':version,
            'scope':'independent Python TLS peer, not a negative Xray-client configuration test'}


def tcp_only(host=APP_RESOURCE):
    payload=bytes(range(256))*1024
    with socket.create_connection((host,11000),timeout=10) as sock:
        sock.settimeout(15); sock.sendall(b'ECHO'+payload); reply=checks.exact(sock,len(payload))
    if reply!=payload: raise ValueError('TCP echo mismatch')
    return {'cap_eff':caps(),'tcp_echo_bytes_each_direction':len(payload),'tcp_sha256':hashlib.sha256(payload).hexdigest()}


def positive():
    result=tcp_only()
    for size in (32,512,1200): udp(APP_RESOURCE,12000,secrets.token_bytes(size),8)
    checks.SERVER=APP_RESOURCE
    rows=[checks.workload(name) for name in ('short','large','sequential','long')]
    return {**result,'udp_payload_sizes':[32,512,1200],'workloads':rows}


def forbidden():
    payload=secrets.token_bytes(32)
    try: udp(APP_TRAP,12001,payload,3)
    except (socket.timeout,ConnectionRefusedError): return {'trap_no_response':True,'cap_eff':caps()}
    raise ValueError('forbidden trap responded')


def stopped():
    try:
        with socket.create_connection((APP_RESOURCE,11000),timeout=4) as sock:
            sock.settimeout(4); sock.sendall(b'ECHOafter-stop')
            if checks.exact(sock,len(b'after-stop'))==b'after-stop': raise ValueError('resource reachable after stop')
    except (OSError,EOFError): return {'resource_unreachable_after_stop':True,'cap_eff':caps()}
    raise ValueError('unexpected response after stop')


if __name__=='__main__':
    try: print(json.dumps({'unrouted':unrouted,'controls':direct_controls,'tls':tls_control,'tcp':tcp_only,'tcp_local':lambda:tcp_only(RESOURCE),'positive':positive,'forbidden':forbidden,'stopped':stopped}[sys.argv[1]]()))
    except Exception as exc:
        print(json.dumps({'error':type(exc).__name__,'message':str(exc)}),file=sys.stderr); sys.exit(1)
