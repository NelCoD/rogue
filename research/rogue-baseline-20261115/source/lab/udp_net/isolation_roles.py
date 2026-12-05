#!/usr/bin/env python3
"""Small fixed-port UDP endpoints and probes used only by the isolated lab."""
import json
import socket
import sys
import time

PORT = 41993


def emit(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def echo():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('0.0.0.0', PORT))
        sock.settimeout(60)
        while True:
            data, source = sock.recvfrom(256)
            if not data.startswith(b'local-isolation:') or len(data)>128: continue
            emit({'received': data.decode('ascii', 'replace')})
            sock.sendto(data, source)


def proxy():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as inbound, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outbound:
        inbound.bind(('0.0.0.0', PORT))
        inbound.settimeout(60); outbound.settimeout(1)
        while True:
            data, source = inbound.recvfrom(256)
            if not data.startswith(b'local-isolation:') or len(data)>128: continue
            outbound.sendto(data, ('server', PORT))
            try: answer, peer = outbound.recvfrom(256)
            except socket.timeout: continue
            if answer == data: inbound.sendto(answer, source)


def probe(host, port, label):
    if not label.startswith('local-isolation:') or len(label)>128: raise ValueError('invalid label')
    data=label.encode('ascii'); outcome='timeout'; error=None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(.8)
        try:
            sock.sendto(data, (host, int(port)))
            answer,_=sock.recvfrom(256)
            outcome='response' if answer==data else 'unexpected_response'
        except socket.timeout: pass
        except OSError as exc: outcome='socket_error'; error=exc.errno
    emit({'outcome':outcome, 'errno':error})


def routes():
    result={}
    for family,path in [('ipv4','/proc/net/route'),('ipv6','/proc/net/ipv6_route')]:
        try:
            with open(path) as f: result[family]=f.read()
        except OSError: result[family]=None
    emit(result)


if __name__=='__main__':
    if len(sys.argv)<2: raise SystemExit('role required')
    if sys.argv[1]=='echo': echo()
    elif sys.argv[1]=='proxy': proxy()
    elif sys.argv[1]=='wait': time.sleep(120)
    elif sys.argv[1]=='probe' and len(sys.argv)==5: probe(*sys.argv[2:])
    elif sys.argv[1]=='routes': routes()
    else: raise SystemExit('unknown role')
