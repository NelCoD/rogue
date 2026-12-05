#!/usr/bin/env python3
"""Fixed local UDP echo control; no arbitrary endpoints."""
import json
import os
import socket
import sys

prefix=os.environ['AWG_LAB_PREFIX']
mode=sys.argv[1]
payload=b'local-ordinary-udp-control-v1'
if mode=='server':
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((prefix+'.143.4',12000))
        print(json.dumps({'event':'udp_control_listening'}),flush=True)
        while True:
            data,source=sock.recvfrom(2048)
            sock.sendto(data,source)
elif mode in ('client','direct'):
    result={'outcome':'error'}
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            if mode=='client': sock.bind((prefix+'.142.4',51823))
            sock.sendto(payload,(prefix+'.142.3',51822) if mode=='client' else (prefix+'.143.4',12000))
            data,_=sock.recvfrom(2048)
            if data==payload: result['outcome']='success'
    except OSError as exc:
        result['error_type']=type(exc).__name__
    print(json.dumps(result))
else:
    raise SystemExit('invalid mode')
