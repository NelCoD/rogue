#!/usr/bin/env python3
"""Fixed local TCP transfer for a temporary offload comparison."""
import hashlib
import json
import os
import socket
import sys

prefix=os.environ['LAB_PREFIX']
server=(prefix+'.142.3',19000)
body=b'local-packet-control-v1\n'*32768
if sys.argv[1]=='server':
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(server); listener.listen(16)
        print(json.dumps({'event':'offload_server_ready'}),flush=True)
        while True:
            conn,_=listener.accept()
            with conn:
                marker=b''
                while len(marker)<2:
                    part=conn.recv(2-len(marker))
                    if not part: break
                    marker+=part
                if marker==b'go': conn.sendall(body)
elif sys.argv[1]=='client':
    received=bytearray()
    with socket.socket() as sock:
        sock.bind((prefix+'.142.2',0)); sock.settimeout(10); sock.connect(server); sock.sendall(b'go')
        while len(received)<len(body):
            part=sock.recv(65536)
            if not part: break
            received.extend(part)
    print(json.dumps({'verified':bytes(received)==body,'bytes':len(received),'sha256':hashlib.sha256(received).hexdigest()}))
else: raise ValueError('unknown role')
