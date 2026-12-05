#!/usr/bin/env python3
"""Separate lab resource or UDP trap; fixed local binds only."""
import json
import os
import socket
import sys
import threading
import time
import control

prefix=os.environ['GATEWAY_PREFIX']
if sys.argv[1]=='resource':
    control.SERVER=prefix+'.3.3'
    # Only the TCP and UDP resource are started, not the earlier PoC's trap.
    threading.Thread(target=control.tcp,daemon=True).start()
    def udp():
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind((control.SERVER,12000))
            while True:
                data,source=sock.recvfrom(65535)
                print(json.dumps({'event':'udp_received','source_ip':source[0],'bytes':len(data)}),flush=True)
                sock.sendto(data,source)
    threading.Thread(target=udp,daemon=True).start()
    print(json.dumps({'event':'resource_started','address':control.SERVER}),flush=True)
    while True: time.sleep(60)
else:
    address=prefix+'.3.4'
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((address,12001)); print(json.dumps({'event':'trap_started','address':address}),flush=True)
        while True:
            data,source=sock.recvfrom(65535); sock.sendto(data,source)
