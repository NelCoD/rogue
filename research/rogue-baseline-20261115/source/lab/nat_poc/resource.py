#!/usr/bin/env python3
"""Controlled fixed-address TCP/UDP resource; UDP can fragment."""
import json
import os
import socket
import sys
import threading
import time
sys.path.insert(0,'/work/tun')
import control

prefix=os.environ['GATEWAY_PREFIX']; control.SERVER=prefix+'.3.3'
threading.Thread(target=control.tcp,daemon=True).start()
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.setsockopt(socket.IPPROTO_IP,10,0) # IP_MTU_DISCOVER=IP_PMTUDISC_DONT
    sock.bind((control.SERVER,12000))
    print(json.dumps({'event':'resource_started','address':control.SERVER}),flush=True)
    while True:
        data,source=sock.recvfrom(65535)
        print(json.dumps({'event':'udp_received','source_ip':source[0],'bytes':len(data)}),flush=True)
        sock.sendto(data,source)
