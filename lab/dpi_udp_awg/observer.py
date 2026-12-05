#!/usr/bin/env python3
"""Fixed-endpoint UDP observer, with unconditional lab-only drop mode."""
import json
import os
import select
import signal
import socket
import contextlib


def direction(side, source, client, server):
    if side == 'front' and source == client:
        return 'client_to_server'
    if side == 'back' and source == server:
        return 'server_to_client'
    return None


def main():
    prefix = os.environ['AWG_LAB_PREFIX']
    mode = os.environ['AWG_DPI_MODE']
    if mode not in ('pass', 'drop'):
        raise ValueError('invalid mode')
    client = (prefix + '.142.2', 51821)
    server = (prefix + '.143.3', 51820)
    stats = {name: {'received': 0, 'forwarded': 0, 'dropped': 0, 'send_errors': 0, 'bytes': 0}
             for name in ('client_to_server', 'server_to_client')}
    control_stats = {name: {'received': 0, 'forwarded': 0, 'dropped': 0, 'send_errors': 0, 'bytes': 0}
                     for name in ('client_to_server','server_to_client')}
    first={'candidate':None,'control':None}
    with_control = os.environ.get('AWG_DPI_CONTROL') == '1'
    ignored = 0
    running = True
    def stop(_signal, _frame):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    with contextlib.ExitStack() as stack:
        front=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        back=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        front.bind((prefix + '.142.3', 51820))
        back.bind((prefix + '.143.2', 51820))
        routes={front:(back,client,server,'client_to_server',stats),back:(front,server,client,'server_to_client',stats)}
        if with_control:
            cfront=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            cback=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            cfront.bind((prefix+'.142.3',51822)); cback.bind((prefix+'.143.2',51822))
            cclient=(prefix+'.142.4',51823); cserver=(prefix+'.143.4',12000)
            routes[cfront]=(cback,cclient,cserver,'client_to_server',control_stats)
            routes[cback]=(cfront,cserver,cclient,'server_to_client',control_stats)
        print(json.dumps({'event': 'listening'}), flush=True)
        while running:
            ready, _, _ = select.select(list(routes), [], [], .2)
            for sock in ready:
                data, source = sock.recvfrom(65535)
                destination,expected,target,name,collection=routes[sock]
                if source!=expected:
                    ignored += 1
                    continue
                entry = collection[name]
                label='candidate' if collection is stats else 'control'
                if name=='client_to_server' and first[label] is None:
                    first[label]=len(data)
                entry['received'] += 1
                entry['bytes'] += len(data)
                if mode == 'drop':
                    entry['dropped'] += 1
                    continue
                try:
                    sent = destination.sendto(data,target)
                    if sent != len(data):
                        raise OSError('short UDP send')
                    entry['forwarded'] += 1
                except OSError:
                    entry['send_errors'] += 1
    summary={'event':'stopped','mode':mode,'directions':stats,'ignored':ignored}
    if with_control:
        summary['control_directions']=control_stats
        summary['first_candidate_datagram_bytes']=first['candidate']
        summary['first_control_datagram_bytes']=first['control']
    print(json.dumps(summary), flush=True)


if __name__ == '__main__':
    main()
