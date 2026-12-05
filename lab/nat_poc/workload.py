#!/usr/bin/env python3
"""One independently measured HTTP session over an already-warm NAT tunnel."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import time
import workload_contract as contract


def session(load,repetition,tunnel_id,target):
    if load not in contract.LOADS or not 1<=repetition<=20 or not tunnel_id: raise ValueError('invalid case')
    spec=contract.LOADS[load]; started=time.monotonic(); conn=None
    row={'kind':'rogue','variant':'tun-mtls-tcp-kernel-nat','load':load,'repetition':repetition,
         'tunnel_id':tunnel_id,'measurement_mode':'warm_tunnel_tcp_session','outcome':'error',
         'latency_ms':None,'connect_ms':None,'first_verified_ms':None,'useful_up':0,'useful_down':0,'attempts':[],
         'workload_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
         'contract_source_sha256':hashlib.sha256(Path(contract.__file__).read_bytes()).hexdigest()}
    try:
        conn=socket.create_connection((target,11000),timeout=8)
        conn.settimeout(8); row['connect_ms']=round((time.monotonic()-started)*1000,2); pending=b''
        with conn:
            for i in range(spec['requests']):
                if i and spec['pause_seconds']: time.sleep(spec['pause_seconds'])
                attempt={'outcome':'error','latency_ms':None}; row['attempts'].append(attempt); began=time.monotonic()
                close=i==spec['requests']-1
                query=contract.REQUEST_TEMPLATE.format(path=spec['path'],connection='close' if close else 'keep-alive').encode('ascii')
                conn.sendall(query)
                while b'\r\n\r\n' not in pending:
                    chunk=conn.recv(65536)
                    if not chunk: raise EOFError('incomplete header')
                    pending+=chunk
                    if b'\r\n\r\n' not in pending and len(pending)>8192: raise ValueError('header too large')
                header,pending=pending.split(b'\r\n\r\n',1)
                if not header.startswith(b'HTTP/1.1 200'): raise ValueError('incorrect response status')
                length=int(next(x.split(b':',1)[1] for x in header.split(b'\r\n') if x.lower().startswith(b'content-length:')))
                expected=contract.BODIES[spec['path']]
                if length!=len(expected): raise ValueError('incorrect response length')
                while len(pending)<length:
                    chunk=conn.recv(min(65536,length-len(pending)))
                    if not chunk: raise EOFError('incomplete body')
                    pending+=chunk
                body,pending=pending[:length],pending[length:]
                if body!=expected: raise ValueError('incorrect response body')
                if row['first_verified_ms'] is None: row['first_verified_ms']=(time.monotonic()-started)*1000
                row['useful_up']+=len(query); row['useful_down']+=len(body)
                attempt.update(outcome='success',latency_ms=round((time.monotonic()-began)*1000,2))
        row.update(outcome='success',latency_ms=round((time.monotonic()-started)*1000,2))
    except (OSError,ValueError,EOFError,StopIteration) as exc:
        row['reason']='timeout' if isinstance(exc,TimeoutError) else 'connection or response failure'
    finally:
        if conn is not None:
            with contextlib.suppress(OSError): conn.close()
    row['session_duration_ms']=round((time.monotonic()-started)*1000,2)
    return row

if __name__=='__main__':
    try:
        prefix=os.environ['GATEWAY_PREFIX']; load=sys.argv[1]; repetition=int(sys.argv[2]); tunnel=sys.argv[3]
        print(json.dumps(session(load,repetition,tunnel,prefix+'.1.20')))
    except (KeyError,ValueError,IndexError) as exc:
        print(json.dumps({'error':type(exc).__name__}),file=sys.stderr); sys.exit(1)
