#!/usr/bin/env python3
"""Local QUIC-stream and plain UDP echo workloads with verified responses."""
import asyncio
import json
import os
import socket
import sys

sys.path.insert(0, '/work/lab')
import workload_contract as contract
import dataset_scenarios
contract.LOADS.update(dataset_scenarios.EXTRA)

PREFIX=os.environ['LAB_PREFIX']
FRONT=(PREFIX+'.142.3',51820)
CLIENT=(PREFIX+'.142.2',51821)
BACK=(PREFIX+'.143.3',51820)
SIZES={'short':contract.BODIES['/short'],'large':contract.BODIES['/large']}


def udp_server():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(BACK)
        print(json.dumps({'event':'control_ready','kind':'udp'}),flush=True)
        while True:
            data, peer=sock.recvfrom(2048)
            if peer==(PREFIX+'.143.2',51820): sock.sendto(data,peer)


def udp_client(load):
    spec=contract.LOADS[load]
    payload=SIZES['large' if load=='large' else 'short']
    count=0
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(CLIENT); sock.settimeout(3)
        for request in range(spec['requests']):
            if request and spec['pause_seconds']: import_time_sleep(spec['pause_seconds'])
            for pos in range(0,len(payload),1024):
                chunk=payload[pos:pos+1024]
                sock.sendto(chunk,FRONT)
                response,source=sock.recvfrom(2048)
                if source!=FRONT or response!=chunk: raise ValueError('UDP response mismatch')
                count+=len(response)
    return count


def import_time_sleep(delay):
    import time
    time.sleep(delay)


async def quic_server():
    from aioquic.asyncio import serve
    from aioquic.quic.configuration import QuicConfiguration
    async def handle(reader,writer):
        try:
            while True:
                marker=await reader.readexactly(1)
                if marker not in (b'S',b'L'): break
                writer.write(SIZES['large' if marker==b'L' else 'short'])
                await writer.drain()
        except (asyncio.IncompleteReadError,ConnectionError):
            pass
        finally:
            writer.write_eof()
    def on_stream(reader,writer): asyncio.create_task(handle(reader,writer))
    config=QuicConfiguration(is_client=False,alpn_protocols=['rogue-lab-echo-v1'])
    config.load_cert_chain('/certs/server.crt','/certs/server.key')
    server=await serve(BACK[0],BACK[1],configuration=config,stream_handler=on_stream)
    print(json.dumps({'event':'control_ready','kind':'quic'}),flush=True)
    try: await asyncio.Future()
    finally: server.close()


async def quic_client(load):
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    spec=contract.LOADS[load]
    payload=SIZES['large' if load=='large' else 'short']
    config=QuicConfiguration(is_client=True,alpn_protocols=['rogue-lab-echo-v1'],server_name='rogue-server')
    config.load_verify_locations('/certs/ca.crt')
    total=0
    async with connect(FRONT[0],FRONT[1],configuration=config,local_port=CLIENT[1]) as conn:
        reader,writer=await conn.create_stream()
        for request in range(spec['requests']):
            if request and spec['pause_seconds']: await asyncio.sleep(spec['pause_seconds'])
            writer.write(b'L' if load=='large' else b'S')
            await writer.drain()
            body=await reader.readexactly(len(payload))
            if body!=payload: raise ValueError('QUIC response mismatch')
            total+=len(body)
        writer.write_eof()
    return total


def main():
    role,kind=sys.argv[1:3]
    if role=='server':
        if kind=='udp': udp_server()
        elif kind=='quic': asyncio.run(quic_server())
        else: raise ValueError('unknown control')
    elif role=='client':
        load=sys.argv[3]
        if load not in contract.LOADS: raise ValueError('invalid load')
        count=udp_client(load) if kind=='udp' else asyncio.run(asyncio.wait_for(quic_client(load),timeout=60))
        print(json.dumps({'outcome':'success','kind':kind,'load':load,'verified_bytes':count}))
    else: raise ValueError('invalid role')


if __name__=='__main__': main()
