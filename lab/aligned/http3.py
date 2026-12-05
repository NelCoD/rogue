#!/usr/bin/env python3
"""Small verified HTTP/3 control for isolated local QUIC experiments."""
import asyncio
import json
import os
import sys
import time

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection,H3_ALPN
from aioquic.h3.events import DataReceived,HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated,ProtocolNegotiated

sys.path.insert(0,'/work/lab')
import workload_contract as contract

prefix=os.environ['LAB_PREFIX']


class Server(QuicConnectionProtocol):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs); self.http=None

    def quic_event_received(self,event):
        if isinstance(event,ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.http=H3Connection(self._quic)
        if self.http is None: return
        for item in self.http.handle_event(event):
            if isinstance(item,HeadersReceived) and item.stream_ended:
                headers=dict(item.headers)
                path=headers.get(b':path',b'').decode('ascii',errors='replace')
                if headers.get(b':method')!=b'GET' or path not in ('/short','/large'):
                    self.http.send_headers(item.stream_id,[(b':status',b'404')],end_stream=True)
                else:
                    body=contract.BODIES[path]
                    self.http.send_headers(item.stream_id,[(b':status',b'200'),(b'content-length',str(len(body)).encode())])
                    self.http.send_data(item.stream_id,body,end_stream=True)
                self.transmit()


class Client(QuicConnectionProtocol):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs); self.http=H3Connection(self._quic); self.pending={}; self.alpn=None

    def quic_event_received(self,event):
        if isinstance(event,ProtocolNegotiated): self.alpn=event.alpn_protocol
        for item in self.http.handle_event(event):
            if not isinstance(item,(HeadersReceived,DataReceived)) or item.stream_id not in self.pending: continue
            state=self.pending[item.stream_id]
            if isinstance(item,HeadersReceived): state['status']=dict(item.headers).get(b':status')
            else:
                state['body'].extend(item.data)
                if len(state['body'])>800000 and not state['future'].done(): state['future'].set_exception(ValueError('body too large'))
            if item.stream_ended and not state['future'].done(): state['future'].set_result((state['status'],bytes(state['body'])))
        if isinstance(event,ConnectionTerminated):
            for state in self.pending.values():
                if not state['future'].done(): state['future'].set_exception(ConnectionError('QUIC terminated'))

    async def get(self,path):
        stream=self._quic.get_next_available_stream_id()
        future=asyncio.get_running_loop().create_future()
        self.pending[stream]={'future':future,'body':bytearray(),'status':None}
        self.http.send_headers(stream,[(b':method',b'GET'),(b':scheme',b'https'),
                                       (b':authority',b'rogue-server'),(b':path',path.encode())],end_stream=True)
        self.transmit()
        try: status,body=await asyncio.wait_for(future,20)
        finally: self.pending.pop(stream,None)
        if status!=b'200' or body!=contract.BODIES[path]: raise ValueError('HTTP/3 response mismatch')
        return len(body)


async def server():
    config=QuicConfiguration(is_client=False,alpn_protocols=H3_ALPN)
    config.load_cert_chain('/certs/server.crt','/certs/server.key')
    listener=await serve(prefix+'.143.3',51820,configuration=config,create_protocol=Server)
    print(json.dumps({'event':'http3_ready'}),flush=True)
    try: await asyncio.Future()
    finally: listener.close()


async def client(phase,load,spec):
    started=time.monotonic_ns()
    config=QuicConfiguration(is_client=True,alpn_protocols=H3_ALPN,server_name='rogue-server')
    config.load_verify_locations('/certs/ca.crt')
    async with connect(prefix+'.142.3',51820,configuration=config,local_port=51821,create_protocol=Client) as conn:
        if conn.alpn not in H3_ALPN: raise ValueError('HTTP/3 ALPN not negotiated')
        if phase=='warm':
            await conn.get('/short')
            print(json.dumps({'event':'prewarm_ready'}),flush=True)
            if (await asyncio.to_thread(sys.stdin.readline)).strip()!='begin': raise EOFError('missing begin signal')
            started=time.monotonic_ns()
        total=0
        for i in range(spec['requests']):
            if i and spec['pause_seconds']: await asyncio.sleep(spec['pause_seconds'])
            total+=await conn.get(spec['path'])
        ended=time.monotonic_ns()
        print(json.dumps({'event':'workload_complete','outcome':'success','group':'http3','phase':phase,'load':load,'verified_bytes':total,
                          'start_ns':started,'end_ns':ended,'prewarm_verified':phase=='warm',
                          'connection_reused':phase=='warm','negotiated':{'alpn':conn.alpn},
                          'application_protocol':'HTTP/3'}),flush=True)
        if (await asyncio.to_thread(sys.stdin.readline)).strip()!='release': raise EOFError('missing release signal')


if __name__=='__main__':
    if sys.argv[1]=='server': asyncio.run(server())
    elif sys.argv[1]=='client': asyncio.run(asyncio.wait_for(client(sys.argv[2],sys.argv[3],json.loads(sys.argv[4])),90))
    else: raise ValueError('invalid role')
