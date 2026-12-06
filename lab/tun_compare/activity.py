"""Bounded application traffic for metadata-only observation away from speed tests."""
import base64
import gzip
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import time

import workload as load

SCRIPT = '/work/tun_compare/activity.py'
MAGIC = b'LABECHO2'
NAMES = ('messages', 'downstream', 'upstream')
SIZES = (((96,192),(64,128)), ((128,24576),(64,8192)), ((24576,128),(8192,64)))
NS = 1_000_000_000
TICKS = 40


def connection(sock,addr):
    sock.settimeout(15)
    if sock.recv(8,socket.MSG_PEEK|socket.MSG_WAITALL)!=MAGIC:
        return standard(sock,addr)
    with sock:
        nonce=load.exact(sock,16)
        sock.sendall(socket.inet_aton(addr[0])+nonce)
        for sizes in SIZES:
            for _ in range(TICKS):
                seq,up,down=struct.unpack('!IHH',load.exact(sock,8))
                if (up,down) not in sizes:
                    raise ValueError('unexpected message size')
                data=hashlib.shake_256(nonce+struct.pack('!I',seq)).digest(up+down)
                if load.exact(sock,up)!=data[:up]:
                    raise ValueError('message mismatch')
                sock.sendall(data[up:])


def application():
    echo=(load.RESOURCE,load.UDP)
    source=socket.inet_aton(load.SERVER)
    with socket.socket() as first,socket.socket() as second,socket.socket(type=socket.SOCK_DGRAM) as udp:
        clients=[]
        for c in (first,second):
            c.settimeout(5)
            c.connect((load.RESOURCE,load.TCP))
            nonce=MAGIC+secrets.token_bytes(8)
            c.sendall(nonce)
            if load.exact(c,20)!=source+nonce:
                raise ValueError('wrong TCP endpoint')
            clients.append((c,nonce))
        udp.connect(echo)
        udp.settimeout(3)
        requested=time.monotonic_ns()
        def ping():
            msg=secrets.token_bytes(96)
            udp.send(msg)
            if udp.recv(256)!=source+msg:
                raise ValueError('wrong UDP endpoint')
        ping()
        start=time.monotonic_ns()+NS//2
        totals=[]
        seq=0
        for sizes in SIZES:
            uploaded=downloaded=0
            for _ in range(TICKS):
                due=start+seq*NS//2
                time.sleep(max(0,due-time.monotonic_ns())/NS)
                for (c,nonce),(up,down) in zip(clients,sizes):
                    data=hashlib.shake_256(nonce+struct.pack('!I',seq)).digest(up+down)
                    c.sendall(struct.pack('!IHH',seq,up,down)+data[:up])
                    if load.exact(c,down)!=data[up:]:
                        raise ValueError('wrong response')
                    uploaded+=up
                    downloaded+=down
                ping()
                if time.monotonic_ns()>=due+NS//2:
                    raise ValueError('traffic schedule missed')
                seq+=1
            totals.append([uploaded,downloaded])
        end=start+60*NS
        time.sleep(max(0,end-time.monotonic_ns())/NS)
        return dict(first_udp=requested,start_ns=start,end_ns=end,udp=seq+1,totals=totals)


def summarize(data,project,name,mode,app):
    from signatures import inspect
    from traffic_detection.classify import behavioral_evidence
    from traffic_detection.runtime import published_references
    expected=[[sum(v[i] for v in sizes)*TICKS for i in range(2)] for sizes in SIZES]
    if (app['totals']!=expected or app['udp']!=121 or app['end_ns']-app['start_ns']!=60*NS
            or not data['checkpoints'][0]['time_ns']<app['first_udp']<app['start_ns']):
        raise ValueError('unverified workload or chronology')
    flows=inspect(data,project,'activity')
    origins={p['flow_id']:data['capture_origin_ns']+p['capture_elapsed_ns'] for p in reversed(data['packets'])}
    kinds=['primary']+(['parallel'] if mode=='flows' else [])+(['udp'] if name=='rogue_split' else [])
    if len(flows)!=len(kinds):
        raise ValueError('unexpected external connection count')
    for f,kind in zip(flows,kinds):
        if (origins[f['flow']]>=app['first_udp'])!=(kind=='udp'):
            raise ValueError('unexpected connection timing')
        f['phase']=kind
    windows=[]
    for index,label in enumerate(NAMES):
        start=app['start_ns']+index*20*NS
        # Validate the recorded window directly. The live AF_PACKET collector
        # imports Linux fcntl and cannot be constructed by the Windows host.
        origin=data['capture_origin_ns']
        if not origin<=start<start+20*NS<=origin+data['capture_duration_ns']:
            raise ValueError('warm interval outside capture')
        rows=[]
        for f in flows:
            packets=[p for p in data['packets'] if p['flow_id']==f['flow'] and
                     start<=data['capture_origin_ns']+p['capture_elapsed_ns']<start+20*NS]
            if (len(packets)<32 or len({p['direction'] for p in packets})!=2
                    or any(p['tcp_flags']['syn'] for p in packets)):
                raise ValueError('incomplete warm window')
            result=behavioral_evidence('tcp',packets,published_references()[0])
            rows.append(dict(kind=f['phase'],packets=len(packets),verdict=result['verdict'],reason=result['reason']))
        windows.append(dict(label=label,flows=rows))
    return dict(flows=flows,windows=windows)


def observe(cmd,compose,work,project,image,name,mode,start_client,execute):
    from aligned import capture
    sensor=capture.start(cmd,compose,work,os.environ,project,image,'router',load.LEFT,load.CLIENT,4433,'tcp')
    try:
        start_client()
        capture.checkpoint(cmd,sensor,1)
        app=json.loads(execute('client','python3',SCRIPT,'probe',user=True,timeout=90))
    finally:
        data=capture.stop(cmd,sensor)
    raw=gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0)
    return dict(app=app,sha256=hashlib.sha256(raw).hexdigest(),metadata_gzip_base64=base64.b64encode(raw).decode(),
                **summarize(data,project,name,mode,app))


def verify(obs,project,name,mode):
    raw=base64.b64decode(obs['metadata_gzip_base64'],validate=True)
    if hashlib.sha256(raw).hexdigest()!=obs['sha256']:
        raise ValueError('changed activity capture')
    expected=summarize(json.loads(gzip.decompress(raw)),project,name,mode,obs['app'])
    if any(obs[k]!=v for k,v in expected.items()):
        raise ValueError('changed activity metadata')


if __name__=='__main__':
    if sys.argv[1]=='serve':
        standard=load.connection
        load.connection=connection
        load.serve()
    elif sys.argv[1]=='probe':
        print(json.dumps(application()))
