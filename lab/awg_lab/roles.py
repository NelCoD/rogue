#!/usr/bin/env python3
"""Fixed endpoints for an isolated, experimental AWG laboratory.

This is a TCP-over-TUN test rig, not a general VPN proxy or a Windows client.
No command accepts an arbitrary destination from a network peer.
"""
import base64
import binascii
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time
import udp_impair
import workload_contract

TUN_SERVER='10.253.240.1'
TUN_CLIENT='10.253.240.2'
BODY=b'Local AWG lab control.\n'
REQUEST=b'GET /short HTTP/1.1\r\nHost: control\r\nConnection: close\r\n\r\n'
RESPONSE=b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(BODY)).encode()+b'\r\nConnection: close\r\n\r\n'+BODY
UDP_SERVER=51820
UDP_CLIENT=51821
OBSERVER_PORT=51820
APP_PORT=11000
TUN_PORT=12000
CONTROL_PORT=11000
PROFILES={
    'baseline':{'loss':0.0,'delay_ms':0.0,'hold_probability':0.0,'hold_ms':0.0},
    'delay':{'loss':0.0,'delay_ms':25.0,'hold_probability':0.0,'hold_ms':0.0},
    'loss':{'loss':0.25,'delay_ms':2.0,'hold_probability':0.0,'hold_ms':0.0},
    'reorder':{'loss':0.0,'delay_ms':2.0,'hold_probability':0.5,'hold_ms':40.0},
}
AWG_PROFILES={'default':{}, 'junk3':{'jc':3,'jmin':40,'jmax':80}}


def prefix():
    value=os.environ.get('AWG_LAB_PREFIX','')
    try:
        net=ipaddress.ip_network(value+'.0.0/16',strict=True)
        blocks=tuple(map(ipaddress.ip_network,('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
        if net.version!=4 or not any(net.subnet_of(n) for n in blocks): raise ValueError()
    except ValueError: raise ValueError('invalid private lab prefix') from None
    return value


def addr(octets): return prefix()+'.'+octets


def run_checked(argv):
    subprocess.run(argv,check=True,timeout=10,stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def read_raw_key(path):
    try:
        value=base64.b64decode(Path(path).read_bytes().strip(),validate=True)
        if len(value)!=32: raise ValueError()
        return value
    except (OSError,ValueError,binascii.Error): raise ValueError('invalid key material') from None


def uapi_request(role,private,remote,awg_profile='default'):
    """Only fixed peers/ports; raw secret is sent to the local Unix socket."""
    if role not in ('client','server') or len(private)!=32 or len(remote)!=32 or awg_profile not in AWG_PROFILES:
        raise ValueError('invalid peer configuration')
    port=UDP_CLIENT if role=='client' else UDP_SERVER
    allowed=TUN_SERVER+'/32' if role=='client' else TUN_CLIENT+'/32'
    lines=['set=1','private_key='+private.hex(),'listen_port='+str(port)]
    if role=='client': lines += [key+'='+str(value) for key,value in AWG_PROFILES[awg_profile].items()]
    lines += ['public_key='+remote.hex(),'allowed_ip='+allowed]
    if role=='client': lines.append('endpoint='+addr('142.3')+':'+str(OBSERVER_PORT))
    return ('\n'.join(lines)+'\n\n').encode('ascii')


def apply_uapi(payload):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(2); sock.connect('/var/run/amneziawg/awg0.sock'); sock.sendall(payload)
        reply=b''
        while b'\n\n' not in reply and len(reply)<1024:
            chunk=sock.recv(1024-len(reply))
            if not chunk: break
            reply+=chunk
        if reply!=b'errno=0\n\n': raise RuntimeError('AWG UAPI rejected configuration')


def read_uapi_junk():
    """Read only nonsecret junk settings; never return or log other UAPI fields."""
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(2); sock.connect('/var/run/amneziawg/awg0.sock'); sock.sendall(b'get=1\n\n')
        reply=b''
        while b'\n\n' not in reply and len(reply)<65536:
            chunk=sock.recv(min(4096,65536-len(reply)))
            if not chunk: break
            reply+=chunk
    if not reply.endswith(b'errno=0\n\n'): raise RuntimeError('AWG UAPI readback failed')
    values={'jc':0,'jmin':0,'jmax':0}; seen=set()
    for line in reply.splitlines():
        key,sep,value=line.partition(b'=')
        if sep and key in (b'jc',b'jmin',b'jmax'):
            name=key.decode('ascii')
            if name in seen or not value.isdigit(): raise RuntimeError('invalid AWG UAPI profile readback')
            seen.add(name); values[name]=int(value)
    return values


def configure_tunnel(role, daemon):
    if role not in ('client','server'): raise ValueError('invalid peer role')
    private=read_raw_key('/keys/private'); remote=read_raw_key('/keys/peer.pub')
    backend=os.environ.get('AWG_LAB_CONFIG_BACKEND','uapi')
    if backend not in ('uapi','cli'): raise ValueError('invalid configuration backend')
    profile=os.environ.get('AWG_LAB_TRANSPORT_PROFILE','default')
    if profile not in AWG_PROFILES: raise ValueError('invalid AWG profile')
    payload=uapi_request(role,private,remote,profile)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        if daemon.poll() is not None: raise RuntimeError('AWG process exited before interface was ready')
        if backend=='uapi':
            try: apply_uapi(payload); break
            except (FileNotFoundError,ConnectionRefusedError): time.sleep(.1)
        else:
            probe=subprocess.run(['awg','show','awg0'],stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2)
            if probe.returncode==0: break
            time.sleep(.1)
    else: raise RuntimeError('AWG control interface was not ready')
    if backend=='cli':
        port=UDP_CLIENT if role=='client' else UDP_SERVER
        allowed=TUN_SERVER+'/32' if role=='client' else TUN_CLIENT+'/32'
        cmd=['awg','set','awg0','private-key','/keys/private','listen-port',str(port)]
        if role=='client':
            for key,value in AWG_PROFILES[profile].items(): cmd.extend((key,str(value)))
        cmd+=['peer',base64.b64encode(remote).decode('ascii'),'allowed-ips',allowed]
        if role=='client': cmd+=['endpoint',addr('142.3')+':'+str(OBSERVER_PORT)]
        run_checked(cmd)
    expected={'jc':0,'jmin':0,'jmax':0}
    if role=='client': expected.update(AWG_PROFILES[profile])
    if read_uapi_junk()!=expected: raise RuntimeError('AWG profile readback did not match')
    print(json.dumps({'role':role,'status':'profile_verified','backend':backend,
                      'profile':profile if role=='client' else 'default','junk':expected}),flush=True)
    local=TUN_CLIENT if role=='client' else TUN_SERVER
    run_checked(['ip','address','add',local+'/30','dev','awg0'])
    run_checked(['ip','link','set','dev','awg0','up'])


def listen_tcp(address,port):
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    sock.bind((address,port)); sock.listen(8); sock.settimeout(1)
    return sock


def pump(left,right):
    """Relay a bounded pair of fixed sockets; no protocol-selected destination."""
    left.settimeout(8); right.settimeout(8)
    active={left:right,right:left}; deadline=time.monotonic()+15
    while active and time.monotonic()<deadline:
        ready,_,_=select.select(list(active),[],[],.25)
        for source in ready:
            destination=active[source]
            data=source.recv(65536)
            if not data:
                del active[source]
                with contextlib.suppress(OSError): destination.shutdown(socket.SHUT_WR)
            else: destination.sendall(data)


def fixed_proxy(listen_address,listen_port,target_address,target_port,daemon):
    with listen_tcp(listen_address,listen_port) as listener:
        print(json.dumps({'role':'proxy','status':'listening'}),flush=True)
        while daemon.poll() is None:
            try: conn,_=listener.accept()
            except socket.timeout: continue
            with conn:
                try:
                    with socket.create_connection((target_address,target_port),timeout=8) as upstream:
                        pump(conn,upstream)
                except (OSError,ValueError): pass
    raise RuntimeError('AWG process exited')


def peer(role):
    if not Path('/dev/net/tun').exists(): raise RuntimeError('TUN device unavailable')
    daemon=subprocess.Popen(['amneziawg-go','-f','awg0'],stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        configure_tunnel(role,daemon)
        if role=='client': fixed_proxy(addr('141.3'),APP_PORT,TUN_SERVER,TUN_PORT,daemon)
        else: fixed_proxy(TUN_SERVER,TUN_PORT,addr('144.3'),CONTROL_PORT,daemon)
    finally:
        daemon.terminate()
        try: daemon.wait(timeout=3)
        except subprocess.TimeoutExpired: daemon.kill(); daemon.wait(timeout=3)


def observer():
    client=(addr('142.2'),UDP_CLIENT); server=(addr('143.3'),UDP_SERVER)
    profile=os.environ.get('AWG_LAB_PROFILE','baseline')
    if profile not in PROFILES: raise ValueError('invalid impairment profile')
    seed=int(os.environ.get('AWG_LAB_SEED','20261114'))
    queue=udp_impair.DatagramQueue(seed,**PROFILES[profile])
    ignored=0; running=True
    accepted={'client_to_server':0,'server_to_client':0}
    highest={'client_to_server':0,'server_to_client':0}
    reordered={'client_to_server':0,'server_to_client':0}; announced=set()
    def stop(_signal,_frame):
        nonlocal running
        running=False
    signal.signal(signal.SIGTERM,stop)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as front, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as back:
        front.bind((addr('142.3'),OBSERVER_PORT)); back.bind((addr('143.2'),OBSERVER_PORT))
        sockets={'front':front,'back':back}
        def send(data,destination):
            side,address,direction,sequence=destination
            sent=sockets[side].sendto(data,address)
            if sent!=len(data): raise OSError('partial UDP send')
            if sequence<highest[direction]: reordered[direction]+=1
            highest[direction]=max(highest[direction],sequence)
            if direction not in announced:
                announced.add(direction); print(json.dumps({'role':'observer','seen':direction}),flush=True)
            return sent
        print(json.dumps({'role':'observer','status':'listening'}),flush=True)
        while running:
            now=time.monotonic(); queue.forward_due(now,send); timeout=.25
            if queue.pending: timeout=min(timeout,max(0,queue.pending[0][0]-now))
            ready,_,_=select.select([front,back],[],[],timeout)
            for sock in ready:
                data,source=sock.recvfrom(65535)
                if sock is front and source==client:
                    direction='client_to_server'; accepted[direction]+=1
                    queue.enqueue(time.monotonic(),direction,('back',server,direction,accepted[direction]),data)
                elif sock is back and source==server:
                    direction='server_to_client'; accepted[direction]+=1
                    queue.enqueue(time.monotonic(),direction,('front',client,direction,accepted[direction]),data)
                else: ignored+=1
        # A bounded drain avoids treating queued packets as zero after shutdown.
        until=time.monotonic()+.2
        while queue.pending and time.monotonic()<until:
            now=time.monotonic(); queue.forward_due(now,send)
            if queue.pending: time.sleep(min(.01,max(0,queue.pending[0][0]-now)))
        summary=queue.snapshot()
    print(json.dumps({'role':'observer','status':'stopped','profile':profile,'seed':seed,
                      'parameters':PROFILES[profile],'ignored':ignored,'reordered':reordered,
                      **summary}),flush=True)


def control_connection(conn):
    """Legacy smoke plus the same bounded HTTP/1.1 exchange as lab.http_reply."""
    conn.settimeout(4); pending=b''
    for _ in range(8):
        while b'\r\n\r\n' not in pending and len(pending)<8192:
            part=conn.recv(2048)
            if not part: return
            pending+=part
        if b'\r\n\r\n' not in pending: return
        request,pending=pending.split(b'\r\n\r\n',1)
        if request+b'\r\n\r\n'==REQUEST:
            conn.sendall(RESPONSE); return
        line=request.split(b'\r\n',1)[0].split()
        if len(line)!=3 or line[0]!=b'GET': return
        try: body=workload_contract.BODIES[line[1].decode('ascii')]
        except (KeyError,UnicodeError): return
        close=b'connection: close' in request.lower()
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: '+(b'close' if close else b'keep-alive')+b'\r\n\r\n'+body)
        if close: return

def control():
    with listen_tcp(addr('144.3'),CONTROL_PORT) as server:
        while True:
            try: conn,_=server.accept()
            except socket.timeout: continue
            with conn:
                try: control_connection(conn)
                except (OSError,ValueError): pass


def request_once():
    started=time.monotonic()
    with socket.create_connection((addr('141.3'),APP_PORT),timeout=10) as conn:
        conn.settimeout(10); conn.sendall(REQUEST); received=b''
        while len(received)<len(RESPONSE):
            part=conn.recv(len(RESPONSE)-len(received))
            if not part: break
            received+=part
        if received!=RESPONSE: raise ValueError('incorrect or incomplete control response')
    return round((time.monotonic()-started)*1000,2)

def workload_session(case,tunnel_id):
    """One TCP session in an already-established shared AWG tunnel, no retries."""
    load=case['load']; spec=workload_contract.LOADS[load]; started=time.monotonic(); conn=None
    row={'kind':'awg','variant':os.environ.get('AWG_LAB_TRANSPORT_PROFILE','default'),
         'load':load,'repetition':case['repetition'],'tunnel_id':tunnel_id,
         'measurement_mode':'warm_tunnel_tcp_session','outcome':'error',
         'latency_ms':None,'connect_ms':None,'first_verified_ms':None,
         'useful_up':0,'useful_down':0,'attempts':[]}
    try:
        conn=socket.create_connection((addr('141.3'),APP_PORT),timeout=8)
        conn.settimeout(8); row['connect_ms']=round((time.monotonic()-started)*1000,2)
        pending=b''
        with conn:
            for i in range(spec['requests']):
                if i and spec['pause_seconds']: time.sleep(spec['pause_seconds'])
                attempt={'outcome':'error','latency_ms':None}; row['attempts'].append(attempt); began=time.monotonic()
                close=i==spec['requests']-1
                query=workload_contract.REQUEST_TEMPLATE.format(path=spec['path'],connection='close' if close else 'keep-alive').encode('ascii')
                conn.sendall(query)
                while b'\r\n\r\n' not in pending:
                    part=conn.recv(65536)
                    if not part: raise EOFError('incomplete header')
                    pending+=part
                    if b'\r\n\r\n' not in pending and len(pending)>8192: raise ValueError('header too large')
                header,pending=pending.split(b'\r\n\r\n',1)
                if not header.startswith(b'HTTP/1.1 200'): raise ValueError('incorrect response')
                length=int(next(x.split(b':',1)[1] for x in header.split(b'\r\n') if x.lower().startswith(b'content-length:')))
                expected=workload_contract.BODIES[spec['path']]
                if length!=len(expected): raise ValueError('incorrect length')
                while len(pending)<length:
                    part=conn.recv(min(65536,length-len(pending)))
                    if not part: raise EOFError('incomplete body')
                    pending+=part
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


def app():
    # A TCP listener says nothing about remote readiness: require exact bytes.
    suite=os.environ.get('AWG_LAB_SUITE','0')=='1'
    if suite:
        print(json.dumps({'role':'workload_identity',
                          'roles_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                          'contract_sha256':hashlib.sha256(Path(workload_contract.__file__).read_bytes()).hexdigest(),
                          'workload_spec_sha256':workload_contract.SPEC_SHA256}),flush=True)
    started=time.monotonic(); deadline=started+30; latency=None; attempts=0
    while time.monotonic()<deadline:
        attempts+=1
        try: latency=request_once(); break
        except (OSError,ValueError): time.sleep(.25)
    if latency is None: raise RuntimeError('verified end-to-end response unavailable')
    total_ms=round((time.monotonic()-started)*1000,2)
    plan=[]; rows=[]
    if suite:
        tunnel_id=os.environ.get('AWG_LAB_TUNNEL_ID','')
        if not tunnel_id: raise ValueError('missing tunnel identifier')
        plan=workload_contract.build_plan(int(os.environ.get('AWG_LAB_SEED','20261114')),
                                          int(os.environ.get('AWG_LAB_PER_CELL','1')))
        for case in plan:
            row=workload_session(case,tunnel_id); rows.append(row)
            print(json.dumps({'role':'workload_session','session':row}),flush=True)
    direct={}
    for name,target in (('control',(addr('144.3'),CONTROL_PORT)),('server_tun',(TUN_SERVER,TUN_PORT))):
        try:
            with socket.create_connection(target,timeout=1): direct[name]='reachable'
        except OSError: direct[name]='unreachable'
    print(json.dumps({'role':'app','verified_response':True,'successful_attempt_ms':latency,
                      'startup_to_verified_ms':total_ms,'attempts':attempts,
                      'direct_tcp':direct,'workload_complete':len(rows)==len(plan),
                      'workload_sessions':len(rows),'limitations':['failure does not establish cause',
                      'no IPv6 or DNS checks','no proof of host or internet isolation']}),flush=True)
    if any(value!='unreachable' for value in direct.values()): raise RuntimeError('unexpected direct TCP path')
    if any(row['outcome']!='success' for row in rows): raise RuntimeError('workload session failed')


if __name__=='__main__':
    if len(sys.argv)!=2 or sys.argv[1] not in ('app','client','observer','server','control'):
        raise SystemExit('usage: roles.py app|client|observer|server|control')
    try:
        {'app':app,'client':lambda:peer('client'),'observer':observer,
         'server':lambda:peer('server'),'control':control}[sys.argv[1]]()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print(json.dumps({'role':sys.argv[1],'status':'error','category':type(exc).__name__}),file=sys.stderr,flush=True)
        raise SystemExit(1)
