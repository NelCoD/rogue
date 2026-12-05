#!/usr/bin/env python3
"""Local gateway: fixed IPv4 app/resource pair through the existing TUN relay."""
import fcntl
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import peer as tun_peer
from translate import replace_address

PREFIX=os.environ['GATEWAY_PREFIX']
APP=PREFIX+'.1.2'
APP_RESOURCE=PREFIX+'.1.20'
APP_TRAP=PREFIX+'.1.21'
RESOURCE=PREFIX+'.3.3'
TRAP=PREFIX+'.3.4'
ALIAS=PREFIX+'.3.20'
CLIENT_TUN='10.253.240.2'
SERVER_TUN='10.253.240.1'
def relay(fd,sock,role):
    """Fixed-address packet relay with bounded metadata for rejected packets."""
    src,dst=(APP,RESOURCE) if role=='client' else (RESOURCE,APP)
    stop=threading.Event(); counters={'sent':0,'received':0,'rejected_out':0,'rejected_in':0}; samples=[]
    def observe(data,direction):
        if len(samples)>=8: return
        if len(data)<20 or data[0]>>4!=4:
            samples.append({'direction':direction,'length':len(data),'ip_version':data[0]>>4 if data else None}); return
        ihl=(data[0]&15)*4
        sample={'direction':direction,'src':socket.inet_ntoa(data[12:16]),'dst':socket.inet_ntoa(data[16:20]),'protocol':data[9]}
        if data[9]==1 and len(data)>=ihl+2: sample.update(icmp_type=data[ihl],icmp_code=data[ihl+1])
        samples.append(sample)
    def writer():
        try:
            while not stop.is_set():
                if not select.select([fd],[],[],.2)[0]: continue
                data=os.read(fd,65535)
                if role=='client':
                    for local,remote in ((APP_RESOURCE,RESOURCE),(APP_TRAP,TRAP)):
                        if tun_peer.valid_packet(data,APP,local):
                            try: data=replace_address(data,local,remote,source=False)
                            except ValueError: pass
                            break
                if role=='server' and tun_peer.valid_packet(data,RESOURCE,ALIAS):
                    try: data=replace_address(data,ALIAS,APP,source=False)
                    except ValueError:
                        counters['rejected_out']+=1; observe(data,'out'); continue
                if not tun_peer.valid_packet(data,src,dst):
                    counters['rejected_out']+=1; observe(data,'out'); continue
                sock.sendall(struct.pack('!H',len(data))+data); counters['sent']+=1
        except (OSError,ssl.SSLError): pass
        finally:
            stop.set()
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
    thread=threading.Thread(target=writer,daemon=True); thread.start()
    try:
        while not stop.is_set():
            length=struct.unpack('!H',tun_peer.read_exact(sock,2))[0]
            if length<20 or length>tun_peer.MTU: raise ValueError('invalid frame length')
            data=tun_peer.read_exact(sock,length)
            if tun_peer.valid_packet(data,dst,src):
                if role=='server':
                    try: data=replace_address(data,APP,ALIAS,source=True)
                    except ValueError:
                        counters['rejected_in']+=1; observe(data,'in'); continue
                elif role=='client':
                    try: data=replace_address(data,RESOURCE,APP_RESOURCE,source=True)
                    except ValueError:
                        counters['rejected_in']+=1; observe(data,'in'); continue
                if os.write(fd,data)!=len(data): raise OSError('short TUN write')
                counters['received']+=1
            else: counters['rejected_in']+=1; observe(data,'in')
    except (OSError,EOFError,ValueError,ssl.SSLError): pass
    finally:
        stop.set()
        try: sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        thread.join(timeout=2)
        print(json.dumps({'event':'relay_stopped','role':role,'counters':counters,'rejected_samples':samples}),flush=True)


def command(*args):
    subprocess.run(args,check=True,timeout=10,stdin=subprocess.DEVNULL)


def tun(role):
    fd=os.open('/dev/net/tun',os.O_RDWR)
    try:
        fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'rogue0',0x1001))
        address=CLIENT_TUN if role=='client' else SERVER_TUN
        command('ip','addr','add',address+'/30','dev','rogue0')
        command('ip','link','set','dev','rogue0','mtu',str(tun_peer.MTU),'up')
        if role=='client':
            # The second route makes the forbidden destination reach the
            # packet filter rather than failing simply for lack of route.
            for ip in (APP_RESOURCE,APP_TRAP):
                command('ip','route','add',ip+'/32','dev','rogue0')
        else:
            command('ip','route','add',ALIAS+'/32','dev','rogue0')
        if open('/proc/sys/net/ipv4/ip_forward').read().strip()!='1':
            raise RuntimeError('container IPv4 forwarding is disabled')
        return fd
    except BaseException:
        os.close(fd); raise


def main(role):
    fd=tun(role)
    try:
        ctx=tun_peer.context(role)
        if role=='server':
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                listener.bind(('0.0.0.0',4433)); listener.listen(8)
                print(json.dumps({'event':'listening'}),flush=True)
                while True:
                    raw,_=listener.accept(); raw.settimeout(5)
                    try:
                        with ctx.wrap_socket(raw,server_side=True) as sock:
                            sock.settimeout(None); sock.sendall(b'ROGUE-TUN-1\n')
                            print(json.dumps({'event':'authenticated','role':role,'tls':sock.version()}),flush=True)
                            relay(fd,sock,role)
                    except (OSError,ssl.SSLError):
                        raw.close(); print(json.dumps({'event':'authentication_failed'}),flush=True)
        else:
            # Server is started and verified first; no hidden reconnect loop.
            with socket.create_connection(('server',4433),timeout=10) as raw:
                with ctx.wrap_socket(raw,server_hostname='rogue-server') as sock:
                    if tun_peer.read_exact(sock,12)!=b'ROGUE-TUN-1\n': raise ValueError('missing authenticated readiness')
                    sock.settimeout(None)
                    print(json.dumps({'event':'authenticated','role':role,'tls':sock.version()}),flush=True)
                    relay(fd,sock,role)
    finally: os.close(fd)

if __name__=='__main__':
    try: main(sys.argv[1])
    except (OSError,ValueError,ssl.SSLError,subprocess.SubprocessError,RuntimeError,EOFError) as exc:
        print(json.dumps({'event':'error','role':sys.argv[1],'type':type(exc).__name__}),flush=True); sys.exit(1)
