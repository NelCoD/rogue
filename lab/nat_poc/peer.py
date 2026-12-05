#!/usr/bin/env python3
"""TUN-over-mTLS peer with fixed destination and Linux kernel nftables NAT."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import nft_kernel

base_path=Path('/work/tun/peer.py')
if not base_path.exists(): base_path=Path(__file__).resolve().parent.parent/'tun_poc'/'peer.py'
spec=importlib.util.spec_from_file_location('tun_base',base_path)
base=importlib.util.module_from_spec(spec); spec.loader.exec_module(base)

P=os.environ['GATEWAY_PREFIX']; APP=P+'.1.2'; RESOURCE=P+'.3.3'; TRAP=P+'.3.4'
CLIENT_TUN='10.253.240.2'; SERVER_TUN='10.253.240.1'
SERVER_ICMP=P+'.1.254'
# Eight length-prefixed 1400-byte IP packets fit in one TLS plaintext record.
MAX_PACKETS_PER_WRITE=8


def command(*args): subprocess.run(args,check=True,timeout=10,stdin=subprocess.DEVNULL)


def configure_transport(sock):
    mode=os.environ.get('ROGUE_TCP_NODELAY','default')
    if mode not in ('default','off','on'): raise ValueError('invalid TCP_NODELAY mode')
    if mode!='default': sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,int(mode=='on'))
    actual=int(bool(sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY)))
    if mode!='default' and actual!=int(mode=='on'): raise RuntimeError('TCP_NODELAY readback mismatch')
    return actual


def tun(role):
    fd=os.open('/dev/net/tun',os.O_RDWR)
    try:
        fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'rogue0',0x1001))
        command('ip','addr','add',(CLIENT_TUN if role=='client' else SERVER_TUN)+'/30','dev','rogue0')
        command('ip','link','set','dev','rogue0','mtu',str(base.MTU),'up')
        if role=='client':
            for target in (RESOURCE,TRAP): command('ip','route','add',target+'/32','dev','rogue0')
        else:
            command('ip','addr','add',SERVER_ICMP+'/32','dev','lo')
            command('ip','route','add',APP+'/32','dev','rogue0','src',SERVER_ICMP)
        if open('/proc/sys/net/ipv4/ip_forward').read().strip()!='1': raise RuntimeError('forwarding disabled')
        nft_kernel.transaction(nft_kernel.lab_rules(role,P))
        print(json.dumps({'event':'kernel_rules_installed','role':role,'rules':nft_kernel.dump_rules()}),flush=True)
        return fd
    except BaseException:
        os.close(fd); raise


def allowed_icmp_error(data):
    if not base.valid_packet(data,SERVER_ICMP,APP) or data[9]!=1: return False
    header=(data[0]&15)*4
    return len(data)>=header+2 and data[header:header+2]==b'\x03\x04'


def relay(fd,sock,role):
    src,dst=(APP,RESOURCE) if role=='client' else (RESOURCE,APP)
    stop=threading.Event(); counters={'sent':0,'received':0,'tls_writes':0,'rejected_out':0,'rejected_in':0,'icmp_errors_sent':0,'icmp_errors_received':0}; samples=[]
    def observe(data,direction):
        if len(samples)>=8: return
        if len(data)<20 or data[0]>>4!=4:
            samples.append({'direction':direction,'length':len(data),'ip_version':data[0]>>4 if data else None}); return
        samples.append({'direction':direction,'src':socket.inet_ntoa(data[12:16]),'dst':socket.inet_ntoa(data[16:20]),'protocol':data[9]})
    def writer():
        try:
            while not stop.is_set():
                if not select.select([fd],[],[],.2)[0]: continue
                frames=bytearray()
                packets=icmp_errors=0
                for index in range(MAX_PACKETS_PER_WRITE):
                    # The writer is the sole reader of this TUN. Check already
                    # queued packets without delaying a lone packet for a batch.
                    if index and not select.select([fd],[],[],0)[0]: break
                    data=os.read(fd,65535)
                    icmp=role=='server' and allowed_icmp_error(data)
                    if not base.valid_packet(data,src,dst) and not icmp:
                        counters['rejected_out']+=1; observe(data,'out'); continue
                    frames.extend(struct.pack('!H',len(data)))
                    frames.extend(data)
                    packets+=1
                    if icmp: icmp_errors+=1
                if frames:
                    sock.sendall(frames)
                    counters['sent']+=packets
                    counters['icmp_errors_sent']+=icmp_errors
                    counters['tls_writes']+=1
        except (OSError,ssl.SSLError): pass
        finally:
            stop.set()
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
    thread=threading.Thread(target=writer,daemon=True); thread.start()
    try:
        while not stop.is_set():
            length=struct.unpack('!H',base.read_exact(sock,2))[0]
            if length<20 or length>base.MTU: raise ValueError('invalid frame length')
            data=base.read_exact(sock,length)
            icmp=role=='client' and allowed_icmp_error(data)
            if base.valid_packet(data,dst,src) or icmp:
                if os.write(fd,data)!=len(data): raise OSError('short TUN write')
                counters['received']+=1
                if icmp: counters['icmp_errors_received']+=1
            else: counters['rejected_in']+=1; observe(data,'in')
    except (OSError,EOFError,ValueError,ssl.SSLError): pass
    finally:
        stop.set()
        try: sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        thread.join(timeout=2)
        print(json.dumps({'event':'relay_stopped','role':role,'counters':counters,'rejected_samples':samples}),flush=True)


def main(role):
    fd=tun(role)
    try:
        ctx=base.context(role)
        if role=='server':
            # Each NAT client opens a fresh TLS session. Avoid issuing tickets
            # it never retains, matching the deployed gateway's mTLS policy.
            ctx.num_tickets=0
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); listener.bind(('0.0.0.0',4433)); listener.listen(8)
                print(json.dumps({'event':'listening'}),flush=True)
                while True:
                    raw,_=listener.accept(); raw.settimeout(5)
                    try:
                        nodelay=configure_transport(raw)
                        with ctx.wrap_socket(raw,server_side=True) as sock:
                            sock.settimeout(None); sock.sendall(b'ROGUE-TUN-1\n')
                            print(json.dumps({'event':'authenticated','role':role,'tls':sock.version(),'tcp_nodelay':nodelay,
                                              'num_tickets':ctx.num_tickets,'session_reused':sock.session_reused,
                                              'max_packets_per_write':MAX_PACKETS_PER_WRITE}),flush=True)
                            relay(fd,sock,role)
                    except (OSError,ssl.SSLError):
                        raw.close(); print(json.dumps({'event':'authentication_failed'}),flush=True)
        else:
            with socket.create_connection(('server',4433),timeout=10) as raw:
                nodelay=configure_transport(raw)
                with ctx.wrap_socket(raw,server_hostname='rogue-server') as sock:
                    if base.read_exact(sock,12)!=b'ROGUE-TUN-1\n': raise ValueError('missing authenticated readiness')
                    sock.settimeout(None); print(json.dumps({'event':'authenticated','role':role,'tls':sock.version(),'tcp_nodelay':nodelay,
                                                             'session_reused':sock.session_reused,
                                                             'max_packets_per_write':MAX_PACKETS_PER_WRITE}),flush=True)
                    relay(fd,sock,role)
    finally: os.close(fd)

if __name__=='__main__':
    try: main(sys.argv[1])
    except (OSError,ValueError,ssl.SSLError,subprocess.SubprocessError,RuntimeError,EOFError) as exc:
        print(json.dumps({'event':'error','role':sys.argv[1],'type':type(exc).__name__}),flush=True); sys.exit(1)
