#!/usr/bin/env python3
"""Local-only, fixed-address IPv4 TUN over mutually authenticated TLS 1.3."""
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

CLIENT='10.253.240.2'
SERVER='10.253.240.1'
TRAP='10.253.240.3'
MTU=1400


def valid_packet(packet, source, destination):
    if len(packet)<20 or len(packet)>MTU or packet[0]>>4 != 4:
        return False
    ihl=(packet[0]&15)*4
    if ihl<20 or ihl>len(packet) or struct.unpack('!H',packet[2:4])[0]!=len(packet):
        return False
    return packet[12:16]==socket.inet_aton(source) and packet[16:20]==socket.inet_aton(destination)


def tun(role):
    fd=os.open('/dev/net/tun',os.O_RDWR)
    try:
        fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'rogue0',0x1001))
        addr=CLIENT if role=='client' else SERVER
        subprocess.run(['ip','addr','add',addr+'/29','dev','rogue0'],check=True)
        subprocess.run(['ip','link','set','dev','rogue0','mtu',str(MTU),'up'],check=True)
        if role=='server': subprocess.run(['ip','addr','add',TRAP+'/32','dev','lo'],check=True)
        return fd
    except BaseException:
        os.close(fd); raise


def read_exact(sock, count):
    data=bytearray()
    while len(data)<count:
        part=sock.recv(count-len(data))
        if not part: raise EOFError('peer closed')
        data.extend(part)
    return bytes(data)


def relay(fd,sock,role):
    src,dst=(CLIENT,SERVER) if role=='client' else (SERVER,CLIENT)
    stop=threading.Event(); counters={'sent':0,'received':0,'rejected_out':0,'rejected_in':0}
    def writer():
        try:
            while not stop.is_set():
                if not select.select([fd],[],[],.2)[0]: continue
                data=os.read(fd,65535)
                if not valid_packet(data,src,dst): counters['rejected_out']+=1; continue
                sock.sendall(struct.pack('!H',len(data))+data); counters['sent']+=1
        except (OSError,ssl.SSLError): pass
        finally:
            stop.set()
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
    thread=threading.Thread(target=writer,daemon=True); thread.start()
    try:
        while not stop.is_set():
            length=struct.unpack('!H',read_exact(sock,2))[0]
            if length<20 or length>MTU: raise ValueError('invalid frame length')
            data=read_exact(sock,length)
            if valid_packet(data,dst,src):
                if os.write(fd,data)!=len(data): raise OSError('short TUN write')
                counters['received']+=1
            else: counters['rejected_in']+=1
    except (OSError,EOFError,ValueError,ssl.SSLError): pass
    finally:
        stop.set()
        try: sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        thread.join(timeout=2)
        print(json.dumps({'event':'relay_stopped','role':role,'counters':counters}),flush=True)


def context(role):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if role=='server' else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations('/certs/ca.crt')
    ctx.load_cert_chain('/certs/'+role+'.crt','/certs/'+role+'.key')
    ctx.verify_mode=ssl.CERT_REQUIRED
    if role=='client': ctx.check_hostname=True
    return ctx


def serve_control():
    # Application services are bound only to TUN addresses; trap proves denial.
    import control
    threading.Thread(target=control.run,daemon=True).start()


def main(role):
    fd=tun(role)
    try:
        ctx=context(role)
        if role=='server':
            serve_control()
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                listener.bind(('0.0.0.0',4433)); listener.listen(8)
                print(json.dumps({'event':'listening'}),flush=True)
                while True:
                    raw,_=listener.accept(); raw.settimeout(5)
                    try:
                        sock=ctx.wrap_socket(raw,server_side=True)
                        sock.settimeout(None); sock.sendall(b'ROGUE-TUN-1\n')
                        print(json.dumps({'event':'authenticated','role':role,'tls':sock.version()}),flush=True)
                        with sock: relay(fd,sock,role)
                        break
                    except (OSError,ssl.SSLError):
                        raw.close(); print(json.dumps({'event':'authentication_failed'}),flush=True)
        else:
            with socket.create_connection(('server',4433),timeout=10) as raw:
                with ctx.wrap_socket(raw,server_hostname='rogue-server') as sock:
                    if read_exact(sock,12)!=b'ROGUE-TUN-1\n': raise ValueError('missing authenticated readiness')
                    sock.settimeout(None)
                    print(json.dumps({'event':'authenticated','role':role,'tls':sock.version()}),flush=True)
                    relay(fd,sock,role)
    finally: os.close(fd)

if __name__=='__main__':
    try: main(sys.argv[1])
    except (OSError,ValueError,ssl.SSLError,subprocess.SubprocessError,EOFError) as exc:
        print(json.dumps({'event':'error','role':sys.argv[1],'type':type(exc).__name__}),flush=True)
        sys.exit(1)
