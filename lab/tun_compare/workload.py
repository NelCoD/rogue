"""A fixed local resource and one common application for all three Linux TUNs."""
import hashlib
import json
import os
import secrets
import select
import socket
import struct
import sys
import threading
import time

SERVER = '10.246.3.2'
RESOURCE = '10.246.3.3'
CLIENT = '10.246.1.2'
LEFT = '10.246.1.254'
RIGHT = '10.246.3.254'
TCP = 11000
UDP = 12000
SIZE = 65536
HZ = 10
NS = 1_000_000_000
UPLOAD = b'UPLINK01'
FINISH = b'\xff'*8


def tcp_info(sock):
    # Linux tcp_info, UAPI fields through tcpi_total_retrans.
    buf = sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,104)
    return {key:struct.unpack_from('=I',buf,offset)[0] for key,offset in
            [('rtt_us',68),('snd_cwnd',80),('snd_mss',16),('unacked',24),('retrans',100)]}


def block(body, seq):
    return struct.pack('!Q', seq) + body


def exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        data = sock.recv(n-len(buf))
        if not data:
            raise EOFError('short read')
        buf.extend(data)
    return bytes(buf)


def echo(address):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((address, UDP))
        while True:
            packet, peer = sock.recvfrom(2048)
            sock.sendto(socket.inet_aton(peer[0])+packet, peer)


def receive_upload(sock,body):
    # Both endpoints use CLOCK_MONOTONIC in the same Linux VM. Count data at
    # the receiving application, never queued bytes reported by send().
    start,seconds = struct.unpack('!QI',exact(sock,12))
    if not 2<=seconds<=300 or not 0<=time.monotonic_ns()-start<30*NS:
        raise ValueError('unexpected receiver time base')
    stop = start+seconds*NS
    delivered = [0]*seconds
    largest = seq = 0
    last = start
    while True:
        num = exact(sock,8)
        if num == FINISH:
            break
        if num!=struct.pack('!Q',seq) or exact(sock,SIZE-8)!=body:
            raise ValueError('upload mismatch')
        received = time.monotonic_ns()
        if received<stop:
            delivered[(received-start)//NS] += SIZE
            largest = max(largest,received-last)
            last = received
        seq += 1
    payload = json.dumps(dict(bytes_by_second=delivered,max_block_gap_ns=max(largest,stop-last),
                              verified_blocks=seq,start_ns=start)).encode()
    sock.sendall(struct.pack('!I',len(payload))+payload)


def connection(sock,addr):
    with sock:
        sock.settimeout(45)
        try:
            nonce = exact(sock,16)
            sock.sendall(socket.inet_aton(addr[0])+nonce)
            body = hashlib.shake_256(nonce).digest(SIZE-8)
            if nonce.startswith(UPLOAD):
                receive_upload(sock,body)
                return
            i = 0
            while True:
                sock.sendall(block(body,i))
                i += 1
        except (OSError,EOFError):
            pass


def serve():
    threading.Thread(target=echo, args=(RESOURCE,), daemon=True).start()
    with socket.socket() as listener:
        listener.bind((RESOURCE, TCP))
        listener.listen(4)
        print('resource ready', flush=True)
        while True:
            sock, addr = listener.accept()
            threading.Thread(target=connection,args=(sock,addr),daemon=True).start()


VARIED_PROBES = (32, 64, 48, 96, 80, 144, 128)


def ping(address, source, count, sizes=None):
    results = []
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect((address, UDP))
        sock.settimeout(0.6)
        for index in range(count):
            msg = secrets.token_bytes(sizes[index] if sizes else 32)
            start = time.monotonic_ns()
            sock.send(msg)
            try:
                while True:
                    reply = sock.recv(2048)
                    if reply[4:] == msg:
                        break
                if reply[:4] != socket.inet_aton(source):
                    raise ValueError('wrong observed UDP source')
                results.append(time.monotonic_ns()-start)
            except TimeoutError:
                results.append(None)
    return results


def measure(seconds,duplex=False):
    # New application flows. The peers are already up. Exclude establishment
    # and the first complete block from the sustained goodput timer.
    nonce = secrets.token_bytes(16)
    body = hashlib.shake_256(nonce).digest(SIZE-8)
    nat = socket.inet_aton(SERVER)
    samples = []
    with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp, socket.socket() as up:
        udp.connect((RESOURCE, UDP))
        udp.setblocking(False)
        tcp.settimeout(12)
        if duplex:
            up.settimeout(15)
            ticket = UPLOAD+secrets.token_bytes(8)
            up.connect((RESOURCE,TCP))
            up.sendall(ticket)
            if exact(up,20)!=nat+ticket:
                raise ValueError('wrong upload path')
            up.setblocking(False)
            up_body = hashlib.shake_256(ticket).digest(SIZE-8)
        opening = time.monotonic_ns()
        tcp.connect((RESOURCE, TCP))
        tcp.sendall(nonce)
        if exact(tcp, 20) != nat+nonce:
            raise ValueError('unexpected TCP egress or nonce')
        first = time.monotonic_ns()-opening
        if exact(tcp, SIZE) != block(body, 0):
            raise ValueError('preflight data mismatch')
        tcp.setblocking(False)
        seq, offset = 1, 0
        expected = block(body, seq)
        delivered = [0] * seconds
        largest_gap = 0
        start = last = time.monotonic_ns()
        stop = start + seconds*NS
        due = start
        if duplex:
            pending = memoryview(struct.pack('!QI',start,seconds))
            uploaded = 0
            tcp_samples = []

        def drain():
            while True:
                try:
                    data = udp.recv(2048)
                except BlockingIOError:
                    return
                now = time.monotonic_ns()
                if len(data) != 132 or data[:4] != nat or data[8:] != nonce+body[:108]:
                    raise ValueError('UDP payload or source mismatch')
                index, = struct.unpack('!I', data[4:8])
                if index >= len(samples) or samples[index][1] is not None:
                    raise ValueError('unexpected or duplicate UDP reply')
                samples[index][1] = now - samples[index][0]

        while (now := time.monotonic_ns()) < stop:
            if now >= due and len(samples) < seconds * HZ:
                udp.send(struct.pack('!I', len(samples))+nonce+body[:108])
                samples.append([now, None])
                due = start + len(samples)*NS//HZ
            ready,writable,_ = select.select([tcp, udp], [up] if duplex else [], [], max(0, min(due, stop)-now)/NS)
            if duplex and (now-start)//NS>=len(tcp_samples):
                tcp_samples.append(dict(at_ns=now-start,upload=tcp_info(up),download=tcp_info(tcp)))
            if writable:
                if not pending:
                    pending = memoryview(block(up_body,uploaded))
                    uploaded += 1
                pending = pending[up.send(pending):]
            if udp in ready:
                drain()
            if tcp in ready:
                data = tcp.recv(SIZE-offset)
                if not data:
                    raise EOFError('transfer ended early')
                if data != expected[offset:offset+len(data)]:
                    raise ValueError('TCP stream mismatch')
                received = time.monotonic_ns()
                if received >= stop:
                    break
                delivered[(received-start)//NS] += len(data)
                largest_gap = max(largest_gap, received-last)
                last = received
                offset += len(data)
                if offset == SIZE:
                    offset = 0
                    seq += 1
                    expected = block(body, seq)
        largest_gap = max(largest_gap, stop-last)
        tcp.close()
        while (remaining := stop+NS-time.monotonic_ns()) > 0:
            if all(rtt is not None for _,rtt in samples):
                break
            if select.select([udp], [], [], remaining/NS)[0]:
                drain()
        extra = {}
        if duplex:
            up.settimeout(45)
            up.sendall(bytes(pending)+FINISH)
            size, = struct.unpack('!I',exact(up,4))
            if not 0<size<32768:
                raise ValueError('bad upload summary')
            summary = json.loads(exact(up,size))
            if summary['verified_blocks']!=uploaded or summary['start_ns']!=start:
                raise ValueError('missing upload acknowledgement')
            extra = dict(upload=summary,tcp_samples=tcp_samples,upload_sent_blocks=uploaded,start_ns=start)
    return {**extra,'seconds': seconds, 'tcp_first_verified_ns': first, 'tcp_bytes_by_second': delivered,
            'max_read_gap_ns': largest_gap, 'udp_rtt_ns': [t for _,t in samples],
            'udp_send_offset_ns': [t-start for t,_ in samples], 'nat_source': SERVER}


if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'serve':
        serve()
    elif mode == 'calibrator':
        echo(SERVER)
    elif mode == 'calibrate':
        print(json.dumps(ping(LEFT, RIGHT, 7)))
    elif mode == 'warm':
        print(json.dumps(ping(RESOURCE, SERVER, 7)))
    elif mode == 'varied':
        print(json.dumps(ping(RESOURCE, SERVER, len(VARIED_PROBES), VARIED_PROBES)))
    elif mode in ('measure','duplex'):
        print(json.dumps(measure(int(sys.argv[2]),mode=='duplex')))
