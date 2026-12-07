"""TLS challenges and reverse ICMP, restricted to the private TUN fixture."""
import json
import secrets
import socket
import ssl
import struct
import sys
import threading
import time

from workload import CLIENT, LEFT, RIGHT, SERVER, RESOURCE, TCP, exact, tcp_info

TRIES = 3
ROUNDS = 10
PEERS = {CLIENT, RIGHT, SERVER}
CLOCK = time.monotonic_ns


def checksum(data):
    total = sum(struct.unpack('!%dH' % (len(data)//2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def reverse_ping(peer):
    if peer not in PEERS:
        raise ValueError('unexpected peer')
    # Match source, id, sequence and a fresh random payload. A timeout is missing data.
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
        payload = secrets.token_bytes(28)
        request = b'\x08\0\0\0' + payload
        start = CLOCK()
        sock.sendto(request[:2] + struct.pack('!H', checksum(request)) + payload, (peer, 0))
        deadline = start + 750_000_000
        while CLOCK() < deadline:
            sock.settimeout(max(.001, (deadline-CLOCK())/1e9))
            try:
                data, addr = sock.recvfrom(2048)
            except TimeoutError:
                break
            end = CLOCK()
            body = data[(data[0] & 15)*4:]
            if (addr[0] == peer and len(body) == 32 and body[:2] == b'\0\0'
                    and body[4:] == payload and not checksum(body)):
                return (end-start)//1000
    return None


def event(**kw):
    print(json.dumps(kw, separators=(',', ':')), flush=True)


def session(conn, peer, ctx):
    with conn:
        conn.settimeout(9)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            magic = exact(tls, 4)
            if magic != b'RTP1':
                from browser_probe import http
                return http(tls, magic, peer)
            token = exact(tls, 16)
            samples = []
            for i in range(ROUNDS+1):
                icmp = reverse_ping(peer)
                nonce = secrets.token_bytes(24)
                start = CLOCK()
                tls.sendall(nonce)
                reply = exact(tls, 24)
                end = CLOCK()
                if nonce != reply:
                    raise ValueError('wrong challenge response')
                info = tcp_info(tls)
                if i:  # Drop one warm-up exchange per socket, keep every timed attempt.
                    samples.append(dict(start_ns=start, app_us=(end-start)//1000,
                                        tcp_us=info['rtt_us'], icmp_us=icmp, retrans=info['retrans']))
            event(kind='timing', peer=peer, token=token.hex(), samples=samples)
            tls.sendall(token)


def serve(direct):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('/certs/server.crt','/certs/server.key')
    with socket.create_server((LEFT,4433) if direct else (RESOURCE,TCP)) as server:
        print('timing ready', flush=True)
        while True:
            conn, (peer, _) = server.accept()
            if peer not in PEERS:
                conn.close()
                continue
            threading.Thread(target=session, args=(conn,peer,ctx), daemon=True).start()


def probe(control, pause=False):
    ctx = ssl.create_default_context(cafile='/ca.crt')
    target = (LEFT,4433) if control else (RESOURCE,TCP)
    tokens = []
    for _ in range(TRIES):
        with socket.create_connection(target, timeout=9) as conn:
            conn.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            with ctx.wrap_socket(conn, server_hostname='rogue-server') as tls:
                token = secrets.token_bytes(16)
                tls.sendall(b'RTP1'+token)
                for _ in range(ROUNDS+1):
                    challenge = exact(tls,24)
                    if pause:
                        time.sleep(.040)
                    tls.sendall(challenge)
                if exact(tls,16) != token:
                    raise ValueError('wrong session token')
                tokens.append(token.hex())
    print(json.dumps(tokens))


if __name__ == '__main__':
    if sys.argv[1] == 'serve':
        serve('direct' in sys.argv)
    elif sys.argv[1] in ('control','tun'):
        probe(sys.argv[1]=='control', 'slow_app' in sys.argv)
    else:
        raise ValueError('unknown role')
